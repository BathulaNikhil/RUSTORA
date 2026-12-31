//! Orchestrated RUSTORA worker daemon lifecycle (`ADR-022`).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustora_core::{Result, RustoraError};
use rustora_observability::{
    ComponentHealth, HealthCheck, HealthRegistry, HealthState, PlatformMetrics,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::client::NodeControlPlaneClient;
use crate::config::AgentConfig;
use crate::credentials::{CredentialManager, LiveCredentialStatus};
use crate::diagnostics::{DiagnosticsState, serve_diagnostics};
use crate::executor::BoundedTaskExecutor;
use crate::heartbeat::run_liveness_loop;
use crate::runtime::WorkerRuntime;
use crate::state::LocalStateStore;

#[derive(Debug)]
struct DaemonStateHealthCheck {
    state: Arc<LocalStateStore>,
}

impl HealthCheck for DaemonStateHealthCheck {
    fn name(&self) -> &'static str {
        "local_state_store"
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ComponentHealth> + Send + '_>> {
        Box::pin(async move {
            match self.state.snapshot() {
                Ok(_) => ComponentHealth {
                    name: self.name().to_owned(),
                    status: HealthState::Healthy,
                    detail: Some("checkpoint_loaded".to_owned()),
                },
                Err(err) => {
                    tracing::error!(error = %err, "worker local state store health check failed");
                    ComponentHealth {
                        name: self.name().to_owned(),
                        status: HealthState::Unhealthy,
                        detail: Some("local state unavailable".to_owned()),
                    }
                }
            }
        })
    }
}

#[derive(Debug)]
struct DaemonLifecycleHealthCheck {
    shutting_down: Arc<AtomicBool>,
}

impl HealthCheck for DaemonLifecycleHealthCheck {
    fn name(&self) -> &'static str {
        "daemon_lifecycle"
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ComponentHealth> + Send + '_>> {
        Box::pin(async move {
            if self.shutting_down.load(Ordering::Acquire) {
                ComponentHealth {
                    name: self.name().to_owned(),
                    status: HealthState::Unhealthy,
                    detail: Some("draining".to_owned()),
                }
            } else {
                ComponentHealth {
                    name: self.name().to_owned(),
                    status: HealthState::Healthy,
                    detail: Some("running".to_owned()),
                }
            }
        })
    }
}

/// Core RUSTORA worker daemon managing configuration, persistent node identity,
/// bounded async task execution, diagnostics, and graceful shutdown.
#[derive(Debug)]
pub struct WorkerDaemon {
    config: AgentConfig,
    state_store: Arc<LocalStateStore>,
    executor: BoundedTaskExecutor,
    health: HealthRegistry,
    metrics: PlatformMetrics,
    runtime: WorkerRuntime,
    shutting_down: Arc<AtomicBool>,
}

/// Handle to a running background [`WorkerDaemon`] instance (for programmatic control and tests).
#[derive(Debug)]
pub struct WorkerDaemonHandle {
    pub node_uid: Uuid,
    pub diagnostics_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<()>>>,
}

impl WorkerDaemonHandle {
    /// Signals graceful shutdown and awaits clean draining of the diagnostics server
    /// and all bounded background tasks.
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            return task.await.map_err(|err| {
                RustoraError::internal(format!("worker daemon task panicked or canceled: {err}"))
            })?;
        }
        Ok(())
    }
}

impl WorkerDaemon {
    /// Validates configuration, opens/initializes the atomic local checkpoint store,
    /// constructs bounded execution primitives, and registers baseline health probes.
    pub fn initialize(config: AgentConfig) -> Result<Self> {
        config.validate()?;
        if !config.diagnostics_bind.ip().is_loopback() {
            tracing::warn!(
                bind = %config.diagnostics_bind,
                "worker diagnostics listener explicitly opted into non-loopback bind; enforce host firewall / network-policy isolation"
            );
        }

        let state_store = Arc::new(LocalStateStore::open_or_init(
            &config.state_dir,
            &config.node_name,
        )?);
        // Crash-safe credential promotion recovery (`ADR-026` ROTATE-01 / WP 2C.6.3).
        let credentials = CredentialManager::new(&config.state_dir);
        let journal = credentials.recover_on_startup()?;
        tracing::info!(
            phase = ?journal.phase,
            rotation_generation = journal.rotation_generation,
            "worker credential rotation journal recovered"
        );
        // Gate 2C.6.6: inspect live credentials; never invent a new node_uid on failure.
        let checkpoint = state_store.snapshot()?;
        let expected =
            rustora_security::NodeIdentity::new(&checkpoint.node_name, checkpoint.node_uid).ok();
        let live_status = credentials
            .inspect_live_credentials(expected.as_ref(), rustora_security::auth_now_unix());
        if credentials.requires_bootstrap_reenroll(&live_status) {
            tracing::warn!(
                status = ?live_status,
                "live worker credentials are not usable; bootstrap re-enrollment is required"
            );
        }
        let executor = BoundedTaskExecutor::new(config.max_concurrent_tasks)?;
        let runtime = WorkerRuntime::from_config(&config)?;
        let metrics = PlatformMetrics::new("rustora-agent");
        let shutting_down = Arc::new(AtomicBool::new(false));
        let mut health = HealthRegistry::new();
        health.register(DaemonLifecycleHealthCheck {
            shutting_down: Arc::clone(&shutting_down),
        });
        health.register(DaemonStateHealthCheck {
            state: Arc::clone(&state_store),
        });

        Ok(Self {
            config,
            state_store,
            executor,
            health,
            metrics,
            runtime,
            shutting_down,
        })
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    pub fn state_store(&self) -> &Arc<LocalStateStore> {
        &self.state_store
    }

    pub fn executor(&self) -> &BoundedTaskExecutor {
        &self.executor
    }

    pub fn health(&self) -> &HealthRegistry {
        &self.health
    }

    pub fn metrics(&self) -> &PlatformMetrics {
        &self.metrics
    }

    pub fn runtime(&self) -> &WorkerRuntime {
        &self.runtime
    }

    /// Starts the worker daemon in the background, returning a [`WorkerDaemonHandle`]
    /// with the bound diagnostics address and graceful shutdown control.
    pub async fn start_background(self) -> Result<WorkerDaemonHandle> {
        let listener = TcpListener::bind(self.config.diagnostics_bind)
            .await
            .map_err(|err| {
                RustoraError::internal(format!(
                    "failed to bind worker diagnostics listener on {}: {err}",
                    self.config.diagnostics_bind
                ))
            })?;
        let diagnostics_addr = listener.local_addr().map_err(|err| {
            RustoraError::internal(format!("failed to read diagnostics local_addr: {err}"))
        })?;
        let node_uid = self.state_store.snapshot()?.node_uid;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            self.run_with_listener(listener, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        Ok(WorkerDaemonHandle {
            node_uid,
            diagnostics_addr,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Runs the worker daemon in the foreground until `shutdown` resolves, then drains
    /// the diagnostics server and all bounded worker tasks concurrently within the single
    /// configured `shutdown_drain_timeout` budget.
    pub async fn run<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind(self.config.diagnostics_bind)
            .await
            .map_err(|err| {
                RustoraError::internal(format!(
                    "failed to bind worker diagnostics listener on {}: {err}",
                    self.config.diagnostics_bind
                ))
            })?;
        self.run_with_listener(listener, shutdown).await
    }

    async fn run_with_listener<F>(self, listener: TcpListener, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let checkpoint = self.state_store.snapshot()?;
        let bound_addr = listener
            .local_addr()
            .unwrap_or(self.config.diagnostics_bind);

        // Compute initial readiness synchronously before serving so `/metrics` immediately
        // reports accurate readiness even before the first `/readyz` probe arrives.
        let initial_ready = self.health.readiness_report().await.is_ready();
        self.metrics.set_ready(initial_ready);
        let _runtime_probe = self.runtime.probe(&self.metrics).await;

        tracing::info!(
            node = %self.config.node_name,
            node_uid = %checkpoint.node_uid,
            diagnostics_bind = %bound_addr,
            control_plane_url = %self.config.sanitized_control_plane_url(),
            max_concurrent_tasks = self.config.max_concurrent_tasks,
            "RUSTORA worker daemon started"
        );

        let diag_state = DiagnosticsState {
            node_name: self.config.node_name.clone(),
            health: self.health.clone(),
            metrics: self.metrics.clone(),
        };
        let drain_timeout = self.config.shutdown_drain_timeout();

        let (diag_shutdown_tx, diag_shutdown_rx) = oneshot::channel::<()>();
        let (exec_shutdown_tx, exec_shutdown_rx) = oneshot::channel::<()>();
        let (diag_done_tx, diag_done_rx) = oneshot::channel::<()>();

        let shutting_down_flag = Arc::clone(&self.shutting_down);
        let metrics_for_signal = self.metrics.clone();
        let executor_for_signal = self.executor.clone();

        // Coordinator: as soon as shutdown is requested (or if diagnostics exits unexpectedly),
        // immediately mark daemon unready, stop admitting new executor tasks, and trigger
        // concurrent diagnostics + executor drain under the same single `drain_timeout` budget.
        let coordinator = tokio::spawn(async move {
            tokio::select! {
                () = shutdown => {}
                _ = diag_done_rx => {}
            }
            shutting_down_flag.store(true, Ordering::Release);
            metrics_for_signal.set_ready(false);
            executor_for_signal.begin_shutdown().await;
            let _ = diag_shutdown_tx.send(());
            let _ = exec_shutdown_tx.send(());
        });

        let diag_fut = async move {
            let res = serve_diagnostics(listener, diag_state, drain_timeout, async move {
                let _ = diag_shutdown_rx.await;
            })
            .await;
            let _ = diag_done_tx.send(());
            res
        };

        let executor = self.executor.clone();
        let exec_drain_fut = async move {
            let _ = exec_shutdown_rx.await;
            executor.shutdown(drain_timeout).await;
        };

        let liveness_flag = Arc::clone(&self.shutting_down);
        let liveness_config = self.config.clone();
        let liveness_uid = checkpoint.node_uid;
        let liveness_creds = CredentialManager::new(&self.config.state_dir);
        let liveness_fut = async move {
            // Logged here because the join below completes only at daemon shutdown.
            if let Err(err) = start_liveness_if_ready(
                liveness_config,
                liveness_uid,
                liveness_creds,
                liveness_flag,
            )
            .await
            {
                tracing::error!(error = %err, "worker liveness stopped; restart required");
            }
        };

        let (diag_res, (), ()) = tokio::join!(diag_fut, exec_drain_fut, liveness_fut);
        let _ = coordinator.await;

        if let Err(err) = self.runtime.shutdown().await {
            tracing::warn!(error = %err, "container runtime shutdown reported an error");
        }
        self.metrics.set_cri_connected(false);
        self.metrics.set_cri_ready(false);

        self.shutting_down.store(true, Ordering::Release);
        self.metrics.set_ready(false);

        tracing::info!(
            node = %self.config.node_name,
            node_uid = %checkpoint.node_uid,
            "RUSTORA worker daemon shut down cleanly"
        );
        diag_res
    }
}

async fn start_liveness_if_ready(
    config: AgentConfig,
    node_uid: Uuid,
    credentials: CredentialManager,
    shutting_down: Arc<AtomicBool>,
) -> Result<()> {
    let Some(ca_path) = config.ca_cert_path.clone() else {
        tracing::info!("worker CA bundle is unset; Gate 2D liveness client is not started");
        return Ok(());
    };
    loop {
        if shutting_down.load(Ordering::Acquire) {
            return Ok(());
        }
        let status = credentials.inspect_live_credentials(None, rustora_security::auth_now_unix());
        if matches!(status, LiveCredentialStatus::Ready { .. }) {
            break;
        }
        tracing::warn!(status = ?status, "live credentials are not ready; liveness client waits for enrollment");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let client = NodeControlPlaneClient::from_pem_files(
        config.control_plane_url.clone(),
        config.node_name.clone(),
        &ca_path,
        &credentials.live_cert_path(),
        &credentials.live_key_path(),
        config.request_timeout(),
    )?;
    run_liveness_loop(client, config, node_uid, shutting_down).await
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn worker_daemon_starts_sets_ready_metric_sanitizes_readyz_and_shuts_down_within_budget()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        rustora_security::ensure_crypto_provider();
        let dir = tempfile::tempdir()?;
        let mut cfg = AgentConfig::local_default("worker-01", dir.path().to_path_buf());
        cfg.diagnostics_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        cfg.shutdown_drain_timeout_secs = 1;

        let daemon = WorkerDaemon::initialize(cfg)?;
        let exec = daemon.executor().clone();
        let handle = daemon.start_background().await?;
        let addr = handle.diagnostics_addr;
        let uid_str = handle.node_uid.to_string();

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?;

        // 1. `/metrics` MUST report `rustora_service_ready 1` BEFORE any `/readyz` call!
        let metrics_resp = client.get(format!("http://{addr}/metrics")).send().await?;
        assert_eq!(metrics_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            metrics_resp
                .headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let metrics = metrics_resp.text().await?;
        assert!(metrics.contains("rustora_service_ready 1"));
        assert!(metrics.contains("rustora_build_info"));
        assert!(!metrics.contains(&uid_str));

        // 2. `/healthz` responds OK with Cache-Control: no-store.
        let health = client.get(format!("http://{addr}/healthz")).send().await?;
        assert_eq!(health.status(), reqwest::StatusCode::OK);

        // 3. `/readyz` responds OK and MUST NOT leak `node_uid` or local filesystem paths.
        let ready_resp = client.get(format!("http://{addr}/readyz")).send().await?;
        assert_eq!(ready_resp.status(), reqwest::StatusCode::OK);
        let ready_body = ready_resp.text().await?;
        assert!(!ready_body.contains(&uid_str));
        assert!(!ready_body.contains(&dir.path().display().to_string()));
        assert!(ready_body.contains("checkpoint_loaded"));

        // 4. Spawn a hung task and verify shutdown aborts it cleanly within the single drain budget.
        exec.spawn_bounded("hung-test-task", Duration::from_secs(60), async {
            std::future::pending::<()>().await;
            Ok(())
        })
        .await?;
        assert_eq!(exec.in_flight(), 1);

        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(3), handle.shutdown()).await??;
        // Must complete near single 1s budget (definitely not 2x).
        assert!(start.elapsed() < Duration::from_millis(1800));
        assert_eq!(exec.in_flight(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn worker_daemon_rejects_non_loopback_by_default_and_handles_port_collision_cleanly()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;

        // Non-loopback bind MUST fail closed by default.
        let mut non_loopback = AgentConfig::local_default("worker-01", dir.path().to_path_buf());
        non_loopback.diagnostics_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9091);
        assert!(WorkerDaemon::initialize(non_loopback).is_err());

        // Occupy a loopback port, then attempt to start daemon on that same port.
        let occupied = TcpListener::bind("127.0.0.1:0").await?;
        let occupied_addr = occupied.local_addr()?;

        let mut collision_cfg = AgentConfig::local_default("worker-01", dir.path().to_path_buf());
        collision_cfg.diagnostics_bind = occupied_addr;
        let daemon = WorkerDaemon::initialize(collision_cfg)?;
        let expected_uid = daemon.state_store().snapshot()?.node_uid;

        let err = daemon.start_background().await;
        assert!(err.is_err());
        drop(occupied);

        // Checkpoint MUST remain intact and valid after startup rollback.
        let verified = LocalStateStore::verify_existing(dir.path(), "worker-01")?;
        assert_eq!(verified.map(|c| c.node_uid), Some(expected_uid));
        Ok(())
    }
}
