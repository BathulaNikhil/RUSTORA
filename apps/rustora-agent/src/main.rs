//! RUSTORA Worker Node Agent binary entrypoint (`ADR-005`, `ADR-013`, `ADR-022`).
//!
//! Intentionally decoupled from `rustora-state` (`etcd-client`), `rustora-events`, and PostgreSQL.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, ValueEnum};
use rustora_adapters::provider::EnvironmentClass;
use rustora_core::LogFormat;
use rustora_node_agent::{AgentConfig, CredentialManager, LocalStateStore, WorkerDaemon};
use rustora_observability::{ObservabilityConfig, init_tracing};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliLogFormat {
    Json,
    Pretty,
}

impl From<CliLogFormat> for LogFormat {
    fn from(value: CliLogFormat) -> Self {
        match value {
            CliLogFormat::Json => Self::Json,
            CliLogFormat::Pretty => Self::Pretty,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "rustora-agent",
    version,
    about = "RUSTORA lightweight Rust Linux worker node agent (Phase 2)"
)]
struct Args {
    /// RFC 1123 node identifier unique within the cluster.
    #[arg(long, env = "RUSTORA_NODE_NAME", default_value = "local-node")]
    node_name: String,

    /// Control-plane HTTPS endpoint URL (must use https:// without embedded credentials).
    #[arg(
        long,
        env = "RUSTORA_CONTROL_PLANE_URL",
        default_value = "https://127.0.0.1:8443"
    )]
    control_plane_url: String,

    /// Path to PEM cluster CA certificate verifying the control-plane TLS identity.
    #[arg(long, env = "RUSTORA_CA_CERT")]
    ca_cert: Option<PathBuf>,

    /// Local agent diagnostics bind address (/healthz, /readyz, /metrics). Loopback only by default.
    #[arg(long, env = "RUSTORA_AGENT_BIND", default_value = "127.0.0.1:9091")]
    bind: SocketAddr,

    /// Explicitly opt in to binding unauthenticated diagnostics on a non-loopback address.
    #[arg(
        long,
        env = "RUSTORA_AGENT_ALLOW_NON_LOOPBACK_DIAGNOSTICS",
        default_value_t = false
    )]
    allow_non_loopback_diagnostics: bool,

    /// Persistent local state directory (keys, certs, atomic checkpoint).
    #[arg(
        long,
        env = "RUSTORA_AGENT_STATE_DIR",
        default_value = "/var/lib/rustora-agent"
    )]
    state_dir: PathBuf,

    /// CRI runtime Unix Domain Socket path.
    #[arg(
        long,
        env = "RUSTORA_CRI_SOCKET",
        default_value = "/run/containerd/containerd.sock"
    )]
    cri_socket: PathBuf,

    /// Heartbeat reporting interval in seconds (1..=300).
    #[arg(long, env = "RUSTORA_HEARTBEAT_INTERVAL_SECS", default_value_t = 10)]
    heartbeat_interval_secs: u64,

    /// Per-RPC HTTP request timeout in seconds (1..=120).
    #[arg(long, env = "RUSTORA_AGENT_REQUEST_TIMEOUT_SECS", default_value_t = 15)]
    request_timeout_secs: u64,

    /// Maximum concurrent background reconciliation tasks (1..=64).
    #[arg(long, env = "RUSTORA_AGENT_MAX_CONCURRENCY", default_value_t = 8)]
    max_concurrent_tasks: usize,

    /// Bounded reconciliation queue capacity (1..=4096).
    #[arg(
        long,
        env = "RUSTORA_AGENT_RECONCILE_QUEUE_CAPACITY",
        default_value_t = 256
    )]
    reconcile_queue_capacity: usize,

    /// Graceful shutdown drain timeout in seconds (1..=60).
    #[arg(long, env = "RUSTORA_AGENT_DRAIN_TIMEOUT_SECS", default_value_t = 10)]
    shutdown_drain_timeout_secs: u64,

    /// Log output format.
    #[arg(long, env = "RUSTORA_LOG_FORMAT", value_enum, default_value_t = CliLogFormat::Json)]
    log_format: CliLogFormat,

    /// Tracing filter directive.
    #[arg(long, env = "RUSTORA_LOG_FILTER", default_value = "info,rustora=debug")]
    log_filter: String,

    /// Validate agent configuration, optional CA path, and any existing checkpoint without starting.
    #[arg(long)]
    preflight: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let mut config = AgentConfig::local_default(args.node_name, args.state_dir);
    config.control_plane_url = args.control_plane_url;
    config.ca_cert_path = args.ca_cert;
    config.diagnostics_bind = args.bind;
    config.allow_non_loopback_diagnostics = args.allow_non_loopback_diagnostics;
    config.cri_socket_path = args.cri_socket;
    config.heartbeat_interval_secs = args.heartbeat_interval_secs;
    config.request_timeout_secs = args.request_timeout_secs;
    config.max_concurrent_tasks = args.max_concurrent_tasks;
    config.reconcile_queue_capacity = args.reconcile_queue_capacity;
    config.shutdown_drain_timeout_secs = args.shutdown_drain_timeout_secs;
    config.log_format = args.log_format.into();
    config.log_filter = args.log_filter;

    config
        .validate()
        .context("worker agent configuration validation failed")?;

    if let Some(ca_path) = &config.ca_cert_path {
        let meta = fs::metadata(ca_path).with_context(|| {
            format!(
                "configured --ca-cert '{}' is missing or unreadable",
                ca_path.display()
            )
        })?;
        anyhow::ensure!(
            meta.is_file() && meta.len() > 0,
            "configured --ca-cert '{}' must be a non-empty regular file",
            ca_path.display()
        );
    }

    if args.preflight {
        let existing = LocalStateStore::verify_existing(&config.state_dir, &config.node_name)
            .context("worker agent existing local checkpoint verification failed")?;
        let checkpoint_state = if existing.is_some() {
            "existing_valid"
        } else {
            "not_initialized"
        };
        let journal = CredentialManager::new(&config.state_dir)
            .recover_on_startup()
            .context("worker credential rotation journal recovery failed")?;
        println!(
            "RUSTORA worker agent preflight OK (node={}, os={}, arch={}, target_class={:?}, control_plane={}, diagnostics_bind={}, checkpoint={}, credential_phase={:?}, rotation_generation={}, cri_socket={})",
            config.node_name,
            std::env::consts::OS,
            std::env::consts::ARCH,
            EnvironmentClass::OnPremises,
            config.sanitized_control_plane_url(),
            config.diagnostics_bind,
            checkpoint_state,
            journal.phase,
            journal.rotation_generation,
            config.cri_socket_path.display()
        );
        return Ok(());
    }

    init_tracing(&ObservabilityConfig {
        service_name: "rustora-agent".to_owned(),
        log_format: config.log_format,
        log_filter: config.log_filter.clone(),
        enable_opentelemetry_layer: false,
    })
    .context("failed to initialize worker agent tracing")?;

    let daemon = WorkerDaemon::initialize(config).context("failed to initialize worker daemon")?;
    daemon
        .run(await_shutdown_signal())
        .await
        .context("worker daemon terminated with error")?;

    Ok(())
}

async fn await_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let sigint = signal(SignalKind::interrupt());
        let sigterm = signal(SignalKind::terminate());

        match (sigint, sigterm) {
            (Ok(mut int_stream), Ok(mut term_stream)) => {
                tokio::select! {
                    _ = int_stream.recv() => {
                        tracing::info!("worker agent received SIGINT; initiating graceful shutdown");
                    }
                    _ = term_stream.recv() => {
                        tracing::info!("worker agent received SIGTERM; initiating graceful shutdown");
                    }
                }
            }
            (Err(int_err), Ok(mut term_stream)) => {
                tracing::error!(error = %int_err, "failed to install SIGINT handler; awaiting SIGTERM");
                let _ = term_stream.recv().await;
                tracing::info!("worker agent received SIGTERM; initiating graceful shutdown");
            }
            (Ok(mut int_stream), Err(term_err)) => {
                tracing::error!(error = %term_err, "failed to install SIGTERM handler; awaiting SIGINT");
                let _ = int_stream.recv().await;
                tracing::info!("worker agent received SIGINT; initiating graceful shutdown");
            }
            (Err(int_err), Err(term_err)) => {
                tracing::error!(
                    sigint_error = %int_err,
                    sigterm_error = %term_err,
                    "failed to install Unix signal handlers; falling back to ctrl_c"
                );
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C shutdown signal handler");
        }
    }
}
