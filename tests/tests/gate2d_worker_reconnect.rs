//! Gate 2D worker liveness retry, stop, and shutdown behavior (`G2D-PRE-09`).
//!
//! These tests use the production mTLS client against a scripted in-process HTTPS server.
//! They cover the worker side only and are not evidence of etcd persistence.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::{Json, Router};
use jiff::Timestamp;
use rustora_api::serve_http;
use rustora_core::{
    ClientCertMode, ErrorCode, NodeHeartbeatInput, NodeHeartbeatResponse, NodePhase,
    NodeRegistrationInput, ResourceVersion, RetryPolicy, TlsConfig, create_registered_node,
};
use rustora_node_agent::{AgentConfig, NodeControlPlaneClient, run_liveness_loop};
use rustora_security::{
    CaPolicy, LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority,
    build_server_tls_config, ensure_crypto_provider, generate_node_keypair_and_csr,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;

const NODE_NAME: &str = "g2d-reconnect-worker";
const WAIT: Duration = Duration::from_secs(20);

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Status codes are served in order; an empty script answers with success.
#[derive(Default)]
struct Script {
    register: Mutex<VecDeque<u16>>,
    heartbeat: Mutex<VecDeque<u16>>,
    register_calls: AtomicUsize,
    heartbeat_calls: AtomicUsize,
    accepted_heartbeats: AtomicUsize,
    hang_heartbeat: AtomicBool,
}

/// Script entry for the retryable 409 the server returns when its CAS retries are exhausted.
const CONCURRENT_UPDATE: u16 = 0;

fn failure(code: u16) -> Response {
    let (code, body) = match code {
        CONCURRENT_UPDATE => (409, "node registration conflicted with a concurrent update"),
        409 => (409, "node is revoked"),
        other => (other, ""),
    };
    (StatusCode::from_u16(code).unwrap(), body).into_response()
}

async fn on_register(
    State(script): State<Arc<Script>>,
    Json(input): Json<NodeRegistrationInput>,
) -> Response {
    script.register_calls.fetch_add(1, Ordering::SeqCst);
    let next = script.register.lock().unwrap().pop_front();
    if let Some(code) = next {
        return failure(code);
    }
    let node =
        create_registered_node(NODE_NAME, input.node_uid, None, &input, Timestamp::now()).unwrap();
    (StatusCode::CREATED, Json(node)).into_response()
}

async fn on_heartbeat(
    State(script): State<Arc<Script>>,
    Json(_input): Json<NodeHeartbeatInput>,
) -> Response {
    script.heartbeat_calls.fetch_add(1, Ordering::SeqCst);
    if script.hang_heartbeat.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
    let next = script.heartbeat.lock().unwrap().pop_front();
    if let Some(code) = next {
        return failure(code);
    }
    script.accepted_heartbeats.fetch_add(1, Ordering::SeqCst);
    Json(NodeHeartbeatResponse {
        phase: NodePhase::Pending,
        resource_version: ResourceVersion(1),
        next_heartbeat_secs: 1,
        server_time: Timestamp::now(),
    })
    .into_response()
}

struct Fixture {
    script: Arc<Script>,
    shutting_down: Arc<AtomicBool>,
    task: JoinHandle<rustora_core::Result<()>>,
    _server: oneshot::Sender<()>,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn start(
        register: &[u16],
        heartbeat: &[u16],
        interval_secs: u64,
        hang_heartbeat: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        ensure_crypto_provider();
        let dir = tempfile::tempdir()?;
        let path = |name: &str| dir.path().join(name);
        let (ca, root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let server = root.issue_server_tls_certificate(
            "rustora-control-plane",
            &["localhost".to_owned()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            3600,
        )?;
        let node_uid = Uuid::new_v4();
        let (key_pem, csr_pem) = generate_node_keypair_and_csr(NODE_NAME)?;
        let issued = ca
            .issue_node_certificate(&NodeCertIssueRequest {
                node_name: NODE_NAME.to_owned(),
                node_uid,
                csr_pem,
                requested_ttl_secs: Some(3600),
            })
            .await?;
        std::fs::write(path("client-ca.pem"), ca.issuing_ca_cert_pem())?;
        std::fs::write(path("server-ca.pem"), &server.ca_bundle_pem)?;
        std::fs::write(path("srv.pem"), &server.cert_pem)?;
        std::fs::write(path("srv.key"), server.key_pem.expose_secret())?;
        std::fs::write(path("client.pem"), &issued.leaf_cert_pem)?;
        std::fs::write(path("client.key"), key_pem.expose_secret())?;
        let tls = build_server_tls_config(&TlsConfig {
            enabled: true,
            cert_path: Some(path("srv.pem")),
            key_path: Some(path("srv.key")),
            client_ca_path: Some(path("client-ca.pem")),
            client_cert_mode: Some(ClientCertMode::OptionalVerified),
        })?;

        let script = Arc::new(Script {
            register: Mutex::new(register.iter().copied().collect()),
            heartbeat: Mutex::new(heartbeat.iter().copied().collect()),
            hang_heartbeat: AtomicBool::new(hang_heartbeat),
            ..Script::default()
        });
        let app = Router::new()
            .route("/api/v1alpha1/nodes/{name}/register", put(on_register))
            .route("/api/v1alpha1/nodes/{name}/heartbeat", post(on_heartbeat))
            .with_state(Arc::clone(&script));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base_url = format!("https://localhost:{}", listener.local_addr()?.port());
        let (server_tx, server_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = serve_http(listener, app, Some(tls), async move {
                let _ = server_rx.await;
            })
            .await;
        });

        let client = NodeControlPlaneClient::from_pem_files(
            base_url.clone(),
            NODE_NAME,
            &path("server-ca.pem"),
            &path("client.pem"),
            &path("client.key"),
            Duration::from_secs(30),
        )?;
        let mut config = AgentConfig::local_default(NODE_NAME, dir.path().to_path_buf());
        config.control_plane_url = base_url;
        config.heartbeat_interval_secs = interval_secs;
        config.retry_policy = RetryPolicy {
            max_attempts: 2,
            initial_backoff_ms: 10,
            max_backoff_ms: 20,
            multiplier: 2,
        };
        let shutting_down = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutting_down);
        let task =
            tokio::spawn(async move { run_liveness_loop(client, config, node_uid, flag).await });
        Ok(Self {
            script,
            shutting_down,
            task,
            _server: server_tx,
            _dir: dir,
        })
    }

    async fn wait_for(&self, counter: &AtomicUsize, at_least: usize) {
        let deadline = Instant::now() + WAIT;
        while counter.load(Ordering::SeqCst) < at_least {
            assert!(!self.task.is_finished(), "liveness loop ended early");
            assert!(Instant::now() < deadline, "timed out waiting for worker");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stopped_with(self) -> ErrorCode {
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("liveness loop should stop")
            .expect("liveness task should not panic")
            .expect_err("liveness loop should stop with an error")
            .code()
    }

    /// Requests shutdown and returns how long the loop took to finish cleanly.
    async fn shut_down(self) -> Duration {
        let started = Instant::now();
        self.shutting_down.store(true, Ordering::Release);
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("liveness loop should stop")
            .expect("liveness task should not panic")
            .expect("shutdown should be clean");
        started.elapsed()
    }
}

#[tokio::test]
async fn registration_recovers_after_outage_longer_than_one_retry_burst() -> TestResult {
    // Five failures exceed max_attempts = 2 twice over.
    let fixture = Fixture::start(&[503; 5], &[], 1, false).await?;
    fixture
        .wait_for(&fixture.script.accepted_heartbeats, 1)
        .await;
    assert_eq!(fixture.script.register_calls.load(Ordering::SeqCst), 6);
    fixture.shut_down().await;
    Ok(())
}

#[tokio::test]
async fn registration_retries_after_concurrent_update_conflict() -> TestResult {
    let fixture = Fixture::start(&[CONCURRENT_UPDATE], &[], 1, false).await?;
    fixture
        .wait_for(&fixture.script.accepted_heartbeats, 1)
        .await;
    assert_eq!(fixture.script.register_calls.load(Ordering::SeqCst), 2);
    fixture.shut_down().await;
    Ok(())
}

#[tokio::test]
async fn permanent_registration_rejections_stop_without_retry() -> TestResult {
    for (status, code) in [
        (400, ErrorCode::InvalidArgument),
        (401, ErrorCode::Unauthenticated),
        (403, ErrorCode::PermissionDenied),
        (409, ErrorCode::Conflict),
    ] {
        let fixture = Fixture::start(&[status], &[], 1, false).await?;
        let script = Arc::clone(&fixture.script);
        assert_eq!(fixture.stopped_with().await, code, "status {status}");
        assert_eq!(script.register_calls.load(Ordering::SeqCst), 1);
        assert_eq!(script.heartbeat_calls.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[tokio::test]
async fn rejected_or_revoked_heartbeat_stops_the_loop() -> TestResult {
    for (status, code) in [
        (401, ErrorCode::Unauthenticated),
        (403, ErrorCode::PermissionDenied),
        (409, ErrorCode::Conflict),
    ] {
        let fixture = Fixture::start(&[], &[status], 1, false).await?;
        let script = Arc::clone(&fixture.script);
        assert_eq!(fixture.stopped_with().await, code, "status {status}");
        assert_eq!(script.heartbeat_calls.load(Ordering::SeqCst), 1);
        assert_eq!(script.register_calls.load(Ordering::SeqCst), 1);
    }
    Ok(())
}

#[tokio::test]
async fn heartbeat_survives_outage_and_reregisters_when_node_is_missing() -> TestResult {
    let fixture = Fixture::start(&[], &[503, 404], 1, false).await?;
    fixture
        .wait_for(&fixture.script.accepted_heartbeats, 1)
        .await;
    assert_eq!(fixture.script.register_calls.load(Ordering::SeqCst), 2);
    fixture.shut_down().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_interrupts_a_long_heartbeat_wait() -> TestResult {
    let fixture = Fixture::start(&[], &[], 300, false).await?;
    fixture.wait_for(&fixture.script.register_calls, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(fixture.shut_down().await < Duration::from_secs(5));
    Ok(())
}

#[tokio::test]
async fn shutdown_interrupts_an_in_flight_heartbeat() -> TestResult {
    let fixture = Fixture::start(&[], &[], 1, true).await?;
    fixture.wait_for(&fixture.script.heartbeat_calls, 1).await;
    assert!(fixture.shut_down().await < Duration::from_secs(5));
    Ok(())
}
