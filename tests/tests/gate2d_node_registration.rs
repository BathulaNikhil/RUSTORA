//! Gate 2D node registration, heartbeat, health, operator reads, and worker client.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::many_single_char_names
)]

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use futures_util::future::try_join_all;
use http::{Request, StatusCode};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_api::{ApiState, EnrollmentService, build_router, serve_http};
use rustora_controller::{ControllerManager, ManagerConfig, NodeHealthController};
use rustora_core::{
    ClientCertMode, Node, NodeHeartbeatInput, NodePhase, NodeRegistrationInput, NodeResources,
    NodeSystemInfo, RustoraError, TlsConfig, mark_node_revoked,
};
use rustora_node_agent::{AgentConfig, NodeControlPlaneClient, run_liveness_loop};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, AuditEvent, AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy,
    ClientCertAuthenticator, ClusterRole, ClusterRoleBinding, EnrollmentRecord, EnrollmentState,
    IssuedCertificateRecord, LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority,
    NodeIdentity, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy, RevocationLookup, Subject,
    WorkerCertificateDirectory, auth_now_unix, build_client_tls_config, build_server_tls_config,
    ensure_crypto_provider, generate_node_keypair_and_csr, verify_node_certificate_der,
};
use rustora_state::{CompareAndSwap, LeaderElectionConfig, LeaderElector, StateStore};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_rustls::TlsConnector;
use tower::ServiceExt;
use uuid::Uuid;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Default)]
struct RecordingAudit {
    events: std::sync::Mutex<Vec<AuditEvent>>,
}

#[async_trait]
impl AuditSink for RecordingAudit {
    async fn record(&self, event: &AuditEvent) -> rustora_core::Result<()> {
        if let Ok(mut g) = self.events.lock() {
            g.push(event.clone());
        }
        Ok(())
    }
}

struct SeededWorker {
    identity: NodeIdentity,
    leaf_pem: String,
    leaf_key_pem: String,
    serial_hex: String,
}

struct Harness {
    store: Arc<dyn StateStore>,
    svc: EnrollmentService,
    authenticator: Arc<ClientCertAuthenticator>,
    ca: Arc<LocalClusterCa>,
    root: rustora_security::RootCaBundle,
    audit: Arc<RecordingAudit>,
    issuing_ca_der: Vec<u8>,
    keyspace: rustora_state::Keyspace,
    cfg: rustora_state::EtcdConfig,
}

struct LiveTlsApp {
    addr: std::net::SocketAddr,
    shutdown: oneshot::Sender<()>,
    dir: tempfile::TempDir,
    server_ca_path: std::path::PathBuf,
}

fn pem_to_der(pem: &str) -> rustora_core::Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| RustoraError::internal(format!("pem parse: {e}")))
}

/// Builds the enrollment service and worker authenticator on top of `store`.
fn worker_auth(
    store: &Arc<dyn StateStore>,
    keyspace: &rustora_state::Keyspace,
    ca: &Arc<LocalClusterCa>,
    audit: &Arc<RecordingAudit>,
) -> rustora_core::Result<(EnrollmentService, Arc<ClientCertAuthenticator>)> {
    let audited = Arc::new(AuditedNodeCa::new(
        Arc::clone(ca) as Arc<dyn NodeCertificateAuthority>,
        Arc::clone(audit) as Arc<dyn AuditSink>,
    ));
    let svc = EnrollmentService::new(
        Arc::clone(store),
        keyspace.clone(),
        audited,
        Arc::clone(audit) as Arc<dyn AuditSink>,
        BootstrapTokenPolicy::default(),
    )?;
    let authenticator = Arc::new(ClientCertAuthenticator::new(
        pem_to_der(ca.issuing_ca_cert_pem())?,
        Arc::new(svc.clone()) as Arc<dyn WorkerCertificateDirectory>,
        Arc::new(svc.clone()) as Arc<dyn RevocationLookup>,
        Arc::clone(audit) as Arc<dyn AuditSink>,
    )?);
    Ok((svc, authenticator))
}

async fn build_harness(label: &str) -> rustora_core::Result<Harness> {
    let metrics = PlatformMetrics::new(label);
    let (store, cfg) = common::connect_real_etcd(label, metrics).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
    let audit = Arc::new(RecordingAudit::default());
    let (ca, root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
    let ca = Arc::new(ca);
    let issuing_ca_der = pem_to_der(ca.issuing_ca_cert_pem())?;
    let (svc, authenticator) = worker_auth(&store, &keyspace, &ca, &audit)?;
    Ok(Harness {
        store,
        svc,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
        keyspace,
        cfg,
    })
}

async fn seed_worker(h: &Harness, node_name: &str) -> rustora_core::Result<SeededWorker> {
    let identity = NodeIdentity::new(node_name, Uuid::new_v4())?;
    seed_worker_identity(h, identity).await
}

async fn seed_worker_identity(
    h: &Harness,
    identity: NodeIdentity,
) -> rustora_core::Result<SeededWorker> {
    let node_name = identity.node_name();
    let (key_pem, csr_pem) = generate_node_keypair_and_csr(node_name)?;
    let issued =
        h.ca.issue_node_certificate(&NodeCertIssueRequest {
            node_name: node_name.to_owned(),
            node_uid: identity.node_uid(),
            csr_pem: csr_pem.clone(),
            requested_ttl_secs: Some(3600),
        })
        .await?;
    let leaf_der = pem_to_der(&issued.leaf_cert_pem)?;
    let verified = verify_node_certificate_der(
        &leaf_der,
        Some(&h.issuing_ca_der),
        Some(&identity),
        None,
        auth_now_unix(),
    )?;
    let enrollment_id = Uuid::new_v4();
    let now = auth_now_unix();
    let enrollment = EnrollmentRecord {
        enrollment_id,
        token_id: "a".repeat(32),
        node_name: node_name.to_owned(),
        node_uid: identity.node_uid(),
        csr_pem,
        csr_spki_sha256_hex: verified.public_key_sha256_hex.clone(),
        poll_token_sha256_hex: "b".repeat(64),
        auto_approve_effective: false,
        state: EnrollmentState::Issued,
        created_at_unix: now,
        updated_at_unix: now,
        expires_at_unix: now + 3600,
        issued_serial_hex: Some(issued.serial_hex.clone()),
        issued_not_before_unix: Some(issued.not_before_unix),
        issued_not_after_unix: Some(issued.not_after_unix),
        issued_cert_chain_pem: Some(issued.cert_chain_pem.clone()),
        issued_ca_bundle_pem: Some(issued.ca_bundle_pem.clone()),
        decision_by: Some("admin@rustora.io".to_owned()),
        decision_reason: Some("gate2d".to_owned()),
        previous_serial_hex: None,
        previous_serial_valid_until_unix: None,
        rotation_generation: 0,
    };
    h.store
        .put(
            &h.svc.enrollment_key(enrollment_id)?,
            serde_json::to_vec(&enrollment).map_err(|e| RustoraError::internal(e.to_string()))?,
            CompareAndSwap::MustNotExist,
        )
        .await?;
    h.svc
        .persist_issued_certificate_unique(&IssuedCertificateRecord {
            serial_hex: issued.serial_hex,
            node_name: node_name.to_owned(),
            node_uid: identity.node_uid(),
            enrollment_id,
            spki_sha256_hex: verified.public_key_sha256_hex,
            issuer_serial_hex: h.ca.issuing_ca_metadata().serial_hex.clone(),
            not_before_unix: issued.not_before_unix,
            not_after_unix: issued.not_after_unix,
            issued_at_unix: now,
        })
        .await?;
    Ok(SeededWorker {
        identity,
        leaf_pem: issued.leaf_cert_pem,
        leaf_key_pem: key_pem.expose_secret().clone(),
        serial_hex: verified.serial_hex,
    })
}

async fn spawn_server(h: &Harness) -> std::result::Result<LiveTlsApp, Box<dyn std::error::Error>> {
    spawn_server_with_store(h, true).await
}

async fn spawn_server_with_store(
    h: &Harness,
    attach_store: bool,
) -> std::result::Result<LiveTlsApp, Box<dyn std::error::Error>> {
    let auth = (h.svc.clone(), Arc::clone(&h.authenticator));
    let store = attach_store.then(|| Arc::clone(&h.store));
    spawn_server_from(h, auth, store, Duration::from_secs(10)).await
}

async fn spawn_server_from(
    h: &Harness,
    (svc, authenticator): (EnrollmentService, Arc<ClientCertAuthenticator>),
    store: Option<Arc<dyn StateStore>>,
    request_timeout: Duration,
) -> std::result::Result<LiveTlsApp, Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let dir = tempdir()?;
    let server = h.root.issue_server_tls_certificate(
        "rustora-control-plane",
        &["localhost".to_owned()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        3600,
    )?;
    let client_ca_path = dir.path().join("client-ca.pem");
    let server_ca_path = dir.path().join("server-ca.pem");
    let srv_cert = dir.path().join("srv.pem");
    let srv_key = dir.path().join("srv.key");
    std::fs::write(&client_ca_path, h.ca.issuing_ca_cert_pem())?;
    std::fs::write(&server_ca_path, &server.ca_bundle_pem)?;
    std::fs::write(&srv_cert, &server.cert_pem)?;
    std::fs::write(&srv_key, server.key_pem.expose_secret())?;
    let tls = build_server_tls_config(&TlsConfig {
        enabled: true,
        cert_path: Some(srv_cert),
        key_path: Some(srv_key),
        client_ca_path: Some(client_ca_path),
        client_cert_mode: Some(ClientCertMode::OptionalVerified),
    })?;
    let metrics = PlatformMetrics::new("g2d-http");
    let mut state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&h.audit) as Arc<dyn AuditSink>)
        .with_client_cert_authenticator(authenticator)
        .with_enrollment_service(svc);
    if let Some(store) = store {
        state = state.with_state_store(store, h.keyspace.clone());
    }
    let app = build_router(state, request_timeout);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_http(listener, app, Some(tls), async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    Ok(LiveTlsApp {
        addr,
        shutdown: shutdown_tx,
        dir,
        server_ca_path,
    })
}

async fn tls_http(
    connector: &TlsConnector,
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &str,
) -> std::result::Result<(u16, String), Box<dyn std::error::Error>> {
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra_headers}\r\n"
    );
    tls.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, text))
}

async fn operator_get(app: &Router, token: Option<&str>, uri: &str) -> TestResult<(u16, String)> {
    let mut request = Request::builder().uri(uri);
    if let Some(token) = token {
        request = request.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let resp = app.clone().oneshot(request.body(Body::empty())?).await?;
    let status = resp.status().as_u16();
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 64).await?;
    Ok((status, String::from_utf8(body.to_vec())?))
}

fn json_headers(body: &str) -> String {
    format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn http_body(raw: &str) -> &str {
    raw.split("\r\n\r\n").nth(1).unwrap_or("")
}

fn sample_resources() -> NodeResources {
    NodeResources {
        cpu_millicores: 2000,
        memory_bytes: 4 * 1024 * 1024 * 1024,
        ephemeral_storage_bytes: 20 * 1024 * 1024 * 1024,
        max_pods: 50,
    }
}

fn sample_system_info() -> NodeSystemInfo {
    NodeSystemInfo {
        os: "linux".to_owned(),
        architecture: "x86_64".to_owned(),
        kernel_version: "6.8.0".to_owned(),
        cgroup_version: "v2".to_owned(),
        runtime_name: "unreported".to_owned(),
        runtime_version: "unreported".to_owned(),
        agent_version: "0.1.0".to_owned(),
    }
}

fn registration_json(uid: Uuid) -> String {
    json!({
        "nodeUid": uid,
        "labels": {},
        "annotations": {},
        "systemInfo": sample_system_info(),
        "capacity": sample_resources(),
        "allocatable": sample_resources(),
        "conditions": [{
            "type": "Ready",
            "status": "True",
            "observedGeneration": 0,
            "reason": "WorkerClaim",
            "message": "untrusted",
            "lastTransitionTime": "2026-12-22T00:00:00Z"
        }]
    })
    .to_string()
}

fn heartbeat_json(uid: Uuid) -> String {
    json!({
        "nodeUid": uid,
        "capacity": sample_resources(),
        "allocatable": sample_resources(),
        "conditions": [{
            "type": "Ready",
            "status": "True",
            "observedGeneration": 0,
            "reason": "WorkerClaim",
            "message": "untrusted",
            "lastTransitionTime": "2026-12-22T00:00:00Z"
        }],
        "runningContainers": 3
    })
    .to_string()
}

fn worker_tls(
    live: &LiveTlsApp,
    worker: &SeededWorker,
) -> std::result::Result<TlsConnector, Box<dyn std::error::Error>> {
    let cert = live
        .dir
        .path()
        .join(format!("{}.pem", worker.identity.node_name()));
    let key = live
        .dir
        .path()
        .join(format!("{}.key", worker.identity.node_name()));
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    Ok(TlsConnector::from(build_client_tls_config(
        &live.server_ca_path,
        Some(&cert),
        Some(&key),
    )?))
}

async fn load_node(h: &Harness, name: &str) -> rustora_core::Result<Option<Node>> {
    let key = h.keyspace.catalog_resource_key("Node", None, name)?;
    let Some(stored) = h.store.get(&key).await? else {
        return Ok(None);
    };
    let node: Node = serde_json::from_slice(&stored.payload)
        .map_err(|_| RustoraError::internal("stored Node JSON was invalid"))?;
    Ok(Some(node))
}

fn operator_rbac() -> RbacPolicy {
    RbacPolicy {
        roles: vec![],
        role_bindings: vec![],
        cluster_roles: vec![ClusterRole {
            name: "node-reader".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["nodes.rustora.io".to_owned()],
                resources: vec!["nodes".to_owned()],
                verbs: vec![Action::Get, Action::List],
            }],
        }],
        cluster_role_bindings: vec![ClusterRoleBinding {
            name: "bind-node-readers".to_owned(),
            cluster_role_name: "node-reader".to_owned(),
            subjects: vec![Subject::user("ops@rustora.io")],
        }],
    }
}

fn operator_and_generic_rbac() -> RbacPolicy {
    let mut policy = operator_rbac();
    policy.cluster_roles.push(ClusterRole {
        name: "generic-reader".to_owned(),
        rules: vec![PolicyRule {
            api_groups: vec!["*".to_owned()],
            resources: vec!["*".to_owned()],
            verbs: vec![Action::Get, Action::List],
        }],
    });
    policy.cluster_role_bindings.push(ClusterRoleBinding {
        name: "bind-generic-readers".to_owned(),
        cluster_role_name: "generic-reader".to_owned(),
        subjects: vec![Subject::group("platform-admins")],
    });
    policy
}

#[test]
fn worker_agent_crate_cannot_depend_on_etcd() {
    let manifest = include_str!("../../crates/rustora-node-agent/Cargo.toml");
    assert!(!manifest.contains("rustora-state"));
    assert!(!manifest.contains("etcd-client"));
    let client = include_str!("../../crates/rustora-node-agent/src/client.rs");
    assert!(!client.contains("rustora_state"));
    assert!(!client.contains("etcd_client"));
    assert!(!client.contains("EtcdStateStore"));
}

#[tokio::test]
async fn operator_node_list_requires_oidc() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("g2d-unauth"),
        ),
        Duration::from_secs(10),
    );
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/nodes")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

/// No `StateStore` is attached, so a list request that passes authn, authz, and input
/// validation ends in 503. That separates each earlier rejection without needing etcd.
#[tokio::test]
async fn operator_node_list_validates_pagination_after_authorization()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let reader = oidc.issue_token("ops@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let stranger = oidc.issue_token("nope@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("g2d-page"),
        )
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(operator_rbac()))),
        Duration::from_secs(10),
    );
    let overlong = format!("continueToken={}", "a".repeat(1025));
    for (token, query, expected) in [
        (None, "continueToken=", StatusCode::UNAUTHORIZED),
        (Some(&stranger), "continueToken=", StatusCode::FORBIDDEN),
        (Some(&reader), "continueToken=", StatusCode::BAD_REQUEST),
        (Some(&reader), overlong.as_str(), StatusCode::BAD_REQUEST),
        (Some(&reader), "limit=0", StatusCode::BAD_REQUEST),
        (
            Some(&reader),
            "limit=1&continueToken=a",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let mut request = Request::builder().uri(format!("/api/v1alpha1/nodes?{query}"));
        if let Some(token) = token {
            request = request.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let resp = app.clone().oneshot(request.body(Body::empty())?).await?;
        assert_eq!(resp.status(), expected, "query={query}");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_register_heartbeat_lifecycle_and_security()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("g2d-life").await?;
    let worker = seed_worker(&h, "g2d-worker-a").await?;
    let other = seed_worker(&h, "g2d-worker-b").await?;
    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    let other_connector = worker_tls(&live, &other)?;
    let anon = TlsConnector::from(build_client_tls_config(&live.server_ca_path, None, None)?);

    let (status, body) = tls_http(
        &anon,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-worker-a/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 401, "anon register body={body}");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-worker-b/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 403, "cross-node register body={body}");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-worker-a/register",
        "Content-Type: application/json\r\nContent-Length: 1\r\n\r\n{",
    )
    .await?;
    assert_eq!(status, 400, "invalid json body={body}");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-worker-a/register",
        &json_headers(&registration_json(other.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 403, "uid mismatch body={body}");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-worker-a/heartbeat",
        &json_headers(&heartbeat_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 404, "unknown heartbeat body={body}");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-worker-a/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 201, "first register body={body}");
    let created: Value = serde_json::from_str(http_body(&body))?;
    assert_eq!(created["kind"], "Node");
    assert_eq!(created["status"]["phase"], "Pending");
    assert_eq!(created["status"]["heartbeatLive"], true);
    assert_ne!(created["status"]["phase"], "Ready");
    let stored = load_node(&h, "g2d-worker-a")
        .await?
        .ok_or("missing stored node")?;
    assert_eq!(stored.metadata.uid, worker.identity.node_uid());
    let key = h
        .keyspace
        .catalog_resource_key("Node", None, "g2d-worker-a")?;
    let expected_suffix = "/nodes.rustora.io/nodes/cluster/g2d-worker-a";
    assert!(
        key.as_str().ends_with(expected_suffix),
        "key={}",
        key.as_str()
    );

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-worker-a/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "reconnect body={body}");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-worker-a/heartbeat",
        &json_headers(&heartbeat_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "heartbeat body={body}");
    let hb: Value = serde_json::from_str(http_body(&body))?;
    assert_eq!(hb["phase"], "Pending");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-worker-a/heartbeat",
        &json_headers(&heartbeat_json(other.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 403, "heartbeat uid mismatch body={body}");

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/g2d-worker-a",
        "\r\n",
    )
    .await?;
    assert_eq!(
        status, 401,
        "worker must not read operator Node get body={body}"
    );
    let after = load_node(&h, "g2d-worker-a")
        .await?
        .ok_or("missing node after heartbeat")?;
    let status_after = after.status.as_ref().ok_or("missing status")?;
    assert_eq!(status_after.phase, NodePhase::Pending);
    assert_eq!(status_after.running_containers, 3);
    assert_eq!(after.spec.node_uid, worker.identity.node_uid());
    assert!(status_after.heartbeat_live);
    let hb_at = status_after
        .last_heartbeat_time
        .ok_or("missing lastHeartbeatTime")?;
    let age = jiff::Timestamp::now()
        .as_second()
        .saturating_sub(hb_at.as_second());
    assert!(
        age <= 30,
        "server heartbeat timestamp is not recent: {age}s"
    );

    let hb_headers = json_headers(&heartbeat_json(worker.identity.node_uid()));
    let (a, b) = tokio::join!(
        tls_http(
            &connector,
            live.addr,
            "POST",
            "/api/v1alpha1/nodes/g2d-worker-a/heartbeat",
            &hb_headers,
        ),
        tls_http(
            &connector,
            live.addr,
            "POST",
            "/api/v1alpha1/nodes/g2d-worker-a/heartbeat",
            &hb_headers,
        )
    );
    assert_eq!(a?.0, 200);
    assert_eq!(b?.0, 200);

    let conflict_identity = NodeIdentity::new("g2d-worker-a", Uuid::new_v4())?;
    let conflict = seed_worker_identity(&h, conflict_identity).await?;
    let conflict_tls = worker_tls(&live, &conflict)?;
    let (status, body) = tls_http(
        &conflict_tls,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-worker-a/register",
        &json_headers(&registration_json(conflict.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 409, "uid conflict body={body}");
    let unchanged = load_node(&h, "g2d-worker-a")
        .await?
        .ok_or("node missing after conflict")?;
    assert_eq!(unchanged.spec.node_uid, worker.identity.node_uid());

    let (status, _) = tls_http(
        &other_connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes",
        "",
    )
    .await?;
    assert_ne!(status, 200, "worker must not list operator nodes");

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_operator_reads_revocation_and_health()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("g2d-ops").await?;
    let worker = seed_worker(&h, "g2d-ops-worker").await?;
    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-ops-worker/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 201, "{body}");
    let second = seed_worker(&h, "g2d-ops-worker-b").await?;
    let second_tls = worker_tls(&live, &second)?;
    let (status, body) = tls_http(
        &second_tls,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-ops-worker-b/register",
        &json_headers(&registration_json(second.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 201, "second register body={body}");

    let oidc = common::TestOidcIssuer::generate()?;
    let reader = oidc.issue_token("ops@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let stranger = oidc.issue_token("nope@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("g2d-ops-http"),
        )
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(operator_and_generic_rbac())))
        .with_state_store(Arc::clone(&h.store), h.keyspace.clone()),
        Duration::from_secs(10),
    );
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/nodes")
                .header(http::header::AUTHORIZATION, format!("Bearer {stranger}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/nodes?limit=10")
                .header(http::header::AUTHORIZATION, format!("Bearer {reader}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(listed.into_body(), 1024 * 64).await?)?;
    assert!(
        listed_json["items"]
            .as_array()
            .is_some_and(|items| items.len() >= 2)
    );
    assert!(listed_json.to_string().find("BEGIN CERTIFICATE").is_none());
    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/nodes?limit=1")
                .header(http::header::AUTHORIZATION, format!("Bearer {reader}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(page.status(), StatusCode::OK);
    let page_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(page.into_body(), 1024 * 64).await?)?;
    assert_eq!(page_json["items"].as_array().map(Vec::len), Some(1));
    let continue_token = page_json["continueToken"]
        .as_str()
        .ok_or("missing continueToken")?;
    let next = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1alpha1/nodes?limit=1&continueToken={}",
                    continue_token.replace('/', "%2F")
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {reader}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(next.status(), StatusCode::OK);
    let next_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(next.into_body(), 1024 * 64).await?)?;
    assert_eq!(next_json["items"].as_array().map(Vec::len), Some(1));
    let first_name = page_json["items"][0]["metadata"]["name"].clone();
    let second_name = next_json["items"][0]["metadata"]["name"].clone();
    assert_ne!(first_name, second_name, "page 2 repeated page 1");

    let mut names = vec![first_name];
    let mut token = Some(continue_token.to_owned());
    while let Some(current) = token {
        let uri = format!(
            "/api/v1alpha1/nodes?limit=1&continueToken={}",
            current.replace('/', "%2F")
        );
        let (status, body) = operator_get(&app, Some(&reader), &uri).await?;
        assert_eq!(status, 200, "{body}");
        let json: Value = serde_json::from_str(&body)?;
        let items = json["items"].as_array().ok_or("missing items")?;
        names.extend(items.iter().map(|item| item["metadata"]["name"].clone()));
        assert!(
            names.len() <= 2,
            "pagination returned extra nodes: {names:?}"
        );
        token = json["continueToken"].as_str().map(str::to_owned);
    }
    assert_eq!(names, ["g2d-ops-worker", "g2d-ops-worker-b"]);

    for (token, expected) in [(None, 401), (Some(stranger.as_str()), 403)] {
        let (status, body) =
            operator_get(&app, token, "/api/v1alpha1/nodes/g2d-ops-worker").await?;
        assert_eq!(status, expected, "get by name body={body}");
    }
    let generic = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/resources/nodes")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(generic.status(), StatusCode::BAD_REQUEST);
    let generic_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(generic.into_body(), 1024 * 64).await?)?;
    assert_eq!(generic_json["message"], "typed API required");
    let got = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/nodes/g2d-ops-worker")
                .header(http::header::AUTHORIZATION, format!("Bearer {reader}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(got.status(), StatusCode::OK);
    let missing = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/nodes/does-not-exist")
                .header(http::header::AUTHORIZATION, format!("Bearer {reader}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let key = h
        .keyspace
        .catalog_resource_key("Node", None, "g2d-ops-worker")?;
    let stored = h.store.get(&key).await?.ok_or("missing node")?;
    let mut node: Node = serde_json::from_slice(&stored.payload)?;
    let stale_at = jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_secs(120))
        .map_err(|e| e.to_string())?;
    node.status.as_mut().ok_or("status")?.last_heartbeat_time = Some(stale_at);
    h.store
        .put(
            &key,
            serde_json::to_vec(&node)?,
            CompareAndSwap::ExpectedVersion(stored.resource_version),
        )
        .await?;

    let election_name = "g2d-health";
    let mut leader_cfg = LeaderElectionConfig::new(election_name, "g2d-leader");
    leader_cfg.keyspace_prefix = h.cfg.keyspace_prefix.clone();
    leader_cfg.lease_ttl_secs = 4;
    let etcd =
        rustora_state::EtcdStateStore::connect(h.cfg.clone(), PlatformMetrics::new("g2d-elect"))
            .await?;
    let handle = LeaderElector::start(&etcd, leader_cfg)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while !handle.is_leader() {
        if tokio::time::Instant::now() >= deadline {
            return Err("leader election timed out".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(h.keyspace.clone(), election_name)?);
    manager.register(Arc::new(NodeHealthController::with_grace_secs(1)));
    let manager_task = manager.start(
        Arc::clone(&h.store),
        PlatformMetrics::new("g2d-health"),
        handle.subscribe(),
        shutdown_rx,
    );
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let current = load_node(&h, "g2d-ops-worker")
            .await?
            .ok_or("node disappeared")?;
        if current
            .status
            .as_ref()
            .is_some_and(|s| s.phase == NodePhase::Unknown && !s.heartbeat_live)
        {
            break;
        }
        if tokio::time::Instant::now() >= wait_deadline {
            return Err("stale node did not become Unknown".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-ops-worker/heartbeat",
        &json_headers(&heartbeat_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "recovery heartbeat body={body}");
    let recovered = load_node(&h, "g2d-ops-worker")
        .await?
        .ok_or("missing recovered")?;
    assert_eq!(
        recovered.status.as_ref().ok_or("status")?.phase,
        NodePhase::Pending
    );

    let stored = h.store.get(&key).await?.ok_or("missing before revoke")?;
    let current: Node = serde_json::from_slice(&stored.payload)?;
    let revoked = mark_node_revoked(&current, jiff::Timestamp::now())?;
    h.store
        .put(
            &key,
            serde_json::to_vec(&revoked)?,
            CompareAndSwap::ExpectedVersion(stored.resource_version),
        )
        .await?;
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-ops-worker/heartbeat",
        &json_headers(&heartbeat_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 409, "revoked heartbeat body={body}");
    let still = load_node(&h, "g2d-ops-worker")
        .await?
        .ok_or("tombstone missing")?;
    assert_eq!(
        still.status.as_ref().ok_or("status")?.phase,
        NodePhase::Revoked
    );

    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_worker_client_registers_without_etcd()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("g2d-client").await?;
    let worker = seed_worker(&h, "g2d-client-worker").await?;
    let live = spawn_server(&h).await?;
    let cert = live.dir.path().join("client.pem");
    let key = live.dir.path().join("client.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let client = NodeControlPlaneClient::from_pem_files(
        format!("https://localhost:{}", live.addr.port()),
        "g2d-client-worker",
        &live.server_ca_path,
        &cert,
        &key,
        Duration::from_secs(5),
    )?;
    let input = NodeRegistrationInput {
        node_uid: worker.identity.node_uid(),
        labels: std::collections::BTreeMap::default(),
        annotations: std::collections::BTreeMap::default(),
        system_info: sample_system_info(),
        capacity: sample_resources(),
        allocatable: sample_resources(),
        conditions: Vec::new(),
    };
    let (status, node) = client.register(&input).await?;
    assert_eq!(status, 201);
    assert_eq!(
        node.status.as_ref().ok_or("status")?.phase,
        NodePhase::Pending
    );
    let hb = NodeHeartbeatInput {
        node_uid: worker.identity.node_uid(),
        capacity: sample_resources(),
        allocatable: sample_resources(),
        conditions: Vec::new(),
        running_containers: 0,
    };
    let response = client.heartbeat(&hb).await?;
    assert_eq!(response.phase, NodePhase::Pending);

    let mut config = AgentConfig::local_default("g2d-client-worker", live.dir.path().to_path_buf());
    config.control_plane_url = format!("https://localhost:{}", live.addr.port());
    config.heartbeat_interval_secs = 1;
    let shutting_down = Arc::new(AtomicBool::new(false));
    let loop_client = client.clone();
    let loop_flag = Arc::clone(&shutting_down);
    let uid = worker.identity.node_uid();
    let loop_task =
        tokio::spawn(async move { run_liveness_loop(loop_client, config, uid, loop_flag).await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(node) = load_node(&h, "g2d-client-worker").await?
            && node
                .status
                .as_ref()
                .and_then(|status| status.last_heartbeat_time)
                .is_some()
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            shutting_down.store(true, Ordering::Release);
            return Err("liveness loop did not persist a heartbeat".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    shutting_down.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(5), loop_task)
        .await
        .map_err(|_| "liveness loop did not stop after shutdown")?
        .map_err(|err| err.to_string())?
        .map_err(|err| err.to_string())?;
    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_statestore_unavailable_and_restart_preserve_node()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let unavailable = build_harness("g2d-nostore").await?;
    let unavailable_worker = seed_worker(&unavailable, "g2d-nostore-worker").await?;
    let unavailable_live = spawn_server_with_store(&unavailable, false).await?;
    let unavailable_tls = worker_tls(&unavailable_live, &unavailable_worker)?;
    let (status, body) = tls_http(
        &unavailable_tls,
        unavailable_live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-nostore-worker/register",
        &json_headers(&registration_json(unavailable_worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 503, "missing store body={body}");
    let _ = unavailable_live.shutdown.send(());

    let h = build_harness("g2d-restart").await?;
    let worker = seed_worker(&h, "g2d-restart-worker").await?;
    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-restart-worker/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 201, "{body}");
    let _ = live.shutdown.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let live2 = spawn_server(&h).await?;
    let connector2 = worker_tls(&live2, &worker)?;
    let persisted = load_node(&h, "g2d-restart-worker")
        .await?
        .ok_or("node lost after control-plane restart")?;
    assert_eq!(
        persisted.status.as_ref().ok_or("status")?.phase,
        NodePhase::Pending
    );
    let (status, body) = tls_http(
        &connector2,
        live2.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-restart-worker/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "reconnect after restart body={body}");
    let _ = live2.shutdown.send(());
    Ok(())
}

async fn wait_for_phase(
    h: &Harness,
    name: &str,
    phase: NodePhase,
    timeout: Duration,
) -> std::result::Result<Node, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(node) = load_node(h, name).await?
            && node
                .status
                .as_ref()
                .is_some_and(|status| status.phase == phase)
        {
            return Ok(node);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {name} to become {phase:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

async fn stale_stored_node(
    h: &Harness,
    name: &str,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let key = h.keyspace.catalog_resource_key("Node", None, name)?;
    let stored = h.store.get(&key).await?.ok_or("missing node to stale")?;
    let mut node: Node = serde_json::from_slice(&stored.payload)?;
    let stale_at = jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_secs(120))
        .map_err(|e| e.to_string())?;
    node.status.as_mut().ok_or("status")?.last_heartbeat_time = Some(stale_at);
    h.store
        .put(
            &key,
            serde_json::to_vec(&node)?,
            CompareAndSwap::ExpectedVersion(stored.resource_version),
        )
        .await?;
    Ok(())
}

fn start_health_manager(
    h: &Harness,
    election_name: &str,
    leadership: watch::Receiver<rustora_state::LeadershipState>,
    shutdown: watch::Receiver<bool>,
) -> std::result::Result<tokio::task::JoinHandle<()>, Box<dyn std::error::Error>> {
    let mut manager =
        ControllerManager::new(ManagerConfig::new(h.keyspace.clone(), election_name)?);
    manager.register(Arc::new(NodeHealthController::with_grace_secs(1)));
    Ok(manager.start(
        Arc::clone(&h.store),
        PlatformMetrics::new("g2d-health-race"),
        leadership,
        shutdown,
    ))
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_concurrent_races_revocation_and_reenrollment()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("g2d-race").await?;
    let worker = seed_worker(&h, "g2d-race-worker").await?;
    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    let register_headers = json_headers(&registration_json(worker.identity.node_uid()));
    let (first, second) = tokio::join!(
        tls_http(
            &connector,
            live.addr,
            "PUT",
            "/api/v1alpha1/nodes/g2d-race-worker/register",
            &register_headers,
        ),
        tls_http(
            &connector,
            live.addr,
            "PUT",
            "/api/v1alpha1/nodes/g2d-race-worker/register",
            &register_headers,
        )
    );
    let statuses = [first?.0, second?.0];
    assert!(
        statuses.contains(&201) && statuses.iter().all(|code| *code == 200 || *code == 201),
        "concurrent first registration statuses={statuses:?}"
    );

    let hb_headers = json_headers(&heartbeat_json(worker.identity.node_uid()));
    let (reg, hb) = tokio::join!(
        tls_http(
            &connector,
            live.addr,
            "PUT",
            "/api/v1alpha1/nodes/g2d-race-worker/register",
            &register_headers,
        ),
        tls_http(
            &connector,
            live.addr,
            "POST",
            "/api/v1alpha1/nodes/g2d-race-worker/heartbeat",
            &hb_headers,
        )
    );
    assert_eq!(reg?.0, 200);
    assert_eq!(hb?.0, 200);

    let mut over = sample_resources();
    over.cpu_millicores = sample_resources().cpu_millicores + 1;
    let bad = json!({
        "nodeUid": worker.identity.node_uid(),
        "capacity": sample_resources(),
        "allocatable": over,
        "conditions": [],
        "runningContainers": 1
    })
    .to_string();
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-race-worker/heartbeat",
        &json_headers(&bad),
    )
    .await?;
    assert_eq!(status, 400, "allocatable overflow body={body}");

    let after = load_node(&h, "g2d-race-worker")
        .await?
        .ok_or("missing after mutation checks")?;
    assert_eq!(after.spec.node_uid, worker.identity.node_uid());
    assert_eq!(
        after.status.as_ref().ok_or("status")?.phase,
        NodePhase::Pending
    );
    assert_ne!(
        after.status.as_ref().ok_or("status")?.phase,
        NodePhase::Ready
    );

    stale_stored_node(&h, "g2d-race-worker").await?;
    let election_name = "g2d-race-health";
    let mut leader_cfg = LeaderElectionConfig::new(election_name, "g2d-race-leader");
    leader_cfg.keyspace_prefix = h.cfg.keyspace_prefix.clone();
    leader_cfg.lease_ttl_secs = 4;
    let etcd = rustora_state::EtcdStateStore::connect(
        h.cfg.clone(),
        PlatformMetrics::new("g2d-race-elect"),
    )
    .await?;
    let handle = LeaderElector::start(&etcd, leader_cfg)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while !handle.is_leader() {
        if tokio::time::Instant::now() >= deadline {
            return Err("race leader election timed out".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let manager_task = start_health_manager(&h, election_name, handle.subscribe(), shutdown_rx)?;
    wait_for_phase(
        &h,
        "g2d-race-worker",
        NodePhase::Unknown,
        Duration::from_secs(15),
    )
    .await?;

    let (health_race, heartbeat_race) = tokio::join!(
        stale_stored_node(&h, "g2d-race-worker"),
        tls_http(
            &connector,
            live.addr,
            "POST",
            "/api/v1alpha1/nodes/g2d-race-worker/heartbeat",
            &hb_headers,
        )
    );
    health_race?;
    assert_eq!(heartbeat_race?.0, 200);
    let raced = load_node(&h, "g2d-race-worker")
        .await?
        .ok_or("missing after heartbeat/health race")?;
    assert_ne!(
        raced.status.as_ref().ok_or("status")?.phase,
        NodePhase::Revoked
    );
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-race-worker/heartbeat",
        &hb_headers,
    )
    .await?;
    assert_eq!(status, 200, "recovery after race body={body}");
    wait_for_phase(
        &h,
        "g2d-race-worker",
        NodePhase::Pending,
        Duration::from_secs(5),
    )
    .await?;

    let key = h
        .keyspace
        .catalog_resource_key("Node", None, "g2d-race-worker")?;
    let stored = h
        .store
        .get(&key)
        .await?
        .ok_or("missing before revoke race")?;
    let current: Node = serde_json::from_slice(&stored.payload)?;
    let revoked = mark_node_revoked(&current, jiff::Timestamp::now())?;
    let revoke_put = h.store.put(
        &key,
        serde_json::to_vec(&revoked)?,
        CompareAndSwap::ExpectedVersion(stored.resource_version),
    );
    let (revoke_result, heartbeat_during_revoke) = tokio::join!(
        revoke_put,
        tls_http(
            &connector,
            live.addr,
            "POST",
            "/api/v1alpha1/nodes/g2d-race-worker/heartbeat",
            &hb_headers,
        )
    );
    let _ = revoke_result;
    let _ = heartbeat_during_revoke;
    let stored = h.store.get(&key).await?.ok_or("tombstone missing")?;
    let current: Node = serde_json::from_slice(&stored.payload)?;
    if current
        .status
        .as_ref()
        .is_none_or(|status| status.phase != NodePhase::Revoked)
    {
        let revoked = mark_node_revoked(&current, jiff::Timestamp::now())?;
        h.store
            .put(
                &key,
                serde_json::to_vec(&revoked)?,
                CompareAndSwap::ExpectedVersion(stored.resource_version),
            )
            .await?;
    }
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-race-worker/heartbeat",
        &hb_headers,
    )
    .await?;
    assert_eq!(status, 409, "revoked heartbeat body={body}");
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-race-worker/register",
        &register_headers,
    )
    .await?;
    assert_eq!(
        status, 409,
        "same-cert re-register after revoke body={body}"
    );
    let tombstone = load_node(&h, "g2d-race-worker")
        .await?
        .ok_or("tombstone lost")?;
    assert_eq!(
        tombstone.status.as_ref().ok_or("status")?.phase,
        NodePhase::Revoked
    );

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let reenrolled = seed_worker_identity(&h, worker.identity.clone()).await?;
    let new_tls = worker_tls(&live, &reenrolled)?;
    let (status, body) = tls_http(
        &new_tls,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-race-worker/register",
        &json_headers(&registration_json(reenrolled.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "re-enrollment register body={body}");
    let restored = load_node(&h, "g2d-race-worker")
        .await?
        .ok_or("missing after re-enrollment")?;
    assert_eq!(
        restored.status.as_ref().ok_or("status")?.phase,
        NodePhase::Pending
    );

    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    handle.shutdown().await;
    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_leader_failover_and_compaction_relist()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("g2d-failover").await?;
    let worker = seed_worker(&h, "g2d-fail-worker").await?;
    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-fail-worker/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 201, "{body}");

    let election_name = "g2d-fail-health";
    let mut cfg_a = LeaderElectionConfig::new(election_name, "g2d-fail-a");
    cfg_a.keyspace_prefix = h.cfg.keyspace_prefix.clone();
    cfg_a.lease_ttl_secs = 4;
    let mut cfg_b = LeaderElectionConfig::new(election_name, "g2d-fail-b");
    cfg_b.keyspace_prefix = h.cfg.keyspace_prefix.clone();
    cfg_b.lease_ttl_secs = 4;
    let etcd_a =
        rustora_state::EtcdStateStore::connect(h.cfg.clone(), PlatformMetrics::new("g2d-fail-a"))
            .await?;
    let etcd_b =
        rustora_state::EtcdStateStore::connect(h.cfg.clone(), PlatformMetrics::new("g2d-fail-b"))
            .await?;
    let mut handle_a = Some(LeaderElector::start(&etcd_a, cfg_a)?);
    let mut handle_b = Some(LeaderElector::start(&etcd_b, cfg_b)?);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let leader_a = handle_a
            .as_ref()
            .is_some_and(rustora_state::LeaderElectionHandle::is_leader);
        let leader_b = handle_b
            .as_ref()
            .is_some_and(rustora_state::LeaderElectionHandle::is_leader);
        if leader_a ^ leader_b {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("failover election timed out".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_is_a = handle_a
        .as_ref()
        .is_some_and(rustora_state::LeaderElectionHandle::is_leader);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let follower_sub = if leader_is_a {
        handle_b.as_ref().ok_or("b")?.subscribe()
    } else {
        handle_a.as_ref().ok_or("a")?.subscribe()
    };
    let follower_task = start_health_manager(&h, election_name, follower_sub, shutdown_rx.clone())?;
    stale_stored_node(&h, "g2d-fail-worker").await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let still = load_node(&h, "g2d-fail-worker")
        .await?
        .ok_or("missing during follower")?;
    assert_ne!(
        still.status.as_ref().ok_or("status")?.phase,
        NodePhase::Unknown,
        "follower must not write NodeHealth"
    );

    let leader_sub = if leader_is_a {
        handle_a.as_ref().ok_or("a")?.subscribe()
    } else {
        handle_b.as_ref().ok_or("b")?.subscribe()
    };
    let leader_task = start_health_manager(&h, election_name, leader_sub, shutdown_rx.clone())?;
    wait_for_phase(
        &h,
        "g2d-fail-worker",
        NodePhase::Unknown,
        Duration::from_secs(15),
    )
    .await?;

    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-fail-worker/heartbeat",
        &json_headers(&heartbeat_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    stale_stored_node(&h, "g2d-fail-worker").await?;
    let current = h
        .store
        .get(
            &h.keyspace
                .catalog_resource_key("Node", None, "g2d-fail-worker")?,
        )
        .await?
        .ok_or("missing before compact")?;
    let mut raw = etcd_client::Client::connect(common::etcd_endpoints(), None).await?;
    raw.compact(i64::try_from(current.resource_version.as_u64())?, None)
        .await?;
    wait_for_phase(
        &h,
        "g2d-fail-worker",
        NodePhase::Unknown,
        Duration::from_secs(20),
    )
    .await?;

    if leader_is_a {
        if let Some(handle) = handle_a.take() {
            handle.shutdown().await;
        }
    } else if let Some(handle) = handle_b.take() {
        handle.shutdown().await;
    }
    let failover_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let remaining = handle_a
            .as_ref()
            .is_some_and(rustora_state::LeaderElectionHandle::is_leader)
            || handle_b
                .as_ref()
                .is_some_and(rustora_state::LeaderElectionHandle::is_leader);
        if remaining {
            break;
        }
        if tokio::time::Instant::now() >= failover_deadline {
            return Err("remaining elector did not become leader".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-fail-worker/heartbeat",
        &json_headers(&heartbeat_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "heartbeat after failover body={body}");
    stale_stored_node(&h, "g2d-fail-worker").await?;
    wait_for_phase(
        &h,
        "g2d-fail-worker",
        NodePhase::Unknown,
        Duration::from_secs(20),
    )
    .await?;

    let _ = shutdown_tx.send(true);
    let _ = follower_task.await;
    let _ = leader_task.await;
    if let Some(handle) = handle_a.take() {
        handle.shutdown().await;
    }
    if let Some(handle) = handle_b.take() {
        handle.shutdown().await;
    }
    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_revoked_recovery_requires_later_enrollment()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("g2d-reenroll").await?;
    let worker = seed_worker(&h, "g2d-reenroll-worker").await?;
    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-reenroll-worker/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 201, "first register body={body}");

    let pre_revoke = seed_worker_identity(&h, worker.identity.clone()).await?;
    let pre_tls = worker_tls(&live, &pre_revoke)?;

    let key = h
        .keyspace
        .catalog_resource_key("Node", None, "g2d-reenroll-worker")?;
    let stored = h.store.get(&key).await?.ok_or("missing before revoke")?;
    let current: Node = serde_json::from_slice(&stored.payload)?;
    let revoked = mark_node_revoked(&current, jiff::Timestamp::now())?;
    h.store
        .put(
            &key,
            serde_json::to_vec(&revoked)?,
            CompareAndSwap::ExpectedVersion(stored.resource_version),
        )
        .await?;

    let (status, body) = tls_http(
        &pre_tls,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-reenroll-worker/register",
        &json_headers(&registration_json(pre_revoke.identity.node_uid())),
    )
    .await?;
    assert_eq!(
        status, 409,
        "pre-revocation serial must not clear Revoked body={body}"
    );
    let tombstone = load_node(&h, "g2d-reenroll-worker")
        .await?
        .ok_or("tombstone missing")?;
    assert_eq!(
        tombstone.status.as_ref().ok_or("status")?.phase,
        NodePhase::Revoked
    );

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let later = seed_worker_identity(&h, worker.identity.clone()).await?;
    let later_tls = worker_tls(&live, &later)?;
    let (status, body) = tls_http(
        &later_tls,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-reenroll-worker/register",
        &json_headers(&registration_json(later.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 200, "later enrollment register body={body}");
    let restored = load_node(&h, "g2d-reenroll-worker")
        .await?
        .ok_or("missing after later enrollment")?;
    assert_eq!(
        restored.status.as_ref().ok_or("status")?.phase,
        NodePhase::Pending
    );

    let _ = live.shutdown.send(());
    Ok(())
}

fn revoke_admin_rbac() -> RbacPolicy {
    RbacPolicy {
        roles: vec![],
        role_bindings: vec![],
        cluster_roles: vec![ClusterRole {
            name: "cert-revoker".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["security.rustora.io".to_owned()],
                resources: vec!["nodecredentials".to_owned()],
                verbs: vec![Action::Revoke],
            }],
        }],
        cluster_role_bindings: vec![ClusterRoleBinding {
            name: "bind-revokers".to_owned(),
            cluster_role_name: "cert-revoker".to_owned(),
            subjects: vec![Subject::user("admin@rustora.io")],
        }],
    }
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_admin_http_revoke_marks_registered_node()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("g2d-admin-revoke").await?;
    let worker = seed_worker(&h, "g2d-admin-worker").await?;
    let unregistered = seed_worker(&h, "g2d-admin-absent").await?;
    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "PUT",
        "/api/v1alpha1/nodes/g2d-admin-worker/register",
        &json_headers(&registration_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 201, "register before admin revoke body={body}");

    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("g2d-admin-revoke-http"),
        )
        .with_audit_sink(Arc::clone(&h.audit) as Arc<dyn AuditSink>)
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(revoke_admin_rbac())))
        .with_enrollment_service(h.svc.clone())
        .with_state_store(Arc::clone(&h.store), h.keyspace.clone()),
        Duration::from_secs(10),
    );

    let revoke_body = json!({
        "serialHex": worker.serial_hex,
        "reasonCode": "Admin"
    })
    .to_string();
    let revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/nodes/g2d-admin-worker/credentials/revoke")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header("idempotency-key", "g2d-admin-revoke-1")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(revoke_body))?,
        )
        .await?;
    assert_eq!(revoked.status(), StatusCode::OK);
    let tombstone = load_node(&h, "g2d-admin-worker")
        .await?
        .ok_or("registered node missing after admin revoke")?;
    assert_eq!(
        tombstone.status.as_ref().ok_or("status")?.phase,
        NodePhase::Revoked
    );
    assert!(
        tombstone
            .status
            .as_ref()
            .ok_or("status")?
            .serials_outstanding_at_revocation
            .iter()
            .any(|serial| serial == &worker.serial_hex)
    );
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/g2d-admin-worker/heartbeat",
        &json_headers(&heartbeat_json(worker.identity.node_uid())),
    )
    .await?;
    assert_eq!(status, 401, "revoked worker heartbeat body={body}");

    let absent_body = json!({
        "serialHex": unregistered.serial_hex,
        "reasonCode": "Admin"
    })
    .to_string();
    let absent = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/nodes/g2d-admin-absent/credentials/revoke")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header("idempotency-key", "g2d-admin-revoke-absent")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(absent_body))?,
        )
        .await?;
    assert_eq!(absent.status(), StatusCode::OK);
    assert!(load_node(&h, "g2d-admin-absent").await?.is_none());

    let _ = live.shutdown.send(());
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Forward traffic.
    Open,
    /// Drop live connections and close new ones straight after accepting them.
    Cut,
    /// Keep every connection open but forward nothing.
    Stalled,
}

/// TCP proxy whose listener stays bound while its [`Gate`] changes.
struct GatedProxy {
    addr: std::net::SocketAddr,
    gate: watch::Sender<Gate>,
    refused: Arc<AtomicUsize>,
}

impl GatedProxy {
    async fn start(target: String, gate: Gate) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (gate, gate_rx) = watch::channel(gate);
        let refused = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&refused);
        tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                if *gate_rx.borrow() == Gate::Cut {
                    counter.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                tokio::spawn(relay(inbound, target.clone(), gate_rx.clone()));
            }
        });
        Ok(Self {
            addr,
            gate,
            refused,
        })
    }

    fn set(&self, gate: Gate) {
        self.gate.send_replace(gate);
    }

    fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }
}

async fn relay(mut inbound: TcpStream, target: String, mut gate: watch::Receiver<Gate>) {
    let Ok(mut outbound) = TcpStream::connect(&target).await else {
        return;
    };
    let (up, down) = (gate.clone(), gate.clone());
    let (client_rd, client_wr) = inbound.split();
    let (server_rd, server_wr) = outbound.split();
    tokio::select! {
        _ = gate.wait_for(|gate| *gate == Gate::Cut) => {}
        () = pump(client_rd, server_wr, up) => {}
        () = pump(server_rd, client_wr, down) => {}
    }
}

async fn pump(
    mut from: tokio::net::tcp::ReadHalf<'_>,
    mut to: tokio::net::tcp::WriteHalf<'_>,
    mut gate: watch::Receiver<Gate>,
) {
    let mut buf = vec![0; 16 * 1024];
    while let Ok(read @ 1..) = from.read(&mut buf).await {
        if gate.wait_for(|gate| *gate != Gate::Stalled).await.is_err() {
            return;
        }
        if to.write_all(&buf[..read]).await.is_err() {
            return;
        }
    }
}

fn etcd_addr() -> TestResult<String> {
    let endpoint = common::etcd_endpoints()
        .into_iter()
        .next()
        .ok_or("no etcd endpoint")?;
    Ok(endpoint
        .strip_prefix("http://")
        .ok_or("etcd endpoint must be http://")?
        .to_owned())
}

/// Connects another store to the harness keyspace through `addr`.
async fn connect_store(
    h: &Harness,
    addr: &str,
    max_attempts: u32,
) -> rustora_core::Result<Arc<dyn StateStore>> {
    let mut cfg = h.cfg.clone();
    cfg.endpoints = vec![format!("http://{addr}")];
    cfg.retry_policy.max_attempts = max_attempts;
    let metrics = PlatformMetrics::new("g2d-second-store");
    Ok(Arc::new(
        rustora_state::EtcdStateStore::connect(cfg, metrics).await?,
    ))
}

async fn stored_node(h: &Harness, name: &str) -> TestResult<rustora_state::StoredObject> {
    let key = h.keyspace.catalog_resource_key("Node", None, name)?;
    Ok(h.store.get(&key).await?.ok_or("stored Node missing")?)
}

struct RouteReply {
    route: String,
    status: u16,
    raw: String,
    elapsed: Duration,
}

/// All four Node routes over one Node store: worker servers plus the operator app.
struct NodeApi<'a> {
    worker: &'a SeededWorker,
    servers: Vec<(&'static str, LiveTlsApp, TlsConnector)>,
    operator: Router,
    reader: String,
}

impl<'a> NodeApi<'a> {
    /// Starts one worker server per entry of `auth_stores`, which backs its authentication.
    async fn start(
        h: &Harness,
        worker: &'a SeededWorker,
        node_store: &Arc<dyn StateStore>,
        auth_stores: &[(&'static str, &Arc<dyn StateStore>)],
        request_timeout: Duration,
    ) -> TestResult<Self> {
        let mut servers = Vec::new();
        for (label, auth_store) in auth_stores {
            let auth = worker_auth(auth_store, &h.keyspace, &h.ca, &h.audit)?;
            let store = Some(Arc::clone(node_store));
            let live = spawn_server_from(h, auth, store, request_timeout).await?;
            let connector = worker_tls(&live, worker)?;
            servers.push((*label, live, connector));
        }
        let oidc = common::TestOidcIssuer::generate()?;
        let reader = oidc.issue_token("ops@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
        let operator = build_router(
            ApiState::new(
                "rustora-control-plane",
                HealthRegistry::new(),
                PlatformMetrics::new("g2d-outage-ops"),
            )
            .with_authenticator(oidc.authenticator.clone())
            .with_authorizer(Arc::new(RbacAuthorizer::new(operator_rbac())))
            .with_state_store(Arc::clone(node_store), h.keyspace.clone()),
            request_timeout,
        );
        Ok(Self {
            worker,
            servers,
            operator,
            reader,
        })
    }

    fn node_path(&self) -> String {
        format!("/api/v1alpha1/nodes/{}", self.worker.identity.node_name())
    }

    async fn register(&self, server: usize) -> TestResult<(u16, String)> {
        let (_, live, connector) = &self.servers[server];
        let path = format!("{}/register", self.node_path());
        let body = json_headers(&registration_json(self.worker.identity.node_uid()));
        tls_http(connector, live.addr, "PUT", &path, &body).await
    }

    async fn heartbeat(&self, server: usize) -> TestResult<(u16, String)> {
        let (_, live, connector) = &self.servers[server];
        let path = format!("{}/heartbeat", self.node_path());
        let body = json_headers(&heartbeat_json(self.worker.identity.node_uid()));
        tls_http(connector, live.addr, "POST", &path, &body).await
    }

    async fn operator_read(&self, path: &str) -> TestResult<(u16, String)> {
        operator_get(&self.operator, Some(&self.reader), path).await
    }

    fn routes(&self) -> Vec<(&'static str, usize)> {
        let mut routes = vec![("list", 0), ("get", 0)];
        for server in 0..self.servers.len() {
            routes.extend([("register", server), ("heartbeat", server)]);
        }
        routes
    }

    async fn call(&self, (operation, server): (&'static str, usize)) -> TestResult<RouteReply> {
        let started = Instant::now();
        let label = self.servers[server].0;
        let (route, (status, raw)) = match operation {
            "register" => (format!("register [{label}]"), self.register(server).await?),
            "heartbeat" => (
                format!("heartbeat [{label}]"),
                self.heartbeat(server).await?,
            ),
            "list" => (
                "operator list".to_owned(),
                self.operator_read("/api/v1alpha1/nodes").await?,
            ),
            _ => (
                "operator get".to_owned(),
                self.operator_read(&self.node_path()).await?,
            ),
        };
        Ok(RouteReply {
            route,
            status,
            raw,
            elapsed: started.elapsed(),
        })
    }

    async fn call_concurrently(&self) -> TestResult<Vec<RouteReply>> {
        try_join_all(self.routes().into_iter().map(|route| self.call(route))).await
    }

    async fn call_in_turn(&self) -> TestResult<Vec<RouteReply>> {
        let mut replies = Vec::new();
        for route in self.routes() {
            replies.push(self.call(route).await?);
        }
        Ok(replies)
    }

    /// Requires every reply to carry one of `expected` and to disclose nothing internal.
    fn assert_failures(
        &self,
        h: &Harness,
        etcd_port: u16,
        expected: &[u16],
        replies: &[RouteReply],
    ) -> TestResult {
        let port = format!(":{etcd_port}");
        assert_eq!(replies.len(), 2 + 2 * self.servers.len());
        for RouteReply {
            route,
            status,
            raw,
            elapsed,
        } in replies
        {
            let body = raw.split_once("\r\n\r\n").map_or(raw.as_str(), |(_, b)| b);
            println!("{route}: {status} after {elapsed:.1?} body={body:?}");
            assert!(expected.contains(status), "{route}: {status} {raw}");
            for internal in [
                port.as_str(),
                "127.0.0.1",
                "http://",
                h.cfg.keyspace_prefix.as_str(),
                "BEGIN ",
                self.worker.serial_hex.as_str(),
                self.reader.as_str(),
            ] {
                assert!(!raw.contains(internal), "{route} disclosed {internal}");
            }
            if *status == 503 {
                let envelope: Value = serde_json::from_str(body)?;
                assert_eq!(envelope["code"], "UNAVAILABLE", "{route}: {body}");
            }
        }
        Ok(())
    }
    /// Polls until a heartbeat succeeds; until then only 503 is acceptable.
    async fn wait_for_recovery(&self, server: usize) -> TestResult {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let (status, raw) = self.heartbeat(server).await?;
            if status == 200 {
                return Ok(());
            }
            assert_eq!(status, 503, "heartbeat during recovery: {raw}");
            if Instant::now() >= deadline {
                return Err("heartbeat did not recover after the outage".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// An OIDC token never stands in for a worker certificate, and a worker cannot write
/// server-owned Node fields by adding them to its payload.
#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_worker_routes_reject_oidc_and_ignore_server_owned_fields() -> TestResult {
    let h = build_harness("g2d-owned").await?;
    let name = "g2d-owned-worker";
    let worker = seed_worker(&h, name).await?;
    let uid = worker.identity.node_uid();
    let register = format!("/api/v1alpha1/nodes/{name}/register");
    let heartbeat = format!("/api/v1alpha1/nodes/{name}/heartbeat");

    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("g2d-owned"),
        )
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(operator_and_generic_rbac())))
        .with_client_cert_authenticator(Arc::clone(&h.authenticator))
        .with_enrollment_service(h.svc.clone())
        .with_state_store(Arc::clone(&h.store), h.keyspace.clone()),
        Duration::from_secs(10),
    );
    for (method, uri, body) in [
        ("PUT", &register, registration_json(uid)),
        ("POST", &heartbeat, heartbeat_json(uid)),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    assert!(load_node(&h, name).await?.is_none());
    let (status, body) =
        operator_get(&app, Some(&admin), "/api/v1alpha1/nodes/Invalid_Name").await?;
    assert_eq!(status, 400, "{body}");

    let live = spawn_server(&h).await?;
    let connector = worker_tls(&live, &worker)?;
    for (method, uri, body) in [
        ("PUT", &register, registration_json(uid)),
        ("POST", &heartbeat, heartbeat_json(uid)),
    ] {
        let mut payload: Value = serde_json::from_str(&body)?;
        for (field, value) in [
            ("phase", json!("Ready")),
            ("lastHeartbeatTime", json!("2001-01-01T00:00:00Z")),
            ("name", json!("someone-else")),
            ("metadata", json!({ "name": "someone-else" })),
            ("status", json!({ "phase": "Ready" })),
        ] {
            payload[field] = value;
        }
        let started = jiff::Timestamp::now().as_second();
        let (code, raw) = tls_http(
            &connector,
            live.addr,
            method,
            uri,
            &json_headers(&payload.to_string()),
        )
        .await?;
        println!("{method} with server-owned fields -> {code}");
        assert!(matches!(code, 200 | 201), "{raw}");
        let node = load_node(&h, name).await?.ok_or("node was not stored")?;
        let status = node.status.ok_or("status")?;
        assert_eq!(
            (node.metadata.name.as_str(), node.metadata.uid),
            (name, uid)
        );
        assert_eq!(status.phase, NodePhase::Pending);
        let seen = status.last_heartbeat_time.ok_or("heartbeat time")?;
        assert!(seen.as_second() >= started, "worker timestamp was used");
    }
    assert!(load_node(&h, "someone-else").await?.is_none());
    Ok(())
}
/// A continue token is a position inside the Node collection. Any other key must be a 400:
/// used as an etcd range start it could return Nodes stored under another keyspace prefix.
#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_operator_list_rejects_tokens_outside_the_node_collection() -> TestResult {
    // The labels sort in this order, so a range from the first keyspace reaches the second.
    let other = build_harness("g2d-token-a").await?;
    let own = build_harness("g2d-token-b").await?;
    let (other_live, own_live) = (spawn_server(&other).await?, spawn_server(&own).await?);
    for (h, live, name) in [
        (&other, &other_live, "g2d-other-node"),
        (&own, &own_live, "g2d-own-node"),
    ] {
        let worker = seed_worker(h, name).await?;
        let (status, body) = tls_http(
            &worker_tls(live, &worker)?,
            live.addr,
            "PUT",
            &format!("/api/v1alpha1/nodes/{name}/register"),
            &json_headers(&registration_json(worker.identity.node_uid())),
        )
        .await?;
        assert_eq!(status, 201, "{body}");
    }
    let oidc = common::TestOidcIssuer::generate()?;
    let reader = oidc.issue_token("ops@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("g2d-token"),
        )
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(operator_rbac())))
        .with_state_store(Arc::clone(&own.store), own.keyspace.clone()),
        Duration::from_secs(10),
    );
    let own_prefix = own.keyspace.catalog_kind_prefix("Node")?;
    let mut outcomes = Vec::new();
    for token in [
        other.keyspace.catalog_kind_prefix("Node")?,
        "/".to_owned(),
        "zzz".to_owned(),
        own_prefix.trim_end_matches('/').to_owned(),
        format!("{own_prefix}cluster/a"),
    ] {
        let uri = format!(
            "/api/v1alpha1/nodes?limit=1&continueToken={}",
            token.replace('/', "%2F")
        );
        let (status, body) = operator_get(&app, Some(&reader), &uri).await?;
        println!("continueToken={token} -> {status} {body}");
        outcomes.push((status, body.contains("g2d-other-node")));
    }
    assert_eq!(
        outcomes,
        [
            (400, false),
            (400, false),
            (400, false),
            (400, false),
            (200, false)
        ]
    );
    Ok(())
}

/// `G2D-16`: etcd refuses every connection while the control plane keeps running.
#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_node_routes_fail_closed_during_etcd_outage() -> TestResult {
    let h = build_harness("g2d-outage").await?;
    let worker = seed_worker(&h, "g2d-outage-worker").await?;
    let proxy = GatedProxy::start(etcd_addr()?, Gate::Open).await?;
    let attempts = h.cfg.retry_policy.max_attempts;
    let proxied = connect_store(&h, &proxy.addr.to_string(), attempts).await?;
    // With direct authentication a request gets as far as the Node store before it fails.
    let auth_stores = [("direct auth", &h.store), ("proxied auth", &proxied)];
    let timeout = Duration::from_secs(10);
    let api = NodeApi::start(&h, &worker, &proxied, &auth_stores, timeout).await?;
    let (status, body) = api.register(0).await?;
    assert_eq!(status, 201, "{body}");
    let before = stored_node(&h, "g2d-outage-worker").await?;

    proxy.set(Gate::Cut);
    let replies = api.call_concurrently().await?;
    api.assert_failures(&h, proxy.addr.port(), &[503], &replies)?;
    for reply in replies.iter().filter(|r| !r.route.contains("proxied auth")) {
        assert!(
            reply
                .raw
                .contains("authoritative node store is unavailable"),
            "{} did not reach the Node store: {}",
            reply.route,
            reply.raw
        );
    }
    assert!(proxy.refused() > 0, "no store connection was refused");
    assert_eq!(stored_node(&h, "g2d-outage-worker").await?, before);

    proxy.set(Gate::Open);
    for server in 0..api.servers.len() {
        api.wait_for_recovery(server).await?;
        let (status, body) = api.register(server).await?;
        assert_eq!(status, 200, "{body}");
    }
    let uid = worker.identity.node_uid();
    let (status, body) = api.operator_read("/api/v1alpha1/nodes").await?;
    assert_eq!(status, 200, "{body}");
    let listed: Value = serde_json::from_str(&body)?;
    assert_eq!(listed["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed["items"][0]["metadata"]["uid"], json!(uid));
    let (status, body) = api.operator_read(&api.node_path()).await?;
    assert_eq!(status, 200, "{body}");
    let after = stored_node(&h, "g2d-outage-worker").await?;
    let node: Node = serde_json::from_slice(&after.payload)?;
    assert_eq!((node.metadata.uid, node.spec.node_uid), (uid, uid));
    assert!(after.resource_version > before.resource_version);
    Ok(())
}

/// Every Node route must fail when etcd accepts connections but never answers.
///
/// `G2D-PRE-03` specifies 503. The router's request timeout answers 504 when it is shorter
/// than the store's own retries, so both are accepted here and the observed one is printed.
#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_node_routes_never_succeed_when_etcd_hangs() -> TestResult {
    let h = build_harness("g2d-hang").await?;
    let worker = seed_worker(&h, "g2d-hang-worker").await?;
    let proxy = GatedProxy::start(etcd_addr()?, Gate::Open).await?;
    let attempts = h.cfg.retry_policy.max_attempts;
    let proxied = connect_store(&h, &proxy.addr.to_string(), attempts).await?;
    let auth_stores = [("direct auth", &h.store), ("proxied auth", &proxied)];
    // 10 s is what the other tests use; 30 s is the control-plane default.
    let short = Duration::from_secs(10);
    let default = Duration::from_secs(30);
    let short = NodeApi::start(&h, &worker, &proxied, &auth_stores, short).await?;
    let default = NodeApi::start(&h, &worker, &proxied, &auth_stores, default).await?;
    let (status, body) = short.register(0).await?;
    assert_eq!(status, 201, "{body}");
    let before = stored_node(&h, "g2d-hang-worker").await?;

    proxy.set(Gate::Stalled);
    let port = proxy.addr.port();
    for (label, api) in [("10 s", short), ("30 s", default)] {
        println!("router timeout {label}:");
        let replies = api.call_concurrently().await?;
        api.assert_failures(&h, port, &[503, 504], &replies)?;
    }
    assert_eq!(stored_node(&h, "g2d-hang-worker").await?, before);
    Ok(())
}

const ETCD_CONTAINER: &str = "rustora-etcd-g2c4";

fn docker(action: &str) -> std::io::Result<bool> {
    std::process::Command::new("docker")
        .args([action, ETCD_CONTAINER])
        .status()
        .map(|status| status.success())
}

/// Restarts etcd even when an assertion fails while it is stopped.
struct EtcdRestartGuard;

impl Drop for EtcdRestartGuard {
    fn drop(&mut self) {
        let _ = docker("start");
    }
}

/// `G2D-16` with the etcd process itself stopped and restarted.
#[tokio::test]
#[ignore = "stops the shared etcd container rustora-etcd-g2c4; run alone with -- --include-ignored --test-threads=1"]
async fn gate2d_node_routes_fail_closed_when_etcd_process_is_stopped() -> TestResult {
    let h = build_harness("g2d-stopped").await?;
    let worker = seed_worker(&h, "g2d-stopped-worker").await?;
    let etcd = etcd_addr()?;
    // A refused loopback connection takes about 2 s on Windows. Two attempts keep one request
    // well inside the 10 s router timeout. The routes are called in turn because requests that
    // share an etcd channel wait for each other's reconnects, which can end in 504 instead.
    let store = connect_store(&h, &etcd, 2).await?;
    let timeout = Duration::from_secs(10);
    let api = NodeApi::start(&h, &worker, &store, &[("same etcd", &store)], timeout).await?;
    let (status, body) = api.register(0).await?;
    assert_eq!(status, 201, "{body}");
    let before = stored_node(&h, "g2d-stopped-worker").await?;

    let _guard = EtcdRestartGuard;
    assert!(docker("stop")?, "etcd did not stop");
    assert!(
        TcpStream::connect(&etcd).await.is_err(),
        "etcd still accepts connections"
    );
    let port = etcd.rsplit(':').next().ok_or("etcd port")?.parse()?;
    let replies = api.call_in_turn().await?;
    api.assert_failures(&h, port, &[503], &replies)?;

    assert!(docker("start")?, "etcd did not start");
    assert_eq!(stored_node(&h, "g2d-stopped-worker").await?, before);
    api.wait_for_recovery(0).await?;
    let after = stored_node(&h, "g2d-stopped-worker").await?;
    let node: Node = serde_json::from_slice(&after.payload)?;
    assert_eq!(node.metadata.uid, worker.identity.node_uid());
    assert!(after.resource_version > before.resource_version);
    Ok(())
}

/// Production worker client and liveness loop against the real server across a network outage.
#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn gate2d_worker_registers_after_network_outage_longer_than_one_burst() -> TestResult {
    let name = "g2d-netout-worker";
    let h = build_harness("g2d-netout").await?;
    let worker = seed_worker(&h, name).await?;
    let live = spawn_server(&h).await?;
    let proxy = GatedProxy::start(live.addr.to_string(), Gate::Cut).await?;
    let cert = live.dir.path().join("client.pem");
    let cert_key = live.dir.path().join("client.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&cert_key, &worker.leaf_key_pem)?;
    let mut config = AgentConfig::local_default(name, live.dir.path().to_path_buf());
    config.control_plane_url = format!("https://localhost:{}", proxy.addr.port());
    config.heartbeat_interval_secs = 1;
    let client = NodeControlPlaneClient::from_pem_files(
        config.control_plane_url.clone(),
        name,
        &live.server_ca_path,
        &cert,
        &cert_key,
        Duration::from_secs(5),
    )?;
    let burst = usize::try_from(config.retry_policy.max_attempts)?;
    let uid = worker.identity.node_uid();
    let shutting_down = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutting_down);
    let task = tokio::spawn(async move { run_liveness_loop(client, config, uid, flag).await });

    let deadline = Instant::now() + Duration::from_secs(30);
    while proxy.refused() <= burst {
        assert!(!task.is_finished(), "liveness loop ended during the outage");
        assert!(Instant::now() < deadline, "worker stopped retrying");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let key = h.keyspace.catalog_resource_key("Node", None, name)?;
    assert!(h.store.get(&key).await?.is_none());

    proxy.set(Gate::Open);
    let deadline = Instant::now() + Duration::from_secs(30);
    // Registration also sets lastHeartbeatTime, so a heartbeat is proven by a later write.
    let node = loop {
        if let Some(stored) = h.store.get(&key).await?
            && stored.resource_version.as_u64() > stored.create_revision
        {
            break serde_json::from_slice::<Node>(&stored.payload)?;
        }
        assert!(!task.is_finished(), "liveness loop ended after the outage");
        assert!(Instant::now() < deadline, "no heartbeat after the outage");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!((node.metadata.uid, node.spec.node_uid), (uid, uid));
    let heartbeat_at = node.status.and_then(|status| status.last_heartbeat_time);
    assert!(heartbeat_at.is_some_and(|at| at > node.metadata.created_at));

    shutting_down.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(5), task).await???;
    let _ = live.shutdown.send(());
    Ok(())
}
