//! Gate 2C.5 WP5 â€” five `OpenAPI` worker routes behind WP3/WP4 with real rustls + real etcd.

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

use async_trait::async_trait;
mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_api::{ApiState, EnrollmentService, build_router, serve_http};
use rustora_core::{ClientCertMode, Result, RustoraError, TlsConfig};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    AuditEvent, AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy, ClientCertAuthenticator,
    EnrollmentRecord, EnrollmentState, IssuedCertificateRecord, LocalClusterCa,
    NodeCertIssueRequest, NodeCertificateAuthority, NodeIdentity, RevocationLookup,
    WorkerCertificateDirectory, auth_now_unix, build_client_tls_config, build_server_tls_config,
    ensure_crypto_provider, generate_node_keypair_and_csr, verify_node_certificate_der,
};
use rustora_state::{CompareAndSwap, StateStore};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

#[derive(Debug, Default)]
struct RecordingAudit {
    events: std::sync::Mutex<Vec<AuditEvent>>,
}

#[async_trait]
impl AuditSink for RecordingAudit {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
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
}

struct Wp5Harness {
    store: Arc<dyn StateStore>,
    svc: EnrollmentService,
    authenticator: Arc<ClientCertAuthenticator>,
    ca: Arc<LocalClusterCa>,
    root: rustora_security::RootCaBundle,
    audit: Arc<RecordingAudit>,
    issuing_ca_der: Vec<u8>,
    keyspace: rustora_state::Keyspace,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| RustoraError::internal(format!("pem parse: {e}")))
}

async fn build_harness(label: &str) -> Result<Wp5Harness> {
    let metrics = PlatformMetrics::new(label);
    let (store, _cfg) = common::connect_real_etcd(label, metrics).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
    let keyspace_for_harness = keyspace.clone();
    let audit = Arc::new(RecordingAudit::default());
    let (ca, root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
    let ca = Arc::new(ca);
    let audited = Arc::new(AuditedNodeCa::new(
        Arc::clone(&ca) as Arc<dyn NodeCertificateAuthority>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    ));
    let svc = EnrollmentService::new(
        Arc::clone(&store),
        keyspace,
        audited,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
        BootstrapTokenPolicy::default(),
    )?;
    let issuing_ca_der = pem_to_der(ca.issuing_ca_cert_pem())?;
    let authenticator = Arc::new(ClientCertAuthenticator::new(
        issuing_ca_der.clone(),
        Arc::new(svc.clone()) as Arc<dyn WorkerCertificateDirectory>,
        Arc::new(svc.clone()) as Arc<dyn RevocationLookup>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    )?);
    Ok(Wp5Harness {
        store,
        svc,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
        keyspace: keyspace_for_harness,
    })
}

async fn seed_worker(h: &Wp5Harness, node_name: &str) -> Result<SeededWorker> {
    let identity = NodeIdentity::new(node_name, Uuid::new_v4())?;
    let (key_pem, csr_pem) = generate_node_keypair_and_csr(node_name)?;
    let issued =
        h.ca.issue_node_certificate(&NodeCertIssueRequest {
            node_name: identity.node_name().to_owned(),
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
        node_name: identity.node_name().to_owned(),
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
        decision_reason: Some("wp5".to_owned()),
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
            node_name: identity.node_name().to_owned(),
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
    })
}

const WORKER_ROUTES: &[(&str, &str)] = &[
    ("PUT", "/api/v1alpha1/nodes/{name}/register"),
    ("POST", "/api/v1alpha1/nodes/{name}/heartbeat"),
    ("GET", "/api/v1alpha1/nodes/{name}/workloads"),
    ("GET", "/api/v1alpha1/nodes/{name}/workloads/watch"),
    (
        "PUT",
        "/api/v1alpha1/nodes/{name}/workloads/default/wl-1/status",
    ),
];

const WORKLOAD_STUB_ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/v1alpha1/nodes/{name}/workloads"),
    ("GET", "/api/v1alpha1/nodes/{name}/workloads/watch"),
    (
        "PUT",
        "/api/v1alpha1/nodes/{name}/workloads/default/wl-1/status",
    ),
];

fn expand_route(template: &str, name: &str) -> String {
    template.replace("{name}", name)
}

struct LiveTlsApp {
    addr: std::net::SocketAddr,
    shutdown: oneshot::Sender<()>,
    _join: tokio::task::JoinHandle<()>,
    dir: tempfile::TempDir,
    server_ca_path: std::path::PathBuf,
}

async fn spawn_wp5_server(
    h: &Wp5Harness,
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

    let metrics = PlatformMetrics::new("wp5-http");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&h.audit) as Arc<dyn AuditSink>)
        .with_state_store(Arc::clone(&h.store), h.keyspace.clone())
        .with_client_cert_authenticator(Arc::clone(&h.authenticator));
    let app = build_router(state, Duration::from_secs(10));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let _ = serve_http(listener, app, Some(tls), async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    Ok(LiveTlsApp {
        addr,
        shutdown: shutdown_tx,
        _join: join,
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

fn worker_connector(
    server_ca: &std::path::Path,
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config(server_ca, Some(cert), Some(key))
}

fn anon_connector(server_ca: &std::path::Path) -> Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config(server_ca, None, None)
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn wp5_authorized_worker_gets_501_on_all_five_routes()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp5-501").await?;
    let worker = seed_worker(&h, "wp5-worker-ok").await?;
    let live = spawn_wp5_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);

    for (method, template) in WORKER_ROUTES {
        let path = expand_route(template, "wp5-worker-ok");
        let (status, body) = tls_http(&connector, live.addr, method, &path, "").await?;
        if path.ends_with("/register") || path.ends_with("/heartbeat") {
            assert_eq!(status, 400, "{method} {path} body={body}");
            assert_ne!(
                status, 501,
                "Gate 2D register/heartbeat must not remain 501"
            );
        } else {
            assert_eq!(status, 501, "{method} {path} body={body}");
            assert!(
                body.contains("Unimplemented")
                    || body.contains("Gate 2D")
                    || body.contains("deferred"),
                "body={body}"
            );
            assert!(!body.contains("\"status\":200"));
        }
    }

    // WP6: remaining authorized workload stubs emit a route-level Failed/unimplemented audit.
    let events = h.audit.events.lock().expect("audit lock").clone();
    let route_audits: Vec<_> = events
        .iter()
        .filter(|e| {
            e.resource.resource == "workerroutes"
                && e.outcome == rustora_security::AuditOutcome::Failed
                && e.reason
                    .as_deref()
                    .is_some_and(|r| r.contains("worker_route_response:unimplemented"))
        })
        .collect();
    assert_eq!(
        route_audits.len(),
        WORKLOAD_STUB_ROUTES.len(),
        "expected one route audit per remaining 501 workload route; got {route_audits:?}"
    );
    for event in &route_audits {
        assert_eq!(
            event.principal.subject,
            format!("system:node:{}", worker.identity.node_name())
        );
        assert!(
            event
                .source_component
                .as_deref()
                .is_some_and(|c| c == "worker_routes")
        );
        let serialized = serde_json::to_string(event)?;
        assert!(!serialized.contains("BEGIN CERTIFICATE"));
        assert!(!serialized.contains(&worker.leaf_key_pem));
    }

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn wp5_missing_peer_and_cross_node_never_reach_501()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp5-deny").await?;
    let worker = seed_worker(&h, "wp5-worker-a").await?;
    let _other = seed_worker(&h, "wp5-worker-b").await?;
    let live = spawn_wp5_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;

    let anon = TlsConnector::from(anon_connector(&live.server_ca_path)?);
    let (status, body) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/wp5-worker-a/heartbeat",
        "",
    )
    .await?;
    assert_eq!(status, 401, "anon body={body}");
    assert!(!body.contains("Gate 2D"));

    let worker_conn = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (status, body) = tls_http(
        &worker_conn,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/wp5-worker-b/heartbeat",
        "X-Node-ID: wp5-worker-b\r\nX-Client-Cert: forged\r\nX-Forwarded-Client-Cert: forged\r\n",
    )
    .await?;
    assert_eq!(status, 403, "cross-node body={body}");
    assert!(!body.contains("Gate 2D"));

    // Public probe remains available without client cert (OIDC isolation / no global wrap).
    let (status, body) = tls_http(&anon, live.addr, "GET", "/healthz", "").await?;
    assert_eq!(status, 200, "healthz body={body}");

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn wp5_revoked_and_unknown_serial_fail_closed()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp5-rev").await?;
    let worker = seed_worker(&h, "wp5-worker-rev").await?;
    let leaf_der = pem_to_der(&worker.leaf_pem)?;
    let verified = verify_node_certificate_der(
        &leaf_der,
        Some(&h.issuing_ca_der),
        Some(&worker.identity),
        None,
        auth_now_unix(),
    )?;
    h.store
        .put(
            &h.svc.revocation_key(&verified.serial_hex)?,
            br#"{"revoked":true}"#.to_vec(),
            CompareAndSwap::MustNotExist,
        )
        .await?;

    let live = spawn_wp5_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/wp5-worker-rev/workloads",
        "",
    )
    .await?;
    assert_eq!(status, 401, "revoked body={body}");
    assert!(!body.contains("Gate 2D"));

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn wp5_concurrent_workers_isolated_and_no_state_mutation()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp5-conc").await?;
    let a = seed_worker(&h, "wp5-conc-a").await?;
    let b = seed_worker(&h, "wp5-conc-b").await?;
    let live = spawn_wp5_server(&h).await?;

    let write_creds = |name: &str, pem: &str, key: &str| {
        let c = live.dir.path().join(format!("{name}.pem"));
        let k = live.dir.path().join(format!("{name}.key"));
        std::fs::write(&c, pem).unwrap();
        std::fs::write(&k, key).unwrap();
        (c, k)
    };
    let (ca, ka) = write_creds("a", &a.leaf_pem, &a.leaf_key_pem);
    let (cb, kb) = write_creds("b", &b.leaf_pem, &b.leaf_key_pem);
    let conn_a = TlsConnector::from(worker_connector(&live.server_ca_path, &ca, &ka)?);
    let conn_b = TlsConnector::from(worker_connector(&live.server_ca_path, &cb, &kb)?);

    let (ra, rb, rab) = tokio::join!(
        tls_http(
            &conn_a,
            live.addr,
            "PUT",
            "/api/v1alpha1/nodes/wp5-conc-a/register",
            "",
        ),
        tls_http(
            &conn_b,
            live.addr,
            "PUT",
            "/api/v1alpha1/nodes/wp5-conc-b/register",
            "",
        ),
        tls_http(
            &conn_a,
            live.addr,
            "PUT",
            "/api/v1alpha1/nodes/wp5-conc-b/register",
            "",
        ),
    );
    assert_eq!(ra?.0, 400);
    assert_eq!(rb?.0, 400);
    assert_eq!(rab?.0, 403);

    // Empty authorized register bodies must not persist Node objects.
    let prefix = h.keyspace.catalog_kind_prefix("Node")?;
    let (objs, _) = h.store.list(&prefix, 100).await?;
    assert!(
        objs.is_empty(),
        "invalid register bodies must not persist node business state"
    );

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn wp5_wrong_method_does_not_expose_unintended_handler()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp5-method").await?;
    let worker = seed_worker(&h, "wp5-method-w").await?;
    let live = spawn_wp5_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    // GET on register (PUT-only) should not return 501 success-of-auth stub.
    let (status, body) = tls_http(
        &connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/wp5-method-w/register",
        "",
    )
    .await?;
    assert_eq!(
        status, 403,
        "unknown worker method must Deny, not fall through; status={status} body={body}"
    );
    assert!(
        !body.contains("workloads.list"),
        "unknown operation must not be audited as ListWorkloads"
    );

    let _ = live.shutdown.send(());
    Ok(())
}
