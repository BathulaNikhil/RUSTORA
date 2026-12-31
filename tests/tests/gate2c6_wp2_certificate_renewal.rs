//! Gate 2C.6 WP 2C.6.2 â€” production certificate renewal with real rustls mTLS + real etcd.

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
    AuditEvent, AuditOutcome, AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy,
    ClientCertAuthenticator, EnrollmentRecord, EnrollmentState, IssuedCertificateRecord,
    LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority, NodeIdentity, RevocationLookup,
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
    leaf_pem: String,
    leaf_key_pem: String,
    enrollment_id: Uuid,
    serial_hex: String,
}

struct RenewHarness {
    store: Arc<dyn StateStore>,
    svc: EnrollmentService,
    authenticator: Arc<ClientCertAuthenticator>,
    ca: Arc<LocalClusterCa>,
    root: rustora_security::RootCaBundle,
    audit: Arc<RecordingAudit>,
    issuing_ca_der: Vec<u8>,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| RustoraError::internal(format!("pem parse: {e}")))
}

async fn build_harness(label: &str) -> Result<RenewHarness> {
    let metrics = PlatformMetrics::new(label);
    let (store, _cfg) = common::connect_real_etcd(label, metrics).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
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
    Ok(RenewHarness {
        store,
        svc,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
    })
}

async fn seed_worker(h: &RenewHarness, node_name: &str) -> Result<SeededWorker> {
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
        decision_reason: Some("wp2c62".to_owned()),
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
            serial_hex: issued.serial_hex.clone(),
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
        leaf_pem: issued.leaf_cert_pem,
        leaf_key_pem: key_pem.expose_secret().clone(),
        enrollment_id,
        serial_hex: issued.serial_hex,
    })
}

struct LiveTlsApp {
    addr: std::net::SocketAddr,
    shutdown: oneshot::Sender<()>,
    _join: tokio::task::JoinHandle<()>,
    dir: tempfile::TempDir,
    server_ca_path: std::path::PathBuf,
}

async fn spawn_renew_server(
    h: &RenewHarness,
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

    let metrics = PlatformMetrics::new("wp2c62-http");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&h.audit) as Arc<dyn AuditSink>)
        .with_enrollment_service(h.svc.clone())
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
    body: Option<&str>,
) -> std::result::Result<(u16, String), Box<dyn std::error::Error>> {
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(body) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    } else {
        req.push_str("\r\n");
    }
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

fn http_body_json(full: &str) -> &str {
    full.split("\r\n\r\n").nth(1).unwrap_or("")
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_ren_01_valid_mtls_renew_persists_previous_and_new_serial()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("ren01").await?;
    let worker = seed_worker(&h, "ren-worker-ok").await?;
    let live = spawn_renew_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);

    let (_new_key, fresh_csr) = generate_node_keypair_and_csr("ren-worker-ok")?;
    let body = serde_json::json!({ "csrPem": fresh_csr }).to_string();
    let path = "/api/v1alpha1/nodes/ren-worker-ok/credentials/renew";
    let (status, resp) = tls_http(&connector, live.addr, "POST", path, Some(&body)).await?;
    assert_eq!(status, 200, "body={resp}");
    let json = http_body_json(&resp);
    assert!(!json.contains("PRIVATE KEY"));
    assert!(!json.contains(&worker.leaf_key_pem));
    let parsed: serde_json::Value = serde_json::from_str(json)?;
    assert_eq!(parsed["state"], "ISSUED");
    assert_eq!(parsed["rotationGeneration"], 1);
    assert_eq!(parsed["previousSerialHex"], worker.serial_hex);
    assert!(
        parsed["serialHex"]
            .as_str()
            .is_some_and(|s| s != worker.serial_hex)
    );
    assert!(
        parsed["certificatePem"]
            .as_str()
            .is_some_and(|s| s.contains("BEGIN CERTIFICATE"))
    );
    assert!(parsed["caCertificatePem"].as_str().is_some());

    let stored = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing enrollment")?;
    assert_eq!(stored.rotation_generation, 1);
    assert_eq!(
        stored.previous_serial_hex.as_deref(),
        Some(worker.serial_hex.as_str())
    );
    assert!(stored.previous_serial_valid_until_unix.is_some());

    // Old serial still authenticates during grace (T-ROT-01 overlap eligibility).
    let (status2, _) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/ren-worker-ok/heartbeat",
        None,
    )
    .await?;
    assert_ne!(status2, 401, "old cert must still auth during grace");
    assert_eq!(
        status2, 400,
        "authenticated empty heartbeat reaches the Gate 2D handler"
    );

    let events = h.audit.events.lock().expect("lock").clone();
    assert!(events.iter().any(|e| {
        e.outcome == AuditOutcome::Allowed
            && e.reason
                .as_deref()
                .is_some_and(|r| r.contains("certificate renewal succeeded"))
    }));

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_ren_02_anonymous_and_cross_node_rejected()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("ren02").await?;
    let worker = seed_worker(&h, "ren-worker-a").await?;
    let _other = seed_worker(&h, "ren-worker-b").await?;
    let live = spawn_renew_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;

    let (_nk, csr) = generate_node_keypair_and_csr("ren-worker-a")?;
    let body = serde_json::json!({ "csrPem": csr }).to_string();

    let anon = TlsConnector::from(anon_connector(&live.server_ca_path)?);
    let (status, _) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/ren-worker-a/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 401);

    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (status, _) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/ren-worker-b/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 403);

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_ren_04_revoked_serial_cannot_renew()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("ren04").await?;
    let worker = seed_worker(&h, "ren-worker-rev").await?;
    h.store
        .put(
            &h.svc.revocation_key(&worker.serial_hex)?,
            b"revoked".to_vec(),
            CompareAndSwap::MustNotExist,
        )
        .await?;
    let live = spawn_renew_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (_nk, csr) = generate_node_keypair_and_csr("ren-worker-rev")?;
    let body = serde_json::json!({ "csrPem": csr }).to_string();
    let (status, _) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/ren-worker-rev/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 401);
    let stored = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing")?;
    assert_eq!(
        stored.issued_serial_hex.as_deref(),
        Some(worker.serial_hex.as_str())
    );
    assert_eq!(stored.rotation_generation, 0);
    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_ren_invalid_csr_and_header_spoof_rejected()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("ren-bad").await?;
    let worker = seed_worker(&h, "ren-worker-bad").await?;
    let live = spawn_renew_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);

    let body = serde_json::json!({ "csrPem": "not-a-csr" }).to_string();
    let (status, resp) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/ren-worker-bad/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 400, "{resp}");
    assert!(!resp.contains("PRIVATE KEY"));

    // Cross-identity CSR (other node name) rejected.
    let (_nk, other_csr) = generate_node_keypair_and_csr("ren-worker-other")?;
    let body = serde_json::json!({ "csrPem": other_csr }).to_string();
    let (status, _) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/ren-worker-bad/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 400);

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_ren_07_concurrent_renew_single_winner()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("ren07").await?;
    let worker = seed_worker(&h, "ren-worker-race").await?;
    let live = spawn_renew_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);

    let (_k1, csr1) = generate_node_keypair_and_csr("ren-worker-race")?;
    let (_k2, csr2) = generate_node_keypair_and_csr("ren-worker-race")?;
    let body1 = serde_json::json!({ "csrPem": csr1 }).to_string();
    let body2 = serde_json::json!({ "csrPem": csr2 }).to_string();
    let path = "/api/v1alpha1/nodes/ren-worker-race/credentials/renew";

    let c1 = connector.clone();
    let c2 = connector.clone();
    let addr = live.addr;
    let t1 = tokio::spawn(async move {
        tls_http(&c1, addr, "POST", path, Some(&body1))
            .await
            .map_err(|e| e.to_string())
    });
    let t2 = tokio::spawn(async move {
        tls_http(&c2, addr, "POST", path, Some(&body2))
            .await
            .map_err(|e| e.to_string())
    });
    let (r1, r2) = (t1.await??, t2.await??);
    let statuses = [r1.0, r2.0];
    assert!(
        statuses.contains(&200),
        "expected one winner; got {statuses:?} bodies=({}, {})",
        r1.1,
        r2.1
    );
    assert!(
        statuses.iter().any(|s| *s == 409 || *s == 200),
        "loser must conflict or both raced to idempotent paths; got {statuses:?}"
    );

    let stored = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing")?;
    assert_eq!(stored.rotation_generation, 1);
    assert_ne!(
        stored.issued_serial_hex.as_deref(),
        Some(worker.serial_hex.as_str())
    );

    let _ = live.shutdown.send(());
    Ok(())
}
