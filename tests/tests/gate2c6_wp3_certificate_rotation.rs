//! Gate 2C.6 WP 2C.6.3 â€” rotation grace supersession + credential delivery (real etcd + rustls).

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
use rustora_node_agent::{CredentialManager, StagedCredentialMeta, atomic_write_private_bytes};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    AuditEvent, AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy, ClientCertAuthenticator,
    DEFAULT_RENEWAL_OVERLAP_GRACE_SECS, EnrollmentRecord, EnrollmentState, IssuedCertificateRecord,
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

struct Harness {
    store: Arc<dyn StateStore>,
    svc: EnrollmentService,
    authenticator: Arc<ClientCertAuthenticator>,
    ca: Arc<LocalClusterCa>,
    root: rustora_security::RootCaBundle,
    audit: Arc<RecordingAudit>,
    issuing_ca_der: Vec<u8>,
}

struct SeededWorker {
    identity: NodeIdentity,
    leaf_pem: String,
    leaf_key_pem: String,
    enrollment_id: Uuid,
    serial_hex: String,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| RustoraError::internal(format!("pem parse: {e}")))
}

async fn build_harness(label: &str) -> Result<Harness> {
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
    Ok(Harness {
        store,
        svc,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
    })
}

async fn seed_worker(h: &Harness, node_name: &str) -> Result<SeededWorker> {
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
        decision_reason: Some("wp2c63".to_owned()),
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
        identity,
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

async fn spawn_server(h: &Harness) -> std::result::Result<LiveTlsApp, Box<dyn std::error::Error>> {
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

    let metrics = PlatformMetrics::new("wp2c63-http");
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

fn http_body_json(full: &str) -> &str {
    full.split("\r\n\r\n").nth(1).unwrap_or("")
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rot_grace_supersession_revokes_previous_serial()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("rot-grace").await?;
    let worker = seed_worker(&h, "rot-grace-worker").await?;

    // Simulate completed renew: active new serial + previous past grace.
    let (new_key, new_csr) = generate_node_keypair_and_csr("rot-grace-worker")?;
    let new_issued =
        h.ca.issue_node_certificate(&NodeCertIssueRequest {
            node_name: worker.identity.node_name().to_owned(),
            node_uid: worker.identity.node_uid(),
            csr_pem: new_csr,
            requested_ttl_secs: Some(3600),
        })
        .await?;
    let now = auth_now_unix();
    let mut enrollment = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing")?;
    let old_serial = enrollment.issued_serial_hex.clone().ok_or("old serial")?;
    enrollment.previous_serial_hex = Some(old_serial.clone());
    enrollment.previous_serial_valid_until_unix = Some(now - 1);
    enrollment.issued_serial_hex = Some(new_issued.serial_hex.clone());
    enrollment.issued_cert_chain_pem = Some(new_issued.cert_chain_pem.clone());
    enrollment.issued_ca_bundle_pem = Some(new_issued.ca_bundle_pem.clone());
    enrollment.issued_not_before_unix = Some(new_issued.not_before_unix);
    enrollment.issued_not_after_unix = Some(new_issued.not_after_unix);
    enrollment.rotation_generation = 1;
    enrollment.updated_at_unix = now;
    let ek = h.svc.enrollment_key(worker.enrollment_id)?;
    let rv = h.store.get(&ek).await?.ok_or("enroll rv")?.resource_version;
    h.store
        .put(
            &ek,
            serde_json::to_vec(&enrollment)?,
            CompareAndSwap::ExpectedVersion(rv),
        )
        .await?;
    h.svc
        .persist_issued_certificate_unique(&IssuedCertificateRecord {
            serial_hex: new_issued.serial_hex.clone(),
            node_name: worker.identity.node_name().to_owned(),
            node_uid: worker.identity.node_uid(),
            enrollment_id: worker.enrollment_id,
            spki_sha256_hex: "ab".repeat(32),
            issuer_serial_hex: h.ca.issuing_ca_metadata().serial_hex.clone(),
            not_before_unix: new_issued.not_before_unix,
            not_after_unix: new_issued.not_after_unix,
            issued_at_unix: now,
        })
        .await?;

    let updated = h
        .svc
        .complete_rotation_grace_if_due("req-grace-1", worker.enrollment_id)
        .await?;
    assert!(updated.previous_serial_hex.is_none());
    assert!(updated.previous_serial_valid_until_unix.is_none());
    assert!(h.svc.get_revocation_payload(&old_serial).await?.is_some());

    // Idempotent second call.
    let again = h
        .svc
        .complete_rotation_grace_if_due("req-grace-2", worker.enrollment_id)
        .await?;
    assert!(again.previous_serial_hex.is_none());

    let _ = (new_key, DEFAULT_RENEWAL_OVERLAP_GRACE_SECS);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rot_delivery_and_agent_activate() -> std::result::Result<(), Box<dyn std::error::Error>>
{
    let h = build_harness("rot-deliv").await?;
    let worker = seed_worker(&h, "rot-deliv-worker").await?;
    let live = spawn_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);

    let path = "/api/v1alpha1/nodes/rot-deliv-worker/credentials";
    let (status, resp) = tls_http(&connector, live.addr, "GET", path, None).await?;
    assert_eq!(status, 200, "{resp}");
    let json: serde_json::Value = serde_json::from_str(http_body_json(&resp))?;
    assert_eq!(json["serialHex"], worker.serial_hex);
    assert!(
        json["certificatePem"]
            .as_str()
            .is_some_and(|s| s.contains("BEGIN CERTIFICATE"))
    );
    assert!(!resp.contains("PRIVATE KEY"));

    // Agent credential manager: stage + activate a fresh renewal pair.
    let state_dir = tempdir()?;
    let mgr = CredentialManager::new(state_dir.path());
    atomic_write_private_bytes(&mgr.live_key_path(), worker.leaf_key_pem.as_bytes())?;
    atomic_write_private_bytes(&mgr.live_cert_path(), worker.leaf_pem.as_bytes())?;
    let (new_key, new_csr) = generate_node_keypair_and_csr("rot-deliv-worker")?;
    let body = serde_json::json!({ "csrPem": new_csr }).to_string();
    let (status, renew_resp) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rot-deliv-worker/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 200, "{renew_resp}");
    let renew_json: serde_json::Value = serde_json::from_str(http_body_json(&renew_resp))?;
    let new_serial = renew_json["serialHex"].as_str().ok_or("serial")?.to_owned();
    let new_cert = renew_json["certificatePem"].as_str().ok_or("cert")?;
    let meta = StagedCredentialMeta {
        rotation_generation: renew_json["rotationGeneration"].as_u64().unwrap_or(1),
        old_serial_hex: worker.serial_hex.clone(),
        new_serial_hex: new_serial.clone(),
        node_name: worker.identity.node_name().to_owned(),
        node_uid: worker.identity.node_uid(),
        issuing_ca_pem: Some(h.ca.issuing_ca_cert_pem().to_owned()),
    };
    mgr.stage_replacement(new_key.expose_secret(), new_cert, &meta)?;
    let activated = mgr.activate_staged()?;
    assert_eq!(
        activated.new_serial_hex.as_deref(),
        Some(new_serial.as_str())
    );

    // New credentials authenticate; delivery remains idempotent.
    let new_cert_path = live.dir.path().join("cli-new.pem");
    let new_key_path = live.dir.path().join("cli-new.key");
    std::fs::write(&new_cert_path, new_cert)?;
    std::fs::write(&new_key_path, new_key.expose_secret())?;
    let new_connector = TlsConnector::from(worker_connector(
        &live.server_ca_path,
        &new_cert_path,
        &new_key_path,
    )?);
    let (status, resp2) = tls_http(&new_connector, live.addr, "GET", path, None).await?;
    assert_eq!(status, 200, "{resp2}");
    let json2: serde_json::Value = serde_json::from_str(http_body_json(&resp2))?;
    assert_eq!(json2["serialHex"], new_serial);
    assert_eq!(json2["rotationGeneration"], 1);

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rot_old_cert_rejected_after_grace_supersession()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("rot-old-deny").await?;
    let worker = seed_worker(&h, "rot-old-deny-worker").await?;
    let live = spawn_server(&h).await?;

    // Renew under current cert.
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (new_key, new_csr) = generate_node_keypair_and_csr("rot-old-deny-worker")?;
    let body = serde_json::json!({ "csrPem": new_csr }).to_string();
    let (status, renew_resp) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rot-old-deny-worker/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 200, "{renew_resp}");
    let renew_json: serde_json::Value = serde_json::from_str(http_body_json(&renew_resp))?;
    let new_serial = renew_json["serialHex"].as_str().ok_or("serial")?.to_owned();
    let new_cert_pem = renew_json["certificatePem"]
        .as_str()
        .ok_or("cert")?
        .to_owned();

    // Force grace elapsed and complete supersession.
    let mut enrollment = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing")?;
    enrollment.previous_serial_valid_until_unix = Some(auth_now_unix() - 1);
    let ek = h.svc.enrollment_key(worker.enrollment_id)?;
    let rv = h.store.get(&ek).await?.ok_or("rv")?.resource_version;
    h.store
        .put(
            &ek,
            serde_json::to_vec(&enrollment)?,
            CompareAndSwap::ExpectedVersion(rv),
        )
        .await?;
    let _ = h
        .svc
        .complete_rotation_grace_if_due("req-old-deny", worker.enrollment_id)
        .await?;
    assert!(
        h.svc
            .get_revocation_payload(&worker.serial_hex)
            .await?
            .is_some()
    );

    // Old leaf must fail mTLS auth after supersession.
    let (status, old_resp) = tls_http(
        &connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/rot-old-deny-worker/credentials",
        None,
    )
    .await?;
    assert_eq!(status, 401, "old cert after supersession: {old_resp}");

    // New leaf succeeds.
    let new_cert_path = live.dir.path().join("new.pem");
    let new_key_path = live.dir.path().join("new.key");
    std::fs::write(&new_cert_path, new_cert_pem)?;
    std::fs::write(&new_key_path, new_key.expose_secret())?;
    let new_connector = TlsConnector::from(worker_connector(
        &live.server_ca_path,
        &new_cert_path,
        &new_key_path,
    )?);
    let (status, new_resp) = tls_http(
        &new_connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/rot-old-deny-worker/credentials",
        None,
    )
    .await?;
    assert_eq!(status, 200, "{new_resp}");
    let body: serde_json::Value = serde_json::from_str(http_body_json(&new_resp))?;
    assert_eq!(body["serialHex"], new_serial);

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rot_cross_node_delivery_rejected() -> std::result::Result<(), Box<dyn std::error::Error>>
{
    let h = build_harness("rot-xnode").await?;
    let worker_a = seed_worker(&h, "rot-xnode-a").await?;
    let _worker_b = seed_worker(&h, "rot-xnode-b").await?;
    let live = spawn_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker_a.leaf_pem)?;
    std::fs::write(&key, &worker_a.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (status, resp) = tls_http(
        &connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/rot-xnode-b/credentials",
        None,
    )
    .await?;
    assert_eq!(status, 403, "{resp}");
    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rot_old_cert_accepted_during_grace()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("rot-grace-ok").await?;
    let worker = seed_worker(&h, "rot-grace-ok-worker").await?;
    let live = spawn_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (_new_key, new_csr) = generate_node_keypair_and_csr("rot-grace-ok-worker")?;
    let body = serde_json::json!({ "csrPem": new_csr }).to_string();
    let (status, renew_resp) = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rot-grace-ok-worker/credentials/renew",
        Some(&body),
    )
    .await?;
    assert_eq!(status, 200, "{renew_resp}");

    // Old cert still valid for delivery during overlap.
    let (status, resp) = tls_http(
        &connector,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/rot-grace-ok-worker/credentials",
        None,
    )
    .await?;
    assert_eq!(status, 200, "{resp}");
    let json: serde_json::Value = serde_json::from_str(http_body_json(&resp))?;
    assert!(json["previousSerialHex"].as_str().is_some());
    assert!(json["previousSerialValidUntilUnix"].as_i64().is_some());

    let _ = live.shutdown.send(());
    Ok(())
}
