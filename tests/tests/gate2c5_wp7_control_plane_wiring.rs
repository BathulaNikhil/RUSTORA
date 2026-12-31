//! Gate 2C.5 WP7 â€” control-plane security composition path (real etcd + real rustls).
//!
//! Proves `build_worker_mtls_security_from_ca_files` + `apply_worker_mtls_security`
//! (the same helpers used by `apps/rustora-control-plane`) authenticate workers on
//! mounted OpenAPI routes.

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
use rustora_api::{
    ApiState, apply_worker_mtls_security, build_router, build_worker_mtls_security_from_ca_files,
    serve_http,
};
use rustora_core::{ClientCertMode, Result, RustoraError, TlsConfig};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    AuditEvent, AuditOutcome, AuditSink, BootstrapTokenPolicy, CaHierarchyPolicy, CaPolicy,
    EnrollmentRecord, EnrollmentState, IssuedCertificateRecord, LocalClusterCa,
    NodeCertIssueRequest, NodeCertificateAuthority, NodeIdentity, RootCaBundle, auth_now_unix,
    build_client_tls_config, build_server_tls_config, ensure_crypto_provider,
    generate_node_keypair_and_csr, verify_node_certificate_der,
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

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| RustoraError::internal(format!("pem parse: {e}")))
}

async fn tls_http(
    connector: &TlsConnector,
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
) -> std::result::Result<(u16, String), Box<dyn std::error::Error>> {
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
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

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn wp7_control_plane_security_wiring_authenticates_worker_routes()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let metrics = PlatformMetrics::new("wp7-cp-wiring");
    let (store, _cfg) = common::connect_real_etcd("wp7-cp", metrics.clone()).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);

    let ca_dir = tempdir()?;
    let hierarchy = CaHierarchyPolicy::default();
    let root = RootCaBundle::generate(&hierarchy)?;
    let intermediate = root.issue_intermediate_ca(&hierarchy)?;
    let root_path = ca_dir.path().join("root.crt");
    let issuing_cert = ca_dir.path().join("issuing.crt");
    let issuing_key = ca_dir.path().join("issuing.key");
    std::fs::write(&root_path, &root.cert_pem)?;
    std::fs::write(&issuing_cert, &intermediate.cert_pem)?;
    std::fs::write(&issuing_key, intermediate.key_pem.expose_secret())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&issuing_key, std::fs::Permissions::from_mode(0o600))?;
    }

    let audit = Arc::new(RecordingAudit::default());
    let stack = build_worker_mtls_security_from_ca_files(
        Arc::clone(&store),
        keyspace.clone(),
        Arc::clone(&audit) as Arc<dyn AuditSink>,
        metrics.clone(),
        &root_path,
        &issuing_cert,
        &issuing_key,
        BootstrapTokenPolicy::default(),
    )?;
    stack.revocation_cache.start().await;
    stack
        .revocation_cache
        .wait_until_healthy(Duration::from_secs(10))
        .await?;

    let ca = LocalClusterCa::from_pem_files(
        &root_path,
        &issuing_cert,
        &issuing_key,
        CaPolicy::default(),
    )?;
    let issuing_ca_der = pem_to_der(ca.issuing_ca_cert_pem())?;

    let identity = NodeIdentity::new("wp7-cp-worker", Uuid::new_v4())?;
    let (key_pem, csr_pem) = generate_node_keypair_and_csr("wp7-cp-worker")?;
    let issued = ca
        .issue_node_certificate(&NodeCertIssueRequest {
            node_name: identity.node_name().to_owned(),
            node_uid: identity.node_uid(),
            csr_pem: csr_pem.clone(),
            requested_ttl_secs: Some(3600),
        })
        .await?;
    let leaf_der = pem_to_der(&issued.leaf_cert_pem)?;
    let verified = verify_node_certificate_der(
        &leaf_der,
        Some(&issuing_ca_der),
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
        decision_reason: Some("wp7".to_owned()),
        previous_serial_hex: None,
        previous_serial_valid_until_unix: None,
        rotation_generation: 0,
    };
    let svc = stack.enrollment_service.clone();
    store
        .put(
            &svc.enrollment_key(enrollment_id)?,
            serde_json::to_vec(&enrollment)?,
            CompareAndSwap::MustNotExist,
        )
        .await?;
    svc.persist_issued_certificate_unique(&IssuedCertificateRecord {
        serial_hex: issued.serial_hex.clone(),
        node_name: identity.node_name().to_owned(),
        node_uid: identity.node_uid(),
        enrollment_id,
        spki_sha256_hex: verified.public_key_sha256_hex,
        issuer_serial_hex: ca.issuing_ca_metadata().serial_hex.clone(),
        not_before_unix: issued.not_before_unix,
        not_after_unix: issued.not_after_unix,
        issued_at_unix: now,
    })
    .await?;

    let mut api_state = ApiState::new("wp7-cp", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&audit) as Arc<dyn AuditSink>)
        .with_state_store(Arc::clone(&store), keyspace);
    api_state = apply_worker_mtls_security(api_state, stack);
    assert!(api_state.client_cert_authenticator.is_some());
    assert!(api_state.enrollment_service.is_some());

    let tls_dir = tempdir()?;
    let server = root.issue_server_tls_certificate(
        "rustora-control-plane",
        &["localhost".to_owned()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        3600,
    )?;
    let client_ca_path = tls_dir.path().join("client-ca.pem");
    let server_ca_path = tls_dir.path().join("server-ca.pem");
    let srv_cert = tls_dir.path().join("srv.pem");
    let srv_key = tls_dir.path().join("srv.key");
    std::fs::write(&client_ca_path, ca.issuing_ca_cert_pem())?;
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

    let app = build_router(api_state, Duration::from_secs(10));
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

    let cli_cert = tls_dir.path().join("worker.crt");
    let cli_key = tls_dir.path().join("worker.key");
    std::fs::write(&cli_cert, &issued.leaf_cert_pem)?;
    std::fs::write(&cli_key, key_pem.expose_secret())?;
    let connector = TlsConnector::from(build_client_tls_config(
        &server_ca_path,
        Some(&cli_cert),
        Some(&cli_key),
    )?);

    for (method, path) in [
        ("PUT", "/api/v1alpha1/nodes/wp7-cp-worker/register"),
        ("POST", "/api/v1alpha1/nodes/wp7-cp-worker/heartbeat"),
        ("GET", "/api/v1alpha1/nodes/wp7-cp-worker/workloads"),
        ("GET", "/api/v1alpha1/nodes/wp7-cp-worker/workloads/watch"),
        (
            "PUT",
            "/api/v1alpha1/nodes/wp7-cp-worker/workloads/default/wl-1/status",
        ),
    ] {
        let (status, body) = tls_http(&connector, addr, method, path).await?;
        if path.ends_with("/register") || path.ends_with("/heartbeat") {
            assert_eq!(status, 400, "{method} {path} body={body}");
        } else {
            assert_eq!(status, 501, "{method} {path} body={body}");
        }
    }

    let events = audit.events.lock().unwrap().clone();
    assert!(events.iter().any(|e| {
        e.source_component.as_deref() == Some("worker_routes") && e.outcome == AuditOutcome::Failed
    }));
    assert!(events.iter().any(|e| {
        e.source_component.as_deref() == Some("mtls_authn") && e.outcome == AuditOutcome::Allowed
    }));

    let anon = TlsConnector::from(build_client_tls_config(&server_ca_path, None, None)?);
    let (status, body) = tls_http(
        &anon,
        addr,
        "POST",
        "/api/v1alpha1/nodes/wp7-cp-worker/heartbeat",
    )
    .await?;
    assert_eq!(status, 401, "anon body={body}");

    let _ = shutdown_tx.send(());
    Ok(())
}

#[test]
fn wp7_missing_ca_files_fail_closed() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("missing.pem");
    assert!(
        LocalClusterCa::from_pem_files(&missing, &missing, &missing, CaPolicy::default()).is_err()
    );
}
