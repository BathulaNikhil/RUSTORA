//! Gate 2C.6 WP 2C.6.4 â€” admin certificate revocation (real etcd + rustls + OIDC/RBAC).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::format_push_string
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
    Action, AuditEvent, AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy,
    ClientCertAuthenticator, ClusterRole, ClusterRoleBinding, EnrollmentRecord, EnrollmentState,
    IssuedCertificateRecord, LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority,
    NodeIdentity, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy, RevocationLookup, Subject,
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

fn revoke_admin_rbac() -> RbacPolicy {
    RbacPolicy {
        roles: vec![],
        role_bindings: vec![],
        cluster_roles: vec![
            ClusterRole {
                name: "cert-revoker".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["security.rustora.io".to_owned()],
                    resources: vec!["nodecredentials".to_owned()],
                    verbs: vec![Action::Revoke],
                }],
            },
            ClusterRole {
                name: "deleter-only".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["security.rustora.io".to_owned()],
                    resources: vec!["nodecredentials".to_owned()],
                    verbs: vec![Action::Delete],
                }],
            },
        ],
        cluster_role_bindings: vec![
            ClusterRoleBinding {
                name: "bind-revokers".to_owned(),
                cluster_role_name: "cert-revoker".to_owned(),
                subjects: vec![Subject::group("platform-admins")],
            },
            ClusterRoleBinding {
                name: "bind-deleters".to_owned(),
                cluster_role_name: "deleter-only".to_owned(),
                subjects: vec![Subject::user("deleter@rustora.io")],
            },
        ],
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
    oidc: common::TestOidcIssuer,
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
    let (store, _cfg) = common::connect_real_etcd(label, metrics.clone()).await?;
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
    let oidc =
        common::TestOidcIssuer::generate().map_err(|e| RustoraError::internal(e.to_string()))?;
    Ok(Harness {
        store,
        svc,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
        oidc,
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
        decision_reason: Some("wp2c64".to_owned()),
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

    let metrics = PlatformMetrics::new("wp2c64-http");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&h.audit) as Arc<dyn AuditSink>)
        .with_enrollment_service(h.svc.clone())
        .with_client_cert_authenticator(Arc::clone(&h.authenticator))
        .with_authenticator(h.oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(revoke_admin_rbac())));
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
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> std::result::Result<(u16, String), Box<dyn std::error::Error>> {
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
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

fn anon_connector(server_ca: &std::path::Path) -> Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config(server_ca, None, None)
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
async fn t_rev_admin_revoke_persists_and_rejects_mtls()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("rev-admin").await?;
    let worker = seed_worker(&h, "rev-admin-worker").await?;
    let live = spawn_server(&h).await?;

    let anon = TlsConnector::from(anon_connector(&live.server_ca_path)?);
    let admin_jwt = h.oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let body = serde_json::json!({
        "serialHex": worker.serial_hex,
        "reasonCode": "Admin"
    })
    .to_string();
    let (status, resp) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rev-admin-worker/credentials/revoke",
        &[
            ("Authorization", &format!("Bearer {admin_jwt}")),
            ("Idempotency-Key", "revoke-op-001234"),
        ],
        Some(&body),
    )
    .await?;
    assert_eq!(status, 200, "{resp}");
    let json: serde_json::Value = serde_json::from_str(http_body_json(&resp))?;
    assert_eq!(json["alreadyRevoked"], false);
    assert!(
        json["revokedSerials"]
            .as_array()
            .is_some_and(|a| a.iter().any(|s| s == &worker.serial_hex))
    );
    assert!(
        h.svc
            .get_revocation_payload(&worker.serial_hex)
            .await?
            .is_some()
    );

    // Idempotent replay.
    let (status2, resp2) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rev-admin-worker/credentials/revoke",
        &[
            ("Authorization", &format!("Bearer {admin_jwt}")),
            ("Idempotency-Key", "revoke-op-001234"),
        ],
        Some(&body),
    )
    .await?;
    assert_eq!(status2, 200, "{resp2}");
    let json2: serde_json::Value = serde_json::from_str(http_body_json(&resp2))?;
    assert_eq!(json2["alreadyRevoked"], true);

    // Worker mTLS rejected after revoke.
    let cert = live.dir.path().join("w.pem");
    let key = live.dir.path().join("w.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let worker_tls = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (wstatus, wresp) = tls_http(
        &worker_tls,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/rev-admin-worker/credentials",
        &[],
        None,
    )
    .await?;
    assert_eq!(wstatus, 401, "{wresp}");

    let enrollment = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing enrollment")?;
    assert_eq!(enrollment.state, EnrollmentState::Revoked);

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rev_delete_does_not_imply_revoke_and_anonymous_denied()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("rev-authz").await?;
    let worker = seed_worker(&h, "rev-authz-worker").await?;
    let live = spawn_server(&h).await?;
    let anon = TlsConnector::from(anon_connector(&live.server_ca_path)?);
    let body = serde_json::json!({
        "serialHex": worker.serial_hex,
        "reasonCode": "Admin"
    })
    .to_string();

    let (status, _) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rev-authz-worker/credentials/revoke",
        &[("Idempotency-Key", "anon-key-123456")],
        Some(&body),
    )
    .await?;
    assert_eq!(status, 401);

    let deleter = h
        .oidc
        .issue_token("deleter@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let (status, resp) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rev-authz-worker/credentials/revoke",
        &[
            ("Authorization", &format!("Bearer {deleter}")),
            ("Idempotency-Key", "delete-not-revoke-1"),
        ],
        Some(&body),
    )
    .await?;
    assert_eq!(status, 403, "{resp}");
    assert!(
        h.svc
            .get_revocation_payload(&worker.serial_hex)
            .await?
            .is_none()
    );

    let _ = live.shutdown.send(());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rev_emergency_forces_previous_in_grace()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("rev-emerg").await?;
    let worker = seed_worker(&h, "rev-emerg-worker").await?;

    // Simulate renew: new serial active, old in grace.
    let (new_key, new_csr) = generate_node_keypair_and_csr("rev-emerg-worker")?;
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
    let old_serial = enrollment.issued_serial_hex.clone().ok_or("old")?;
    enrollment.previous_serial_hex = Some(old_serial.clone());
    enrollment.previous_serial_valid_until_unix = Some(now + 300);
    enrollment.issued_serial_hex = Some(new_issued.serial_hex.clone());
    enrollment.issued_cert_chain_pem = Some(new_issued.cert_chain_pem.clone());
    enrollment.issued_ca_bundle_pem = Some(new_issued.ca_bundle_pem.clone());
    enrollment.issued_not_before_unix = Some(new_issued.not_before_unix);
    enrollment.issued_not_after_unix = Some(new_issued.not_after_unix);
    enrollment.rotation_generation = 1;
    enrollment.updated_at_unix = now;
    let ek = h.svc.enrollment_key(worker.enrollment_id)?;
    let rv = h.store.get(&ek).await?.ok_or("rv")?.resource_version;
    h.store
        .put(
            &ek,
            serde_json::to_vec(&enrollment)?,
            CompareAndSwap::ExpectedVersion(rv),
        )
        .await?;
    let new_leaf_der = pem_to_der(&new_issued.leaf_cert_pem)?;
    let new_verified = verify_node_certificate_der(
        &new_leaf_der,
        Some(&h.issuing_ca_der),
        Some(&worker.identity),
        None,
        auth_now_unix(),
    )?;
    h.svc
        .persist_issued_certificate_unique(&IssuedCertificateRecord {
            serial_hex: new_issued.serial_hex.clone(),
            node_name: worker.identity.node_name().to_owned(),
            node_uid: worker.identity.node_uid(),
            enrollment_id: worker.enrollment_id,
            spki_sha256_hex: new_verified.public_key_sha256_hex,
            issuer_serial_hex: h.ca.issuing_ca_metadata().serial_hex.clone(),
            not_before_unix: new_issued.not_before_unix,
            not_after_unix: new_issued.not_after_unix,
            issued_at_unix: now,
        })
        .await?;

    let live = spawn_server(&h).await?;
    let anon = TlsConnector::from(anon_connector(&live.server_ca_path)?);
    let admin_jwt = h.oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    // Client asks revokePreviousInGrace=false but Emergency forces previous.
    let body = serde_json::json!({
        "serialHex": new_issued.serial_hex,
        "reasonCode": "Emergency",
        "revokePreviousInGrace": false
    })
    .to_string();
    let (status, resp) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rev-emerg-worker/credentials/revoke",
        &[
            ("Authorization", &format!("Bearer {admin_jwt}")),
            ("Idempotency-Key", "emerg-op-abcdef12"),
        ],
        Some(&body),
    )
    .await?;
    assert_eq!(status, 200, "{resp}");
    let json: serde_json::Value = serde_json::from_str(http_body_json(&resp))?;
    let serials = json["revokedSerials"].as_array().ok_or("serials")?;
    assert!(serials.iter().any(|s| s == &new_issued.serial_hex));
    assert!(serials.iter().any(|s| s == &old_serial));
    assert!(h.svc.get_revocation_payload(&old_serial).await?.is_some());
    assert!(
        h.svc
            .get_revocation_payload(&new_issued.serial_hex)
            .await?
            .is_some()
    );

    let _ = (new_key, live.shutdown.send(()));
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_rev_idempotency_conflict_different_serial()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("rev-idem").await?;
    let worker_a = seed_worker(&h, "rev-idem-a").await?;
    let worker_b = seed_worker(&h, "rev-idem-b").await?;
    let live = spawn_server(&h).await?;
    let anon = TlsConnector::from(anon_connector(&live.server_ca_path)?);
    let admin_jwt = h.oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let body_a = serde_json::json!({
        "serialHex": worker_a.serial_hex,
        "reasonCode": "Decommissioned"
    })
    .to_string();
    let (status, resp) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rev-idem-a/credentials/revoke",
        &[
            ("Authorization", &format!("Bearer {admin_jwt}")),
            ("Idempotency-Key", "shared-op-key-999"),
        ],
        Some(&body_a),
    )
    .await?;
    assert_eq!(status, 200, "{resp}");

    let body_b = serde_json::json!({
        "serialHex": worker_b.serial_hex,
        "reasonCode": "Decommissioned"
    })
    .to_string();
    let (status, resp) = tls_http(
        &anon,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/rev-idem-b/credentials/revoke",
        &[
            ("Authorization", &format!("Bearer {admin_jwt}")),
            ("Idempotency-Key", "shared-op-key-999"),
        ],
        Some(&body_b),
    )
    .await?;
    assert_eq!(status, 409, "{resp}");

    let _ = live.shutdown.send(());
    Ok(())
}
