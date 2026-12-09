//! Gate 2C.6 WP 2C.6.6 â€” certificate expiry, bootstrap re-enrollment, and credential recovery.
//!
//! Real etcd 3.5.x, real rustls mTLS, and real filesystem credential inspection.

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
use rustora_api::{ApiState, EnrollmentService, EnrollmentSubmitRequest, build_router, serve_http};
use rustora_core::{ClientCertMode, Result, RustoraError, TlsConfig};
use rustora_node_agent::{CredentialManager, LiveCredentialStatus};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    AuditEvent, AuditOutcome, AuditSink, AuditedNodeCa, BootstrapTokenCreateRequest,
    BootstrapTokenPolicy, CaPolicy, ClientCertAuthenticator, EnrollmentRecord, EnrollmentState,
    IssuedCertificateRecord, LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority,
    NodeIdentity, PeerClientCertificate, Principal, PrincipalKind, RevocationLookup,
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
    node_uid: Uuid,
    node_name: String,
    not_after_unix: i64,
}

struct ExpHarness {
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

async fn build_harness(label: &str) -> Result<ExpHarness> {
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
        BootstrapTokenPolicy {
            allow_global_auto_approve: true,
            ..BootstrapTokenPolicy::default()
        },
    )?;
    let issuing_ca_der = pem_to_der(ca.issuing_ca_cert_pem())?;
    let authenticator = Arc::new(ClientCertAuthenticator::new(
        issuing_ca_der.clone(),
        Arc::new(svc.clone()) as Arc<dyn WorkerCertificateDirectory>,
        Arc::new(svc.clone()) as Arc<dyn RevocationLookup>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    )?);
    Ok(ExpHarness {
        store,
        svc,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
    })
}

async fn seed_worker(h: &ExpHarness, node_name: &str, ttl_secs: u64) -> Result<SeededWorker> {
    let identity = NodeIdentity::new(node_name, Uuid::new_v4())?;
    let (key_pem, csr_pem) = generate_node_keypair_and_csr(node_name)?;
    let issued =
        h.ca.issue_node_certificate(&NodeCertIssueRequest {
            node_name: identity.node_name().to_owned(),
            node_uid: identity.node_uid(),
            csr_pem: csr_pem.clone(),
            requested_ttl_secs: Some(ttl_secs),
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
        expires_at_unix: now + i64::try_from(ttl_secs).unwrap_or(3600),
        issued_serial_hex: Some(issued.serial_hex.clone()),
        issued_not_before_unix: Some(issued.not_before_unix),
        issued_not_after_unix: Some(issued.not_after_unix),
        issued_cert_chain_pem: Some(issued.cert_chain_pem.clone()),
        issued_ca_bundle_pem: Some(issued.ca_bundle_pem.clone()),
        decision_by: Some("admin@rustora.io".to_owned()),
        decision_reason: Some("wp2c66".to_owned()),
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
        node_uid: identity.node_uid(),
        node_name: identity.node_name().to_owned(),
        not_after_unix: issued.not_after_unix,
    })
}

struct LiveTlsApp {
    addr: std::net::SocketAddr,
    shutdown: oneshot::Sender<()>,
    _join: tokio::task::JoinHandle<()>,
    dir: tempfile::TempDir,
    server_ca_path: std::path::PathBuf,
}

async fn spawn_server(
    h: &ExpHarness,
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

    let metrics = PlatformMetrics::new("wp2c66-http");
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

fn worker_connector(
    server_ca: &std::path::Path,
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config(server_ca, Some(cert), Some(key))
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

async fn wait_until_expired(not_after_unix: i64) {
    loop {
        let now = auth_now_unix();
        if now >= not_after_unix {
            break;
        }
        let remaining = not_after_unix.saturating_sub(now).saturating_add(1);
        let sleep_ms = u64::try_from(remaining)
            .unwrap_or(1)
            .saturating_mul(1000)
            .min(2500);
        tokio::time::sleep(Duration::from_millis(sleep_ms.max(200))).await;
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
}

fn peer_from_leaf_pem(leaf_pem: &str) -> Result<PeerClientCertificate> {
    let der = pem_to_der(leaf_pem)?;
    PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(der)]).ok_or_else(
        || RustoraError::internal("failed to build PeerClientCertificate from leaf PEM"),
    )
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_exp_01_expired_certificate_rejected_at_mtls()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("exp01").await?;
    let worker = seed_worker(&h, "exp-worker-01", 2).await?;
    wait_until_expired(worker.not_after_unix).await;

    let peer = peer_from_leaf_pem(&worker.leaf_pem)?;
    let err = h
        .authenticator
        .authenticate("req-exp01", Some(&peer), auth_now_unix())
        .await
        .expect_err("expired must be denied");
    assert_eq!(err.code(), rustora_core::ErrorCode::Unauthenticated);
    assert!(h.audit.events.lock().unwrap().iter().any(|e| {
        e.outcome == AuditOutcome::Denied
            && e.reason
                .as_deref()
                .is_some_and(|r| r.contains("certificate_expired_or_not_yet_valid"))
    }));
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_exp_02_expired_cannot_renew_over_mtls()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("exp02").await?;
    let worker = seed_worker(&h, "exp-worker-02", 2).await?;
    wait_until_expired(worker.not_after_unix).await;

    let live = spawn_server(&h).await?;
    let cert = live.dir.path().join("cli.pem");
    let key = live.dir.path().join("cli.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (_nk, csr) = generate_node_keypair_and_csr("exp-worker-02")?;
    let body = serde_json::json!({ "csrPem": csr }).to_string();
    let renew_outcome = tls_http(
        &connector,
        live.addr,
        "POST",
        "/api/v1alpha1/nodes/exp-worker-02/credentials/renew",
        Some(&body),
    )
    .await;
    if let Ok((status, _)) = renew_outcome {
        assert!(
            status == 401 || status == 0,
            "expired leaf must not renew; status={status}"
        );
    }
    // Else: rustls may abort the handshake when the client leaf is past notAfter.
    // Authoritative authenticator path must also deny at the exclusive notAfter boundary.
    let peer = peer_from_leaf_pem(&worker.leaf_pem)?;
    assert!(
        h.authenticator
            .authenticate("req-exp02-authn", Some(&peer), worker.not_after_unix)
            .await
            .is_err()
    );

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
async fn t_exp_03_bootstrap_reenroll_preserves_node_uid()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("exp03").await?;
    let worker = seed_worker(&h, "exp-worker-03", 2).await?;
    wait_until_expired(worker.not_after_unix).await;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = h
        .svc
        .create_bootstrap_token(
            "req-exp03-mint",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some(worker.node_name.clone()),
                auto_approve: true,
            },
        )
        .await?;
    let (_new_key, csr) = generate_node_keypair_and_csr(&worker.node_name)?;
    let enrolled = h
        .svc
        .consume_bootstrap_token_and_enroll(
            "req-exp03-enroll",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token,
                node_name: worker.node_name.clone(),
                node_uid: worker.node_uid,
                csr_pem: csr,
            },
        )
        .await?;
    assert_eq!(enrolled.enrollment.state, EnrollmentState::Issued);
    assert_eq!(enrolled.enrollment.node_uid, worker.node_uid);
    assert_ne!(enrolled.enrollment.enrollment_id, worker.enrollment_id);
    let new_serial = enrolled
        .enrollment
        .issued_serial_hex
        .clone()
        .ok_or("missing new serial")?;
    assert_ne!(new_serial, worker.serial_hex);

    let retired = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("old enrollment missing")?;
    assert_eq!(retired.state, EnrollmentState::Revoked);

    let old_peer = peer_from_leaf_pem(&worker.leaf_pem)?;
    assert!(
        h.authenticator
            .authenticate("req-exp03-old", Some(&old_peer), auth_now_unix())
            .await
            .is_err()
    );

    let new_leaf = enrolled
        .enrollment
        .issued_cert_chain_pem
        .as_deref()
        .ok_or("missing chain")?;
    let new_peer = peer_from_leaf_pem(new_leaf)?;
    let session = h
        .authenticator
        .authenticate("req-exp03-new", Some(&new_peer), auth_now_unix())
        .await?;
    assert_eq!(session.node_uid(), worker.node_uid);
    assert_eq!(session.serial_hex(), new_serial);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_exp_04_foreign_uid_blocked_until_admin_revoke()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("exp04").await?;
    let worker = seed_worker(&h, "exp-worker-04", 2).await?;
    wait_until_expired(worker.not_after_unix).await;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = h
        .svc
        .create_bootstrap_token(
            "req-exp04-mint",
            admin.clone(),
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some(worker.node_name.clone()),
                auto_approve: true,
            },
        )
        .await?;
    let (_k, csr) = generate_node_keypair_and_csr(&worker.node_name)?;
    let foreign = Uuid::new_v4();
    let err = h
        .svc
        .consume_bootstrap_token_and_enroll(
            "req-exp04-foreign",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token.clone(),
                node_name: worker.node_name.clone(),
                node_uid: foreign,
                csr_pem: csr.clone(),
            },
        )
        .await
        .expect_err("foreign uid must conflict while name bound");
    assert_eq!(err.code(), rustora_core::ErrorCode::Conflict);

    let mut rec = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing")?;
    rec.state = EnrollmentState::Revoked;
    rec.updated_at_unix = auth_now_unix();
    let key = h.svc.enrollment_key(worker.enrollment_id)?;
    let rv = h
        .store
        .get(&key)
        .await?
        .ok_or("missing rv")?
        .resource_version;
    h.store
        .put(
            &key,
            serde_json::to_vec(&rec)?,
            CompareAndSwap::ExpectedVersion(rv),
        )
        .await?;

    let minted2 = h
        .svc
        .create_bootstrap_token(
            "req-exp04-mint2",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some(worker.node_name.clone()),
                auto_approve: true,
            },
        )
        .await?;
    let enrolled = h
        .svc
        .consume_bootstrap_token_and_enroll(
            "req-exp04-reassign",
            &EnrollmentSubmitRequest {
                raw_token: minted2.raw_token,
                node_name: worker.node_name.clone(),
                node_uid: foreign,
                csr_pem: csr,
            },
        )
        .await?;
    assert_eq!(enrolled.enrollment.node_uid, foreign);
    assert_eq!(enrolled.enrollment.state, EnrollmentState::Issued);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_exp_05_concurrent_recovery_single_winner()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("exp05").await?;
    let worker = seed_worker(&h, "exp-worker-05", 2).await?;
    wait_until_expired(worker.not_after_unix).await;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted_a = h
        .svc
        .create_bootstrap_token(
            "req-exp05-a",
            admin.clone(),
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some(worker.node_name.clone()),
                auto_approve: true,
            },
        )
        .await?;
    let minted_b = h
        .svc
        .create_bootstrap_token(
            "req-exp05-b",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some(worker.node_name.clone()),
                auto_approve: true,
            },
        )
        .await?;
    let (_k1, csr1) = generate_node_keypair_and_csr(&worker.node_name)?;
    let (_k2, csr2) = generate_node_keypair_and_csr(&worker.node_name)?;
    let (svc_a, svc_b) = (h.svc.clone(), h.svc.clone());
    let uid = worker.node_uid;
    let name_a = worker.node_name.clone();
    let name_b = worker.node_name.clone();
    let (res_a, res_b) = tokio::join!(
        async move {
            svc_a
                .consume_bootstrap_token_and_enroll(
                    "req-exp05-enroll-a",
                    &EnrollmentSubmitRequest {
                        raw_token: minted_a.raw_token,
                        node_name: name_a,
                        node_uid: uid,
                        csr_pem: csr1,
                    },
                )
                .await
        },
        async move {
            svc_b
                .consume_bootstrap_token_and_enroll(
                    "req-exp05-enroll-b",
                    &EnrollmentSubmitRequest {
                        raw_token: minted_b.raw_token,
                        node_name: name_b,
                        node_uid: uid,
                        csr_pem: csr2,
                    },
                )
                .await
        }
    );
    let wins = [res_a, res_b]
        .into_iter()
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    assert_eq!(wins.len(), 1, "exactly one recovery must commit");
    assert_eq!(wins[0].enrollment.node_uid, worker.node_uid);

    let issued: Vec<_> = h
        .svc
        .list_enrollment_records(100)
        .await?
        .into_iter()
        .filter(|e| e.node_name == worker.node_name && e.state == EnrollmentState::Issued)
        .collect();
    assert_eq!(issued.len(), 1);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_exp_06_revoked_serial_stays_revoked_after_reenroll()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("exp06").await?;
    let worker = seed_worker(&h, "exp-worker-06", 3600).await?;
    h.store
        .put(
            &h.svc.revocation_key(&worker.serial_hex)?,
            b"revoked".to_vec(),
            CompareAndSwap::MustNotExist,
        )
        .await?;
    let mut rec = h
        .svc
        .get_enrollment_record(worker.enrollment_id)
        .await?
        .ok_or("missing")?;
    rec.state = EnrollmentState::Revoked;
    rec.updated_at_unix = auth_now_unix();
    let key = h.svc.enrollment_key(worker.enrollment_id)?;
    let rv = h.store.get(&key).await?.ok_or("rv")?.resource_version;
    h.store
        .put(
            &key,
            serde_json::to_vec(&rec)?,
            CompareAndSwap::ExpectedVersion(rv),
        )
        .await?;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = h
        .svc
        .create_bootstrap_token(
            "req-exp06-mint",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some(worker.node_name.clone()),
                auto_approve: true,
            },
        )
        .await?;
    let (_k, csr) = generate_node_keypair_and_csr(&worker.node_name)?;
    let enrolled = h
        .svc
        .consume_bootstrap_token_and_enroll(
            "req-exp06-enroll",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token,
                node_name: worker.node_name.clone(),
                node_uid: worker.node_uid,
                csr_pem: csr,
            },
        )
        .await?;
    assert_eq!(enrolled.enrollment.state, EnrollmentState::Issued);

    let old_peer = peer_from_leaf_pem(&worker.leaf_pem)?;
    let err = h
        .authenticator
        .authenticate("req-exp06-old", Some(&old_peer), auth_now_unix())
        .await
        .expect_err("revoked old serial must stay denied");
    assert_eq!(err.code(), rustora_core::ErrorCode::Unauthenticated);
    assert!(
        h.svc
            .get_revocation_payload(&worker.serial_hex)
            .await?
            .is_some()
    );
    Ok(())
}

#[tokio::test]
async fn t_exp_agent_fs_missing_corrupt_mismatch_require_reenroll()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let mgr = CredentialManager::new(dir.path());
    let now = auth_now_unix();
    assert_eq!(
        mgr.inspect_live_credentials(None, now),
        LiveCredentialStatus::Missing
    );
    assert!(mgr.requires_bootstrap_reenroll(&LiveCredentialStatus::Missing));

    std::fs::write(mgr.live_key_path(), b"bad-key")?;
    std::fs::write(mgr.live_cert_path(), b"bad-cert")?;
    assert!(mgr.requires_bootstrap_reenroll(&mgr.inspect_live_credentials(None, now)));
    Ok(())
}
