//! Gate 2C.5 WP3 â€” ClientCertAuthenticator with real etcd + real rustls peer certificates.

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

use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_api::EnrollmentService;
use rustora_core::{ClientCertMode, ErrorCode, Result, RustoraError, TlsConfig};
use rustora_observability::PlatformMetrics;
use rustora_security::{
    AuditEvent, AuditOutcome, AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy,
    ClientCertAuthenticator, EnrollmentRecord, EnrollmentState, IssuedCertificateRecord,
    LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority, NodeIdentity,
    PeerClientCertificate, PrincipalKind, RevocationLookup, RevocationStatus,
    WorkerCertificateDirectory, auth_now_unix, build_client_tls_config, build_server_tls_config,
    ensure_crypto_provider, generate_node_keypair_and_csr, verify_node_certificate_der,
};
use rustora_state::{CompareAndSwap, StateStore};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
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

struct AuthHarness {
    store: Arc<dyn StateStore>,
    svc: EnrollmentService,
    authenticator: ClientCertAuthenticator,
    ca: Arc<LocalClusterCa>,
    root: rustora_security::RootCaBundle,
    audit: Arc<RecordingAudit>,
    issuing_ca_der: Vec<u8>,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|der| der.as_ref().to_vec())
        .map_err(|err| RustoraError::internal(format!("failed to parse certificate PEM: {err}")))
}

async fn build_harness(label: &str) -> Result<AuthHarness> {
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
    let authenticator = ClientCertAuthenticator::new(
        issuing_ca_der.clone(),
        Arc::new(svc.clone()) as Arc<dyn WorkerCertificateDirectory>,
        Arc::new(svc.clone()) as Arc<dyn RevocationLookup>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    )?;
    Ok(AuthHarness {
        store,
        svc,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
    })
}

struct SeededWorker {
    identity: NodeIdentity,
    leaf_der: Vec<u8>,
    leaf_pem: String,
    leaf_key_pem: String,
    serial_hex: String,
    enrollment_id: Uuid,
}

async fn seed_issued_worker(h: &AuthHarness, node_name: &str) -> Result<SeededWorker> {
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
        decision_reason: Some("wp3-test".to_owned()),
        previous_serial_hex: None,
        previous_serial_valid_until_unix: None,
        rotation_generation: 0,
    };
    let enroll_key = h.svc.enrollment_key(enrollment_id)?;
    h.store
        .put(
            &enroll_key,
            serde_json::to_vec(&enrollment).map_err(|e| RustoraError::internal(e.to_string()))?,
            CompareAndSwap::MustNotExist,
        )
        .await?;

    let record = IssuedCertificateRecord {
        serial_hex: issued.serial_hex.clone(),
        node_name: identity.node_name().to_owned(),
        node_uid: identity.node_uid(),
        enrollment_id,
        spki_sha256_hex: verified.public_key_sha256_hex,
        issuer_serial_hex: h.ca.issuing_ca_metadata().serial_hex.clone(),
        not_before_unix: issued.not_before_unix,
        not_after_unix: issued.not_after_unix,
        issued_at_unix: now,
    };
    h.svc.persist_issued_certificate_unique(&record).await?;

    Ok(SeededWorker {
        identity,
        leaf_der,
        leaf_pem: issued.leaf_cert_pem,
        leaf_key_pem: key_pem.expose_secret().clone(),
        serial_hex: issued.serial_hex,
        enrollment_id,
    })
}

fn peer_from_leaf(leaf_der: &[u8]) -> PeerClientCertificate {
    PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(leaf_der.to_vec())])
        .expect("peer")
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_authenticates_valid_issued_worker()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp3-ok").await?;
    let worker = seed_issued_worker(&h, "wp3-worker-ok").await?;
    let peer = peer_from_leaf(&worker.leaf_der);
    let session = h
        .authenticator
        .authenticate("req-wp3-ok", Some(&peer), auth_now_unix())
        .await?;
    assert_eq!(session.node_name(), worker.identity.node_name());
    assert_eq!(session.node_uid(), worker.identity.node_uid());
    assert_eq!(session.serial_hex(), worker.serial_hex);
    assert_eq!(session.enrollment_id(), worker.enrollment_id);
    assert_eq!(session.principal().kind, PrincipalKind::WorkerNode);
    assert!(
        h.audit
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.outcome == AuditOutcome::Allowed)
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_denies_unknown_revoked_and_pending_audit()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp3-deny").await?;
    assert!(
        h.authenticator
            .authenticate("req-miss", None, auth_now_unix())
            .await
            .is_err()
    );

    let worker = seed_issued_worker(&h, "wp3-worker-unk").await?;
    let peer = peer_from_leaf(&worker.leaf_der);
    let issued_key = h.svc.issued_certificate_key(&worker.serial_hex)?;
    let stored = h.store.get(&issued_key).await?.expect("issued");
    h.store.delete(&issued_key, stored.resource_version).await?;
    assert!(
        h.authenticator
            .authenticate("req-unk", Some(&peer), auth_now_unix())
            .await
            .is_err()
    );

    let worker2 = seed_issued_worker(&h, "wp3-worker-rev").await?;
    let peer2 = peer_from_leaf(&worker2.leaf_der);
    let rev_key = h.svc.revocation_key(&worker2.serial_hex)?;
    h.store
        .put(
            &rev_key,
            br#"{"revoked":true,"reason":"wp3"}"#.to_vec(),
            CompareAndSwap::MustNotExist,
        )
        .await?;
    let err = h
        .authenticator
        .authenticate("req-rev", Some(&peer2), auth_now_unix())
        .await
        .expect_err("revoked");
    assert_eq!(err.code(), ErrorCode::Unauthenticated);
    assert_eq!(
        RevocationLookup::status(&h.svc, &worker2.serial_hex).await?,
        RevocationStatus::Revoked
    );

    let worker3 = seed_issued_worker(&h, "wp3-worker-ipa").await?;
    let mut enrollment = h
        .svc
        .get_enrollment_record(worker3.enrollment_id)
        .await?
        .expect("enroll");
    enrollment.state = EnrollmentState::IssuedPendingAudit;
    let ek = h.svc.enrollment_key(worker3.enrollment_id)?;
    let cur = h.store.get(&ek).await?.expect("enroll key");
    h.store
        .put(
            &ek,
            serde_json::to_vec(&enrollment)?,
            CompareAndSwap::ExpectedVersion(cur.resource_version),
        )
        .await?;
    let peer3 = peer_from_leaf(&worker3.leaf_der);
    assert!(
        h.authenticator
            .authenticate("req-ipa", Some(&peer3), auth_now_unix())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_tls_handshake_peer_cert_authenticates_via_etcd()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let h = build_harness("wp3-tls").await?;
    let worker = seed_issued_worker(&h, "wp3-worker-tls").await?;

    let dir = tempdir()?;
    let server = h.root.issue_server_tls_certificate(
        "rustora-control-plane",
        &["localhost".to_owned()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        3600,
    )?;
    let client_ca_path = dir.path().join("client-ca.pem");
    let server_ca_path = dir.path().join("server-ca.pem");
    let srv_cert_path = dir.path().join("srv.pem");
    let srv_key_path = dir.path().join("srv.key");
    let cli_cert_path = dir.path().join("cli.pem");
    let cli_key_path = dir.path().join("cli.key");
    std::fs::write(&client_ca_path, h.ca.issuing_ca_cert_pem())?;
    std::fs::write(&server_ca_path, &server.ca_bundle_pem)?;
    std::fs::write(&srv_cert_path, &server.cert_pem)?;
    std::fs::write(&srv_key_path, server.key_pem.expose_secret())?;
    std::fs::write(&cli_cert_path, &worker.leaf_pem)?;
    std::fs::write(&cli_key_path, &worker.leaf_key_pem)?;

    let server_cfg = build_server_tls_config(&TlsConfig {
        enabled: true,
        cert_path: Some(srv_cert_path),
        key_path: Some(srv_key_path),
        client_ca_path: Some(client_ca_path),
        client_cert_mode: Some(ClientCertMode::OptionalVerified),
    })?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        let peer = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(PeerClientCertificate::from_rustls_peer_certificates)
            .ok_or_else(|| "missing peer".to_owned())?;
        let mut buf = [0u8; 4];
        let _ = tls.read(&mut buf).await;
        Ok::<_, String>(peer)
    });

    let connector = TlsConnector::from(build_client_tls_config(
        &server_ca_path,
        Some(cli_cert_path.as_path()),
        Some(cli_key_path.as_path()),
    )?);
    let tcp = TcpStream::connect(addr).await?;
    let mut client = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    client.write_all(b"ping").await?;
    let peer = server_task
        .await
        .map_err(|err| format!("server join: {err}"))?
        .map_err(|err| format!("server tls: {err}"))?;
    assert_eq!(peer.leaf_der(), worker.leaf_der.as_slice());

    let session = h
        .authenticator
        .authenticate("req-wp3-tls", Some(&peer), auth_now_unix())
        .await?;
    assert_eq!(session.serial_hex(), worker.serial_hex);
    assert_eq!(session.node_name(), "wp3-worker-tls");
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_forged_headers_irrelevant_to_authenticator_identity()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("wp3-hdr").await?;
    let worker = seed_issued_worker(&h, "wp3-worker-hdr").await?;
    let peer = peer_from_leaf(&worker.leaf_der);
    // Authenticator has no header channel â€” identity comes only from peer+etcd.
    let session = h
        .authenticator
        .authenticate("req-hdr", Some(&peer), auth_now_unix())
        .await?;
    assert_eq!(session.node_name(), "wp3-worker-hdr");
    assert_ne!(session.node_name(), "forged-other-node");
    Ok(())
}
