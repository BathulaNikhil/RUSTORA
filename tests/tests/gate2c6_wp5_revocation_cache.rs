//! Gate 2C.6 WP 2C.6.5 — EtcdRevocationCache (real etcd 3.5.17 + rustls/mTLS).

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

use futures_util::StreamExt;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_api::{
    ApiState, EnrollmentService, EtcdRevocationCache, RevocationCacheConfig, RevocationCacheState,
    build_router, serve_http,
};
use rustora_core::{ClientCertMode, ResourceVersion, Result, RustoraError, TlsConfig};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    AuditEvent, AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy, ClientCertAuthenticator,
    EnrollmentRecord, EnrollmentState, IssuedCertificateRecord, LocalClusterCa,
    NodeCertIssueRequest, NodeCertificateAuthority, NodeIdentity, RevocationLookup,
    RevocationRecord, RevocationStatus, WorkerCertificateDirectory, auth_now_unix,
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

struct Harness {
    store: Arc<dyn StateStore>,
    svc: EnrollmentService,
    cache: Arc<EtcdRevocationCache>,
    authenticator: Arc<ClientCertAuthenticator>,
    ca: Arc<LocalClusterCa>,
    root: rustora_security::RootCaBundle,
    audit: Arc<RecordingAudit>,
    issuing_ca_der: Vec<u8>,
    metrics: PlatformMetrics,
}

struct SeededWorker {
    identity: NodeIdentity,
    leaf_pem: String,
    leaf_key_pem: String,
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
        keyspace.clone(),
        audited,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
        BootstrapTokenPolicy::default(),
    )?;
    let cache = EtcdRevocationCache::new(
        Arc::clone(&store),
        keyspace,
        RevocationCacheConfig::default(),
        metrics.clone(),
    )?;
    cache.start().await;
    cache.wait_until_healthy(Duration::from_secs(15)).await?;
    let issuing_ca_der = pem_to_der(ca.issuing_ca_cert_pem())?;
    let authenticator = Arc::new(ClientCertAuthenticator::new(
        issuing_ca_der.clone(),
        Arc::new(svc.clone()) as Arc<dyn WorkerCertificateDirectory>,
        Arc::clone(&cache) as Arc<dyn RevocationLookup>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    )?);
    Ok(Harness {
        store,
        svc,
        cache,
        authenticator,
        ca,
        root,
        audit,
        issuing_ca_der,
        metrics,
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
        decision_reason: Some("wp2c65".to_owned()),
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
        serial_hex: issued.serial_hex,
    })
}

async fn put_revocation(h: &Harness, serial: &str, payload: Vec<u8>) -> Result<()> {
    let key = h.svc.revocation_key(serial)?;
    h.store
        .put(&key, payload, CompareAndSwap::MustNotExist)
        .await?;
    Ok(())
}

async fn wait_cache_has(h: &Harness, serial: &str) -> Result<()> {
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if h.cache.contains_serial(serial).await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(RustoraError::unavailable(
        "timed out waiting for cache to observe revocation",
    ))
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

    let metrics = PlatformMetrics::new("wp2c65-http");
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

fn worker_connector(
    server_ca: &std::path::Path,
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<Arc<rustls::ClientConfig>> {
    build_client_tls_config(server_ca, Some(cert), Some(key))
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_cache_snapshot_watch_and_mtls_revoke()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("cache-snap").await?;
    assert_eq!(h.cache.state().await, RevocationCacheState::Healthy);
    let worker = seed_worker(&h, "cache-snap-worker").await?;

    // Non-revoked accepted via healthy cache NotRevoked.
    assert_eq!(
        h.cache.status(&worker.serial_hex).await?,
        RevocationStatus::NotRevoked
    );

    let live = spawn_server(&h).await?;
    let cert = live.dir.path().join("w.pem");
    let key = live.dir.path().join("w.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let worker_tls = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);
    let (status, resp) = tls_http(
        &worker_tls,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/cache-snap-worker/credentials",
    )
    .await?;
    assert_eq!(status, 200, "{resp}");

    // Put v2-shaped admin revocation (key presence).
    let payload = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "serialHex": worker.serial_hex,
        "nodeName": "cache-snap-worker",
        "nodeUid": worker.identity.node_uid(),
        "enrollmentId": Uuid::new_v4(),
        "issuerSerialHex": h.ca.issuing_ca_metadata().serial_hex,
        "spkiSha256Hex": "ab".repeat(32),
        "revokedAtUnix": auth_now_unix(),
        "revokedBy": "admin@rustora.io",
        "revokedByKind": "human_oidc",
        "reasonCode": "Admin",
        "source": "admin_api",
        "operationId": "cache-op-12345678"
    }))?;
    put_revocation(&h, &worker.serial_hex, payload).await?;
    wait_cache_has(&h, &worker.serial_hex).await?;
    assert_eq!(
        h.cache.status(&worker.serial_hex).await?,
        RevocationStatus::Revoked
    );

    let (status, resp) = tls_http(
        &worker_tls,
        live.addr,
        "GET",
        "/api/v1alpha1/nodes/cache-snap-worker/credentials",
    )
    .await?;
    assert_eq!(status, 401, "{resp}");

    let _ = live.shutdown.send(());
    h.cache.stop().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_cache_multi_instance_propagation() -> std::result::Result<(), Box<dyn std::error::Error>>
{
    let metrics_a = PlatformMetrics::new("cache-a");
    let metrics_b = PlatformMetrics::new("cache-b");
    let (store, _cfg) = common::connect_real_etcd("cache-multi", metrics_a.clone()).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);

    let cache_a = EtcdRevocationCache::new(
        Arc::clone(&store),
        keyspace.clone(),
        RevocationCacheConfig::default(),
        metrics_a,
    )?;
    let cache_b = EtcdRevocationCache::new(
        Arc::clone(&store),
        keyspace.clone(),
        RevocationCacheConfig::default(),
        metrics_b,
    )?;
    cache_a.start().await;
    cache_b.start().await;
    cache_a.wait_until_healthy(Duration::from_secs(15)).await?;
    cache_b.wait_until_healthy(Duration::from_secs(15)).await?;

    let serial = "aabbccddeeff00112233445566778899";
    let key = keyspace.resource_key("security.rustora.io", "revocations", None, serial)?;
    let v1 = RevocationRecord::rotation_grace_superseded(
        serial,
        auth_now_unix(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        1,
    );
    store
        .put(&key, serde_json::to_vec(&v1)?, CompareAndSwap::MustNotExist)
        .await?;

    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if cache_a.contains_serial(serial).await && cache_b.contains_serial(serial).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(cache_a.contains_serial(serial).await);
    assert!(cache_b.contains_serial(serial).await);
    assert_eq!(cache_a.status(serial).await?, RevocationStatus::Revoked);
    assert_eq!(cache_b.status(serial).await?, RevocationStatus::Revoked);

    // Disconnect B: stop supervisor â†’ degraded/stopped â†’ point-get still denies.
    cache_b.stop().await;
    assert_eq!(cache_b.state().await, RevocationCacheState::Stopped);
    assert_eq!(cache_b.status(serial).await?, RevocationStatus::Revoked);

    cache_a.stop().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_cache_compaction_resnapshot() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("cache-compact").await?;
    let serial = "00112233445566778899aabbccddeeff";
    let key = h.svc.revocation_key(serial)?;
    let v1 = RevocationRecord::rotation_grace_superseded(
        serial,
        auth_now_unix(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        2,
    );
    let rv = h
        .store
        .put(&key, serde_json::to_vec(&v1)?, CompareAndSwap::MustNotExist)
        .await?;
    wait_cache_has(&h, serial).await?;

    // Compact current cluster revision so watches started from revision 1 fail closed.
    let mut raw = etcd_client::Client::connect(common::etcd_endpoints(), None).await?;
    let status = raw.status().await?;
    let compact_rev = status.header().map_or_else(
        || i64::try_from(rv.as_u64()).unwrap_or(1),
        etcd_client::ResponseHeader::revision,
    );
    raw.compact(compact_rev, None).await?;

    // Open a watch from an old revision to prove compaction error path exists, then
    // ensure our cache either stays healthy or recovers to healthy and still revokes.
    let prefix = h.cache.prefix().to_owned();
    let mut bad = h.store.watch(&prefix, Some(ResourceVersion(1))).await?;
    let item = tokio::time::timeout(Duration::from_secs(5), bad.next()).await;
    assert!(item.is_ok(), "expected compaction/cancel from old watch");

    // Cache should still answer Revoked (healthy cache or point-get fallback).
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let st = h.cache.status(serial).await?;
        assert_eq!(st, RevocationStatus::Revoked);
        if h.cache.state().await == RevocationCacheState::Healthy
            || std::time::Instant::now() > deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(h.cache.status(serial).await?, RevocationStatus::Revoked);

    h.cache.stop().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_cache_degraded_point_get_and_fail_closed()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("cache-degraded").await?;
    let worker = seed_worker(&h, "cache-deg-worker").await?;
    assert_eq!(
        h.cache.status(&worker.serial_hex).await?,
        RevocationStatus::NotRevoked
    );

    // Stop cache â†’ Stopped â†’ must use point-get (still NotRevoked).
    h.cache.stop().await;
    assert_eq!(h.cache.state().await, RevocationCacheState::Stopped);
    assert_eq!(
        h.cache.status(&worker.serial_hex).await?,
        RevocationStatus::NotRevoked
    );

    let payload = serde_json::to_vec(&RevocationRecord::rotation_grace_superseded(
        &worker.serial_hex,
        auth_now_unix(),
        Uuid::new_v4(),
        worker.identity.node_uid(),
        0,
    ))?;
    put_revocation(&h, &worker.serial_hex, payload).await?;
    assert_eq!(
        h.cache.status(&worker.serial_hex).await?,
        RevocationStatus::Revoked
    );

    // Metrics should expose cache families without serial labels.
    let body = h.metrics.render_text()?;
    assert!(body.contains("rustora_revocation_cache_state"));
    assert!(!body.contains(&worker.serial_hex));
    Ok(())
}

/// ADR-030 / L-03 Option B: same keep-alive TLS socket must deny the *next* protected
/// request after revoke. Does **not** assert forced TCP teardown.
#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_l03_keepalive_same_socket_revoked_denied()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("l03-ka").await?;
    let worker = seed_worker(&h, "l03-ka-worker").await?;
    let live = spawn_server(&h).await?;
    let cert = live.dir.path().join("w.pem");
    let key = live.dir.path().join("w.key");
    std::fs::write(&cert, &worker.leaf_pem)?;
    std::fs::write(&key, &worker.leaf_key_pem)?;
    let connector = TlsConnector::from(worker_connector(&live.server_ca_path, &cert, &key)?);

    let tcp = TcpStream::connect(live.addr).await?;
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;

    let path = "/api/v1alpha1/nodes/l03-ka-worker/credentials";
    let req1 = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
    tls.write_all(req1.as_bytes()).await?;
    let mut buf = vec![0u8; 16384];
    let n = tls.read(&mut buf).await?;
    let r1 = String::from_utf8_lossy(&buf[..n]).into_owned();
    let status1 = r1
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    assert_eq!(status1, 200, "{r1}");

    let payload = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "serialHex": worker.serial_hex,
        "nodeName": "l03-ka-worker",
        "nodeUid": worker.identity.node_uid(),
        "enrollmentId": Uuid::new_v4(),
        "issuerSerialHex": h.ca.issuing_ca_metadata().serial_hex,
        "spkiSha256Hex": "cd".repeat(32),
        "revokedAtUnix": auth_now_unix(),
        "revokedBy": "admin@rustora.io",
        "revokedByKind": "human_oidc",
        "reasonCode": "Compromised",
        "source": "admin_api",
        "operationId": "l03-ka-op-123456"
    }))?;
    put_revocation(&h, &worker.serial_hex, payload).await?;
    wait_cache_has(&h, &worker.serial_hex).await?;

    let req2 = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tls.write_all(req2.as_bytes()).await?;
    let mut rest = Vec::new();
    tls.read_to_end(&mut rest).await?;
    let r2 = String::from_utf8_lossy(&rest).into_owned();
    let status2 = r2
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    assert_eq!(
        status2, 401,
        "same keep-alive connection must deny after revoke: {r2}"
    );

    let _ = live.shutdown.send(());
    h.cache.stop().await;
    Ok(())
}
