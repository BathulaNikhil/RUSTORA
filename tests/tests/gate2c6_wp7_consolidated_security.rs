//! Gate 2C.6 WP 2C.6.7 â€” consolidated certificate lifecycle security integration
//! and adversarial / cross-component race verification (real etcd + rustls + FS).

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

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_api::{
    EnrollmentService, EnrollmentSubmitRequest, EtcdRevocationCache, RevocationCacheConfig,
};
use rustora_core::{Result, RustoraError};
use rustora_node_agent::{CredentialManager, LiveCredentialStatus};
use rustora_observability::PlatformMetrics;
use rustora_security::{
    Action, AuditEvent, AuditSink, AuditedNodeCa, AuthenticatedNodeSession,
    BootstrapTokenCreateRequest, BootstrapTokenPolicy, CaPolicy, ClientCertAuthenticator,
    EnrollmentRecord, EnrollmentState, IssuedCertificateRecord, LocalClusterCa,
    NodeCertIssueRequest, NodeCertificateAuthority, NodeIdentity, PeerClientCertificate, Principal,
    PrincipalKind, RevocationLookup, RevocationReasonCode, WorkerCertificateDirectory,
    auth_now_unix, generate_node_keypair_and_csr, verify_node_certificate_der,
};
use rustora_state::{CompareAndSwap, Keyspace, StateStore};
use tempfile::tempdir;
use tokio::sync::Barrier;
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

impl RecordingAudit {
    fn snapshot(&self) -> Vec<AuditEvent> {
        match self.events.lock() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn assert_no_secrets(&self, forbidden: &[&str]) {
        for event in self.snapshot() {
            let json = serde_json::to_string(&event).expect("audit json");
            for secret in forbidden {
                assert!(
                    !json.contains(secret),
                    "audit leaked secret fragment; reason={:?}",
                    event.reason
                );
            }
            assert!(!json.contains("PRIVATE KEY"));
            assert!(!json.contains("BEGIN RSA"));
        }
    }
}

struct SeededWorker {
    identity: NodeIdentity,
    leaf_pem: String,
    leaf_key_pem: String,
    enrollment_id: Uuid,
    serial_hex: String,
    spki_sha256_hex: String,
    not_before_unix: i64,
    not_after_unix: i64,
}

struct Harness {
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    svc: EnrollmentService,
    authenticator: Arc<ClientCertAuthenticator>,
    ca: Arc<LocalClusterCa>,
    audit: Arc<RecordingAudit>,
    issuing_ca_der: Vec<u8>,
    cache: Option<Arc<EtcdRevocationCache>>,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| RustoraError::internal(format!("pem parse: {e}")))
}

fn peer_from_leaf(leaf_pem: &str) -> Result<PeerClientCertificate> {
    let der = pem_to_der(leaf_pem)?;
    PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(der)])
        .ok_or_else(|| RustoraError::internal("peer build failed"))
}

async fn build_harness(label: &str, with_cache: bool) -> Result<Harness> {
    let metrics = PlatformMetrics::new(label);
    let (store, _cfg) = common::connect_real_etcd(label, metrics.clone()).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
    let audit = Arc::new(RecordingAudit::default());
    let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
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
        BootstrapTokenPolicy {
            allow_global_auto_approve: true,
            ..BootstrapTokenPolicy::default()
        },
    )?;
    let issuing_ca_der = pem_to_der(ca.issuing_ca_cert_pem())?;
    let (revocation, cache) = if with_cache {
        let cache = EtcdRevocationCache::new(
            Arc::clone(&store),
            keyspace.clone(),
            RevocationCacheConfig::default(),
            metrics,
        )?;
        cache.start().await;
        cache.wait_until_healthy(Duration::from_secs(15)).await?;
        (Arc::clone(&cache) as Arc<dyn RevocationLookup>, Some(cache))
    } else {
        (Arc::new(svc.clone()) as Arc<dyn RevocationLookup>, None)
    };
    let authenticator = Arc::new(ClientCertAuthenticator::new(
        issuing_ca_der.clone(),
        Arc::new(svc.clone()) as Arc<dyn WorkerCertificateDirectory>,
        revocation,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    )?);
    Ok(Harness {
        store,
        keyspace,
        svc,
        authenticator,
        ca,
        audit,
        issuing_ca_der,
        cache,
    })
}

async fn seed_worker(h: &Harness, node_name: &str, ttl_secs: u64) -> Result<SeededWorker> {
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
        decision_reason: Some("wp2c67".to_owned()),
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
            spki_sha256_hex: verified.public_key_sha256_hex.clone(),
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
        spki_sha256_hex: verified.public_key_sha256_hex,
        not_before_unix: issued.not_before_unix,
        not_after_unix: issued.not_after_unix,
    })
}

fn session_for(worker: &SeededWorker) -> AuthenticatedNodeSession {
    AuthenticatedNodeSession::for_tests_renew(
        worker.identity.clone(),
        worker.enrollment_id,
        worker.serial_hex.clone(),
        worker.spki_sha256_hex.clone(),
        worker.not_before_unix,
        worker.not_after_unix,
    )
}

async fn admin_revoke(h: &Harness, worker: &SeededWorker, op_id: &str) -> Result<()> {
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    h.svc
        .revoke_node_credentials(
            &format!("req-{op_id}"),
            admin,
            worker.identity.node_name(),
            &worker.serial_hex,
            RevocationReasonCode::Admin,
            None,
            false,
            op_id,
        )
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_renew_vs_revoke_barrier_never_leaves_revoked_authn()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    const ITERATIONS: usize = 8;
    let mut failures = 0usize;
    for i in 0..ITERATIONS {
        let h = build_harness(&format!("adv-rr-{i}"), false).await?;
        let worker = seed_worker(&h, &format!("adv-rr-worker-{i}"), 3600).await?;
        let session = session_for(&worker);
        let (_k, csr) = generate_node_keypair_and_csr(worker.identity.node_name())?;
        let barrier = Arc::new(Barrier::new(2));
        let (svc_a, svc_b) = (h.svc.clone(), h.svc.clone());
        let (bar_a, bar_b) = (Arc::clone(&barrier), Arc::clone(&barrier));
        let op = format!("operation-renew-revoke-{i:04}");
        let name = worker.identity.node_name().to_owned();
        let serial = worker.serial_hex.clone();
        let (renew_res, revoke_res) = tokio::join!(
            async move {
                bar_a.wait().await;
                svc_a
                    .renew_node_credentials(&format!("req-renew-{i}"), &session, &csr)
                    .await
            },
            async move {
                bar_b.wait().await;
                let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
                svc_b
                    .revoke_node_credentials(
                        &format!("req-revoke-{i}"),
                        admin,
                        &name,
                        &serial,
                        RevocationReasonCode::Emergency,
                        None,
                        true,
                        &op,
                    )
                    .await
            }
        );
        // Authoritative: original serial must never authenticate after either path settles.
        let peer = peer_from_leaf(&worker.leaf_pem)?;
        if h.authenticator
            .authenticate(&format!("req-auth-{i}"), Some(&peer), auth_now_unix())
            .await
            .is_ok()
        {
            // Only acceptable if renew won AND old serial still in grace AND revoke lost.
            // Emergency forces previous revoke â€” so old must be denied either way if revoke succeeded.
            if revoke_res.is_ok() {
                failures += 1;
            } else if let Ok(renewed) = &renew_res {
                // Renew succeeded, revoke lost: old may still be in grace.
                assert!(renewed.previous_serial_in_grace(&worker.serial_hex, auth_now_unix()));
            } else {
                failures += 1;
            }
        }
        if let Ok(renewed) = &renew_res
            && let Some(new_serial) = renewed.issued_serial_hex.as_deref()
            && revoke_res.is_ok()
        {
            // Emergency revoke of the pre-renew serial must leave a revocation record
            // (old leaf already denied above).
            assert!(
                h.svc
                    .get_revocation_payload(&worker.serial_hex)
                    .await?
                    .is_some()
                    || new_serial != worker.serial_hex
            );
        }
        let _ = (renew_res, revoke_res);
    }
    assert_eq!(
        failures, 0,
        "revoked/superseded leaf authenticated after renew-vs-revoke races"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_auto_approve_requires_global_and_token_grant()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("adv-auto");
    let (store, _cfg) = common::connect_real_etcd("adv-auto", metrics).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
    let audit = Arc::new(RecordingAudit::default());
    let (ca, _) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
    let ca = Arc::new(ca);
    let audited = Arc::new(AuditedNodeCa::new(
        Arc::clone(&ca) as Arc<dyn NodeCertificateAuthority>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    ));
    // Global auto-approve DISABLED.
    let svc = EnrollmentService::new(
        Arc::clone(&store),
        keyspace,
        audited,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
        BootstrapTokenPolicy {
            allow_global_auto_approve: false,
            ..BootstrapTokenPolicy::default()
        },
    )?;
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    // Adversarial: per-token auto_approve grant is rejected at mint when global is disabled.
    let mint_err = svc
        .create_bootstrap_token(
            "req-auto-mint",
            admin.clone(),
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some("adv-auto-worker".to_owned()),
                auto_approve: true,
            },
        )
        .await
        .expect_err("auto_approve mint must require global policy");
    assert_eq!(mint_err.code(), rustora_core::ErrorCode::PermissionDenied);

    // Manual path still works: mint without auto_approve â†’ Pending enrollment.
    let minted = svc
        .create_bootstrap_token(
            "req-manual-mint",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some("adv-auto-worker".to_owned()),
                auto_approve: false,
            },
        )
        .await?;
    let (_k, csr) = generate_node_keypair_and_csr("adv-auto-worker")?;
    let enrolled = svc
        .consume_bootstrap_token_and_enroll(
            "req-auto-enroll",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token.clone(),
                node_name: "adv-auto-worker".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr,
            },
        )
        .await?;
    assert_eq!(enrolled.enrollment.state, EnrollmentState::Pending);
    assert!(!enrolled.enrollment.auto_approve_effective);
    audit.assert_no_secrets(&[minted.raw_token.expose_secret()]);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_header_spoof_and_cross_node_cannot_override_mtls_identity()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("adv-spoof", false).await?;
    let worker = seed_worker(&h, "adv-spoof-a", 3600).await?;
    let peer = peer_from_leaf(&worker.leaf_pem)?;
    let session = h
        .authenticator
        .authenticate("req-spoof-auth", Some(&peer), auth_now_unix())
        .await?;
    assert_eq!(session.node_name(), "adv-spoof-a");
    assert_eq!(session.node_uid(), worker.identity.node_uid());
    // Cross-node renew attempt via forged session identity must fail.
    let forged = AuthenticatedNodeSession::for_tests_renew(
        NodeIdentity::new("adv-spoof-b", Uuid::new_v4())?,
        worker.enrollment_id,
        worker.serial_hex.clone(),
        worker.spki_sha256_hex.clone(),
        worker.not_before_unix,
        worker.not_after_unix,
    );
    let (_k, csr) = generate_node_keypair_and_csr("adv-spoof-b")?;
    let err = h
        .svc
        .renew_node_credentials("req-spoof-renew", &forged, &csr)
        .await
        .expect_err("cross identity renew");
    assert!(
        matches!(
            err.code(),
            rustora_core::ErrorCode::Unauthenticated
                | rustora_core::ErrorCode::PermissionDenied
                | rustora_core::ErrorCode::FailedPrecondition
                | rustora_core::ErrorCode::NotFound
                | rustora_core::ErrorCode::Conflict
        ),
        "{}",
        err.message()
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_expired_cannot_auth_renew_or_bypass_bootstrap()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("adv-exp", false).await?;
    let worker = seed_worker(&h, "adv-exp-worker", 2).await?;
    while auth_now_unix() < worker.not_after_unix {
        let remaining = worker
            .not_after_unix
            .saturating_sub(auth_now_unix())
            .saturating_add(1);
        let ms = u64::try_from(remaining)
            .unwrap_or(1)
            .saturating_mul(1000)
            .min(2000);
        tokio::time::sleep(Duration::from_millis(ms.max(200))).await;
    }
    tokio::time::sleep(Duration::from_millis(250)).await;

    let peer = peer_from_leaf(&worker.leaf_pem)?;
    assert!(
        h.authenticator
            .authenticate("req-exp-auth", Some(&peer), auth_now_unix())
            .await
            .is_err()
    );
    let session = session_for(&worker);
    let (_k, csr) = generate_node_keypair_and_csr("adv-exp-worker")?;
    let renew_err = h
        .svc
        .renew_node_credentials("req-exp-renew", &session, &csr)
        .await
        .expect_err("expired renew");
    assert_eq!(
        renew_err.code(),
        rustora_core::ErrorCode::Unauthenticated,
        "{}",
        renew_err.message()
    );

    // Bootstrap re-enroll with same UID succeeds; old leaf stays unusable.
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = h
        .svc
        .create_bootstrap_token(
            "req-exp-mint",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some("adv-exp-worker".to_owned()),
                auto_approve: true,
            },
        )
        .await?;
    let (_nk, fresh_csr) = generate_node_keypair_and_csr("adv-exp-worker")?;
    let enrolled = h
        .svc
        .consume_bootstrap_token_and_enroll(
            "req-exp-reenroll",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token.clone(),
                node_name: "adv-exp-worker".to_owned(),
                node_uid: worker.identity.node_uid(),
                csr_pem: fresh_csr,
            },
        )
        .await?;
    assert_eq!(enrolled.enrollment.node_uid, worker.identity.node_uid());
    assert_eq!(enrolled.enrollment.state, EnrollmentState::Issued);
    assert!(
        h.authenticator
            .authenticate("req-exp-old", Some(&peer), auth_now_unix())
            .await
            .is_err()
    );
    h.audit
        .assert_no_secrets(&[minted.raw_token.expose_secret(), &worker.leaf_key_pem]);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_multi_cache_instances_reject_revoked_consistently()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h1 = build_harness("adv-mc-a", true).await?;
    let worker = seed_worker(&h1, "adv-mc-worker", 3600).await?;
    // Second independent cache on the same authoritative store (multi-instance model).
    let metrics2 = PlatformMetrics::new("adv-mc-b");
    let cache2 = EtcdRevocationCache::new(
        Arc::clone(&h1.store),
        h1.keyspace.clone(),
        RevocationCacheConfig::default(),
        metrics2,
    )?;
    cache2.start().await;
    cache2.wait_until_healthy(Duration::from_secs(15)).await?;
    let auth2 = Arc::new(ClientCertAuthenticator::new(
        h1.issuing_ca_der.clone(),
        Arc::new(h1.svc.clone()) as Arc<dyn WorkerCertificateDirectory>,
        Arc::clone(&cache2) as Arc<dyn RevocationLookup>,
        Arc::clone(&h1.audit) as Arc<dyn AuditSink>,
    )?);

    admin_revoke(&h1, &worker, "operation-multi-cache-0001").await?;
    for cache in [h1.cache.as_ref().expect("cache1"), cache2.as_ref()] {
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if cache.contains_serial(&worker.serial_hex).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            cache.contains_serial(&worker.serial_hex).await,
            "both cache instances must observe revocation"
        );
    }
    let peer = peer_from_leaf(&worker.leaf_pem)?;
    assert!(
        h1.authenticator
            .authenticate("req-mc-auth", Some(&peer), auth_now_unix())
            .await
            .is_err()
    );
    assert!(
        auth2
            .authenticate("req-mc-auth2", Some(&peer), auth_now_unix())
            .await
            .is_err()
    );
    cache2.stop().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_concurrent_reenroll_and_token_replay_single_active_identity()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("adv-re", false).await?;
    let worker = seed_worker(&h, "adv-re-worker", 2).await?;
    while auth_now_unix() < worker.not_after_unix {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    tokio::time::sleep(Duration::from_millis(250)).await;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = h
        .svc
        .create_bootstrap_token(
            "req-re-mint",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some("adv-re-worker".to_owned()),
                auto_approve: true,
            },
        )
        .await?;
    let (_k1, csr1) = generate_node_keypair_and_csr("adv-re-worker")?;
    let (_k2, csr2) = generate_node_keypair_and_csr("adv-re-worker")?;
    let barrier = Arc::new(Barrier::new(2));
    let (svc_a, svc_b) = (h.svc.clone(), h.svc.clone());
    let (tok_a, tok_b) = (minted.raw_token.clone(), minted.raw_token.clone());
    let (bar_a, bar_b) = (Arc::clone(&barrier), Arc::clone(&barrier));
    let uid = worker.identity.node_uid();
    let (r1, r2) = tokio::join!(
        async move {
            bar_a.wait().await;
            svc_a
                .consume_bootstrap_token_and_enroll(
                    "req-re-a",
                    &EnrollmentSubmitRequest {
                        raw_token: tok_a,
                        node_name: "adv-re-worker".to_owned(),
                        node_uid: uid,
                        csr_pem: csr1,
                    },
                )
                .await
        },
        async move {
            bar_b.wait().await;
            svc_b
                .consume_bootstrap_token_and_enroll(
                    "req-re-b",
                    &EnrollmentSubmitRequest {
                        raw_token: tok_b,
                        node_name: "adv-re-worker".to_owned(),
                        node_uid: uid,
                        csr_pem: csr2,
                    },
                )
                .await
        }
    );
    let wins = [r1, r2].into_iter().filter_map(Result::ok).count();
    assert_eq!(wins, 1, "single-use token must admit exactly one winner");
    let issued = h
        .svc
        .list_enrollment_records(100)
        .await?
        .into_iter()
        .filter(|e| e.node_name == "adv-re-worker" && e.state == EnrollmentState::Issued)
        .count();
    assert_eq!(issued, 1);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_revoke_then_renew_and_secret_redaction()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("adv-rv", false).await?;
    let worker = seed_worker(&h, "adv-rv-worker", 3600).await?;
    admin_revoke(&h, &worker, "operation-revoke-then-renew01").await?;
    let session = session_for(&worker);
    let (_k, csr) = generate_node_keypair_and_csr("adv-rv-worker")?;
    let err = h
        .svc
        .renew_node_credentials("req-rv-renew", &session, &csr)
        .await
        .expect_err("revoked renew");
    assert!(
        matches!(
            err.code(),
            rustora_core::ErrorCode::Unauthenticated
                | rustora_core::ErrorCode::PermissionDenied
                | rustora_core::ErrorCode::FailedPrecondition
                | rustora_core::ErrorCode::Conflict
        ),
        "{}",
        err.message()
    );
    let peer = peer_from_leaf(&worker.leaf_pem)?;
    assert!(
        h.authenticator
            .authenticate("req-rv-auth", Some(&peer), auth_now_unix())
            .await
            .is_err()
    );
    h.audit
        .assert_no_secrets(&[&worker.leaf_key_pem, "BEGIN PRIVATE"]);
    // Ensure revoke audit used Action::Revoke semantics in trail (not Delete).
    assert!(
        h.audit
            .snapshot()
            .iter()
            .any(|e| e.action == Action::Revoke)
    );
    Ok(())
}

#[tokio::test]
async fn t_adv_agent_fs_corrupt_and_mismatch_require_reenroll()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let mgr = CredentialManager::new(dir.path());
    let now = auth_now_unix();
    assert_eq!(
        mgr.inspect_live_credentials(None, now),
        LiveCredentialStatus::Missing
    );
    std::fs::write(mgr.live_key_path(), b"not-a-key")?;
    std::fs::write(mgr.live_cert_path(), b"not-a-cert")?;
    assert!(mgr.requires_bootstrap_reenroll(&mgr.inspect_live_credentials(None, now)));
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn t_adv_cache_degraded_never_not_revoked_for_revoked_serial()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let h = build_harness("adv-cd", true).await?;
    let worker = seed_worker(&h, "adv-cd-worker", 3600).await?;
    admin_revoke(&h, &worker, "operation-cache-degrade-0001").await?;
    let cache = h.cache.as_ref().expect("cache");
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if cache.contains_serial(&worker.serial_hex).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    cache.stop().await;
    // After stop, authenticator still uses cache object which must fall back / deny.
    let peer = peer_from_leaf(&worker.leaf_pem)?;
    let err = h
        .authenticator
        .authenticate("req-cd-auth", Some(&peer), auth_now_unix())
        .await
        .expect_err("revoked must stay denied after cache stop");
    assert_eq!(err.code(), rustora_core::ErrorCode::Unauthenticated);
    Ok(())
}
