//! Gate 2C.3 real `etcd v3` integration and security test suite for Bootstrap Tokens,
//! atomic single-use enrollment consumption, replay/concurrency prevention, restart durability,
//! secret non-leakage, audit fail-closed enforcement, and certificate serial uniqueness.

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

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustora_api::{EnrollmentService, EnrollmentSubmitRequest};
use rustora_core::{ErrorCode, Result, RustoraError};
use rustora_observability::PlatformMetrics;
use rustora_security::{
    AuditEvent, AuditOutcome, AuditSink, AuditedNodeCa, BootstrapTokenCreateRequest,
    BootstrapTokenPolicy, CaPolicy, EnrollmentState, IssuedCertificateRecord, LocalClusterCa,
    Principal, PrincipalKind, Redacted, generate_node_keypair_and_csr, parse_bootstrap_token,
    parse_poll_token,
};
use rustora_state::{CompareAndSwap, EtcdConfig, EtcdStateStore, Keyspace, StateStore};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use uuid::Uuid;

#[derive(Debug, Default)]
struct ToggleAuditSink {
    events: Mutex<Vec<AuditEvent>>,
    fail: Mutex<bool>,
}

impl ToggleAuditSink {
    fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.lock().map_or_default(|g| g.clone())
    }

    fn set_fail(&self, fail: bool) {
        if let Ok(mut g) = self.fail.lock() {
            *g = fail;
        }
    }
}

#[async_trait]
impl AuditSink for ToggleAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        if let Ok(g) = self.fail.lock()
            && *g
        {
            return Err(RustoraError::unavailable("audit sink unavailable"));
        }
        if let Ok(mut g) = self.events.lock() {
            g.push(event.clone());
        }
        Ok(())
    }
}

fn build_enrollment_service(
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    policy: BootstrapTokenPolicy,
) -> Result<(EnrollmentService, Arc<ToggleAuditSink>)> {
    let audit = Arc::new(ToggleAuditSink::default());
    let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
    let audited_ca = Arc::new(AuditedNodeCa::new(
        Arc::new(ca),
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    ));
    let svc = EnrollmentService::new(
        store,
        keyspace,
        audited_ca,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
        policy,
    )?;
    Ok((svc, audit))
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_invalid_policy_token_creation_rejected()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c3-bad-policy");
    let (store, _cfg) = common::connect_real_etcd("g2c3-bad-policy", metrics).await?;
    let ks = store.keyspace().clone();
    let (svc, _) = build_enrollment_service(Arc::new(store), ks, BootstrapTokenPolicy::default())?;
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);

    // Invalid policies fail closed (autoApprove=true while global policy is false, bad TTL, bad node).
    for req in [
        BootstrapTokenCreateRequest {
            ttl_secs: Some(300),
            allowed_node_name: None,
            auto_approve: true,
        },
        BootstrapTokenCreateRequest {
            ttl_secs: Some(1),
            allowed_node_name: None,
            auto_approve: false,
        },
        BootstrapTokenCreateRequest {
            ttl_secs: Some(300),
            allowed_node_name: Some("BAD_NODE".to_owned()),
            auto_approve: false,
        },
    ] {
        assert!(
            svc.create_bootstrap_token("req-bad-policy", admin.clone(), &req)
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_invalid_token_digest_mismatch_and_wrong_node_rejected()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c3-reject");
    let (store, _cfg) = common::connect_real_etcd("g2c3-reject", metrics).await?;
    let ks = store.keyspace().clone();
    let store_arc: Arc<dyn StateStore> = Arc::new(store);
    let (svc, _) =
        build_enrollment_service(Arc::clone(&store_arc), ks, BootstrapTokenPolicy::default())?;
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);

    let minted = svc
        .create_bootstrap_token(
            "req-mint-reject-suite",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some("worker-01".to_owned()),
                auto_approve: false,
            },
        )
        .await?;
    let parsed = parse_bootstrap_token(minted.raw_token.expose_secret())?;
    let (_, csr1) = generate_node_keypair_and_csr("worker-01")?;
    let (_, csr2) = generate_node_keypair_and_csr("worker-02")?;
    let worker1_uid = Uuid::new_v4();

    // Malformed token, unknown token ID, digest mismatch, and wrong allowedNodeName.
    let mut tampered = parsed.secret.expose_secret().clone();
    tampered.replace_range(0..1, if tampered.starts_with('A') { "B" } else { "A" });

    let malformed_err = svc
        .consume_bootstrap_token_and_enroll(
            "req-malformed",
            &EnrollmentSubmitRequest {
                raw_token: Redacted::new("not-a-token".to_owned()),
                node_name: "worker-01".to_owned(),
                node_uid: worker1_uid,
                csr_pem: csr1.clone(),
            },
        )
        .await
        .err()
        .ok_or("malformed token must fail")?;
    assert_eq!(malformed_err.code(), ErrorCode::Unauthenticated);

    let unknown_err = svc
        .consume_bootstrap_token_and_enroll(
            "req-unknown",
            &EnrollmentSubmitRequest {
                raw_token: Redacted::new(format!(
                    "rbt_{}.{}",
                    "0".repeat(32),
                    parsed.secret.expose_secret()
                )),
                node_name: "worker-01".to_owned(),
                node_uid: worker1_uid,
                csr_pem: csr1.clone(),
            },
        )
        .await
        .err()
        .ok_or("unknown token must fail")?;
    assert_eq!(unknown_err.code(), ErrorCode::Unauthenticated);

    let digest_err = svc
        .consume_bootstrap_token_and_enroll(
            "req-digest",
            &EnrollmentSubmitRequest {
                raw_token: Redacted::new(format!("rbt_{}.{tampered}", minted.token_id)),
                node_name: "worker-01".to_owned(),
                node_uid: worker1_uid,
                csr_pem: csr1,
            },
        )
        .await
        .err()
        .ok_or("digest mismatch must fail")?;
    assert_eq!(digest_err.code(), ErrorCode::Unauthenticated);

    let wrong_node_err = svc
        .consume_bootstrap_token_and_enroll(
            "req-wrong-node",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token,
                node_name: "worker-02".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr2,
            },
        )
        .await
        .err()
        .ok_or("wrong node name must fail")?;
    assert_eq!(wrong_node_err.code(), ErrorCode::PermissionDenied);
    assert_eq!(svc.list_enrollment_records(100).await?.len(), 0);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_valid_consumption_replay_prevention_and_secret_non_leakage()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c3-valid");
    let (store, _cfg) = common::connect_real_etcd("g2c3-valid", metrics).await?;
    let ks = store.keyspace().clone();
    let store_arc: Arc<dyn StateStore> = Arc::new(store);
    let (svc, audit) =
        build_enrollment_service(Arc::clone(&store_arc), ks, BootstrapTokenPolicy::default())?;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = svc
        .create_bootstrap_token(
            "req-mint-valid",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some("worker-01".to_owned()),
                auto_approve: false,
            },
        )
        .await?;
    let parsed_minted = parse_bootstrap_token(minted.raw_token.expose_secret())?;

    // Raw secret MUST NEVER appear in etcd!
    let token_key = svc.bootstrap_token_key(&minted.token_id)?;
    let raw_token_json = String::from_utf8_lossy(
        &store_arc
            .get(&token_key)
            .await?
            .ok_or("token missing")?
            .payload,
    )
    .into_owned();
    assert!(!raw_token_json.contains(minted.raw_token.expose_secret()));
    assert!(!raw_token_json.contains(parsed_minted.secret.expose_secret()));

    let (worker_key_pem, csr1) = generate_node_keypair_and_csr("worker-01")?;
    let worker1_uid = Uuid::new_v4();
    let enrolled = svc
        .consume_bootstrap_token_and_enroll(
            "req-enroll-valid",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token.clone(),
                node_name: "worker-01".to_owned(),
                node_uid: worker1_uid,
                csr_pem: csr1.clone(),
            },
        )
        .await?;
    assert_eq!(enrolled.enrollment.state, EnrollmentState::Pending);
    assert!(!enrolled.enrollment.auto_approve_effective);
    let parsed_poll = parse_poll_token(enrolled.raw_poll_token.expose_secret())?;
    assert_eq!(parsed_poll.enrollment_id, enrolled.enrollment.enrollment_id);

    // Atomic consistency: token consumed & linked to enrollment; raw secrets absent in etcd.
    let token_after = svc
        .get_token_record(&minted.token_id)
        .await?
        .ok_or("token missing")?;
    assert!(token_after.consumed);
    assert_eq!(
        token_after.enrollment_id,
        Some(enrolled.enrollment.enrollment_id)
    );
    let enrollment_key = svc.enrollment_key(enrolled.enrollment.enrollment_id)?;
    let raw_enroll_json = String::from_utf8_lossy(
        &store_arc
            .get(&enrollment_key)
            .await?
            .ok_or("enrollment missing")?
            .payload,
    )
    .into_owned();
    assert!(!raw_enroll_json.contains(enrolled.raw_poll_token.expose_secret()));
    assert!(!raw_enroll_json.contains(parsed_poll.secret.expose_secret()));

    // Replay MUST fail!
    let err_replay = svc
        .consume_bootstrap_token_and_enroll(
            "req-replay",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token.clone(),
                node_name: "worker-01".to_owned(),
                node_uid: worker1_uid,
                csr_pem: csr1,
            },
        )
        .await
        .err()
        .ok_or("replayed token must fail")?;
    assert_eq!(err_replay.code(), ErrorCode::Unauthenticated);
    assert_eq!(svc.list_enrollment_records(100).await?.len(), 1);

    // Zero raw secrets in audit trail.
    let events = audit.snapshot();
    assert_ne!(events.len(), 0);
    for event in &events {
        let json = serde_json::to_string(event)?;
        assert!(!json.contains(minted.raw_token.expose_secret()));
        assert!(!json.contains(parsed_minted.secret.expose_secret()));
        assert!(!json.contains(enrolled.raw_poll_token.expose_secret()));
        assert!(!json.contains(parsed_poll.secret.expose_secret()));
        assert!(!json.contains(worker_key_pem.expose_secret()));
        assert!(!json.contains("PRIVATE KEY"));
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_concurrent_consumption_has_exactly_one_winner()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c3-race");
    let (store, _cfg) = common::connect_real_etcd("g2c3-race", metrics).await?;
    let ks = store.keyspace().clone();
    let store_arc: Arc<dyn StateStore> = Arc::new(store);
    let (svc, _audit) = build_enrollment_service(
        store_arc,
        ks,
        BootstrapTokenPolicy {
            allow_global_auto_approve: true,
            ..BootstrapTokenPolicy::default()
        },
    )?;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = svc
        .create_bootstrap_token(
            "req-mint-race",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: None,
                auto_approve: true,
            },
        )
        .await?;

    let (_, csr_a) = generate_node_keypair_and_csr("worker-a")?;
    let (_, csr_b) = generate_node_keypair_and_csr("worker-b")?;
    let uid_a = Uuid::new_v4();
    let uid_b = Uuid::new_v4();

    let barrier = Arc::new(Barrier::new(2));
    let (svc_a, svc_b) = (svc.clone(), svc.clone());
    let (tok_a, tok_b) = (minted.raw_token.clone(), minted.raw_token.clone());
    let (bar_a, bar_b) = (Arc::clone(&barrier), Arc::clone(&barrier));

    let (res_a, res_b) = tokio::join!(
        async move {
            bar_a.wait().await;
            svc_a
                .consume_bootstrap_token_and_enroll(
                    "req-race-a",
                    &EnrollmentSubmitRequest {
                        raw_token: tok_a,
                        node_name: "worker-a".to_owned(),
                        node_uid: uid_a,
                        csr_pem: csr_a,
                    },
                )
                .await
        },
        async move {
            bar_b.wait().await;
            svc_b
                .consume_bootstrap_token_and_enroll(
                    "req-race-b",
                    &EnrollmentSubmitRequest {
                        raw_token: tok_b,
                        node_name: "worker-b".to_owned(),
                        node_uid: uid_b,
                        csr_pem: csr_b,
                    },
                )
                .await
        }
    );

    let winners: Vec<_> = [res_a, res_b].into_iter().filter_map(Result::ok).collect();
    assert_eq!(winners.len(), 1);
    let winner = &winners[0].enrollment;
    assert_eq!(winner.state, EnrollmentState::Issued);
    assert!(winner.auto_approve_effective);
    let serial = winner
        .issued_serial_hex
        .as_deref()
        .ok_or("auto-approved winner must have serial_hex")?;

    let all_enrollments = svc.list_enrollment_records(100).await?;
    assert_eq!(all_enrollments.len(), 1);
    assert_eq!(all_enrollments[0].enrollment_id, winner.enrollment_id);

    let token_rec = svc
        .get_token_record(&minted.token_id)
        .await?
        .ok_or("token missing")?;
    assert!(token_rec.consumed);
    assert_eq!(token_rec.enrollment_id, Some(winner.enrollment_id));

    let cert_rec = svc
        .get_issued_certificate_record(serial)
        .await?
        .ok_or("issued certificate serial record missing in etcd")?;
    assert_eq!(cert_rec.enrollment_id, winner.enrollment_id);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_expired_and_revoked_tokens_are_rejected()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c3-exp-rev");
    let (store, _cfg) = common::connect_real_etcd("g2c3-exp-rev", metrics).await?;
    let ks = store.keyspace().clone();
    let (svc, _) = build_enrollment_service(Arc::new(store), ks, BootstrapTokenPolicy::default())?;
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let (_, csr) = generate_node_keypair_and_csr("worker-01")?;

    // 1. Real 2-second TTL expiry against real etcd.
    let short_tok = svc
        .create_bootstrap_token(
            "req-mint-short",
            admin.clone(),
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(2),
                allowed_node_name: None,
                auto_approve: false,
            },
        )
        .await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let err_expired = svc
        .consume_bootstrap_token_and_enroll(
            "req-expired",
            &EnrollmentSubmitRequest {
                raw_token: short_tok.raw_token,
                node_name: "worker-01".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr.clone(),
            },
        )
        .await
        .err()
        .ok_or("expired token must fail")?;
    assert_eq!(err_expired.code(), ErrorCode::Unauthenticated);

    // 2. Revoked token rejected against real etcd.
    let rev_tok = svc
        .create_bootstrap_token(
            "req-mint-rev",
            admin.clone(),
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: None,
                auto_approve: false,
            },
        )
        .await?;
    let revoked_rec = svc
        .revoke_bootstrap_token(
            "req-revoke-1",
            admin,
            &rev_tok.token_id,
            "operator canceled onboarding",
        )
        .await?;
    assert!(revoked_rec.revoked);

    let err_revoked = svc
        .consume_bootstrap_token_and_enroll(
            "req-use-revoked",
            &EnrollmentSubmitRequest {
                raw_token: rev_tok.raw_token,
                node_name: "worker-01".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr,
            },
        )
        .await
        .err()
        .ok_or("revoked token must fail")?;
    assert_eq!(err_revoked.code(), ErrorCode::Unauthenticated);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_audit_failure_and_control_plane_restart_durability()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c3-restart");
    let (store, cfg) = common::connect_real_etcd("g2c3-restart", metrics.clone()).await?;
    let ks = store.keyspace().clone();
    let store_arc: Arc<dyn StateStore> = Arc::new(store);
    let (svc, audit) = build_enrollment_service(
        Arc::clone(&store_arc),
        ks.clone(),
        BootstrapTokenPolicy::default(),
    )?;
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let (_, csr) = generate_node_keypair_and_csr("worker-01")?;

    // 1. Audit sink failure fails closed without mutating etcd.
    let tok = svc
        .create_bootstrap_token(
            "req-mint-audit",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: None,
                auto_approve: false,
            },
        )
        .await?;
    audit.set_fail(true);
    assert!(
        svc.consume_bootstrap_token_and_enroll(
            "req-audit-down",
            &EnrollmentSubmitRequest {
                raw_token: tok.raw_token.clone(),
                node_name: "worker-01".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr.clone(),
            },
        )
        .await
        .is_err()
    );
    audit.set_fail(false);

    // 2. Control-plane restart durability: consume, tear down client/service, reconnect!
    let enrolled = svc
        .consume_bootstrap_token_and_enroll(
            "req-before-restart",
            &EnrollmentSubmitRequest {
                raw_token: tok.raw_token.clone(),
                node_name: "worker-01".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr.clone(),
            },
        )
        .await?;
    drop(svc);
    drop(store_arc);

    let restarted_arc: Arc<dyn StateStore> = Arc::new(EtcdStateStore::connect(cfg, metrics).await?);
    let (restarted_svc, _) = build_enrollment_service(
        Arc::clone(&restarted_arc),
        ks,
        BootstrapTokenPolicy::default(),
    )?;
    let persisted = restarted_svc
        .get_enrollment_record(enrolled.enrollment.enrollment_id)
        .await?
        .ok_or("enrollment must survive control-plane restart")?;
    assert_eq!(persisted.token_id, tok.token_id);
    assert!(
        restarted_svc
            .consume_bootstrap_token_and_enroll(
                "req-replay-after-restart",
                &EnrollmentSubmitRequest {
                    raw_token: tok.raw_token,
                    node_name: "worker-01".to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: csr,
                },
            )
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_serial_collision_never_overwrites_cert_or_revocation()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c3-serial");
    let (store, _cfg) = common::connect_real_etcd("g2c3-serial", metrics).await?;
    let ks = store.keyspace().clone();
    let store_arc: Arc<dyn StateStore> = Arc::new(store);
    let (svc, _) =
        build_enrollment_service(Arc::clone(&store_arc), ks, BootstrapTokenPolicy::default())?;

    // Carry-forward CA serial uniqueness: never overwrites certificate or revocation records.
    let serial_cert = "0123456789abcdef0123456789abcdef".to_owned();
    let serial_rev = "2123456789abcdef0123456789abcdef".to_owned();
    let orig_cert = IssuedCertificateRecord {
        serial_hex: serial_cert.clone(),
        node_name: "worker-01".to_owned(),
        node_uid: Uuid::new_v4(),
        enrollment_id: Uuid::new_v4(),
        spki_sha256_hex: "cc".repeat(32),
        issuer_serial_hex: "dd".repeat(16),
        not_before_unix: 1000,
        not_after_unix: 5000,
        issued_at_unix: 1000,
    };
    svc.persist_issued_certificate_unique(&orig_cert).await?;
    let mut dup_cert = orig_cert.clone();
    dup_cert.node_name = "worker-impersonator".to_owned();
    assert_eq!(
        svc.persist_issued_certificate_unique(&dup_cert)
            .await
            .err()
            .ok_or("serial collision must conflict")?
            .code(),
        ErrorCode::Conflict
    );
    assert_eq!(
        svc.get_issued_certificate_record(&serial_cert)
            .await?
            .ok_or("orig cert missing")?
            .node_name,
        "worker-01"
    );

    let rev_key = svc.revocation_key(&serial_rev)?;
    let rev_payload = b"{\"revoked\":true}".to_vec();
    store_arc
        .put(&rev_key, rev_payload.clone(), CompareAndSwap::MustNotExist)
        .await?;
    let mut rev_dup = orig_cert;
    rev_dup.serial_hex = serial_rev;
    assert_eq!(
        svc.persist_issued_certificate_unique(&rev_dup)
            .await
            .err()
            .ok_or("revoked serial collision must conflict")?
            .code(),
        ErrorCode::Conflict
    );
    assert_eq!(
        store_arc
            .get(&rev_key)
            .await?
            .ok_or("revocation missing")?
            .payload,
        rev_payload
    );
    Ok(())
}

async fn spawn_killable_tcp_proxy(
    target_addr: String,
) -> std::result::Result<
    (
        u16,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_port = proxy_listener.local_addr()?.port();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let proxy_task = tokio::spawn(async move {
        let mut active_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    for handle in active_tasks {
                        handle.abort();
                    }
                    break;
                }
                accepted = proxy_listener.accept() => {
                    let Ok((mut inbound, _)) = accepted else { break; };
                    let dst = target_addr.clone();
                    active_tasks.push(tokio::spawn(async move {
                        if let Ok(mut outbound) = tokio::net::TcpStream::connect(&dst).await {
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    }));
                }
            }
        }
    });
    Ok((proxy_port, shutdown_tx, proxy_task))
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_disconnection_during_consumption_leaves_state_consistent()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    // Proxy real etcd over a loopback TCP forwarder so we can sever connectivity mid-flow.
    let endpoints = common::etcd_endpoints();
    let target = endpoints
        .first()
        .cloned()
        .unwrap_or_else(|| "http://127.0.0.1:2379".to_owned());
    let target_addr = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(&target)
        .to_owned();

    let (proxy_port, shutdown_tx, proxy_task) = spawn_killable_tcp_proxy(target_addr).await?;

    let keyspace_prefix = common::unique_keyspace_prefix("g2c3-disconnect");
    let mut proxy_cfg = EtcdConfig::local_default();
    proxy_cfg.endpoints = vec![format!("http://127.0.0.1:{proxy_port}")];
    proxy_cfg.keyspace_prefix = keyspace_prefix.clone();
    proxy_cfg.connect_timeout_secs = 2;
    proxy_cfg.request_timeout_secs = 2;
    proxy_cfg.retry_policy.max_attempts = 1;

    let metrics = PlatformMetrics::new("g2c3-disconnect-proxy");
    let proxy_store = EtcdStateStore::connect(proxy_cfg, metrics.clone()).await?;
    let ks = proxy_store.keyspace().clone();
    let (svc, audit) = build_enrollment_service(
        Arc::new(proxy_store),
        ks.clone(),
        BootstrapTokenPolicy::default(),
    )?;

    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = svc
        .create_bootstrap_token(
            "req-mint-before-disconnect",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: Some("worker-01".to_owned()),
                auto_approve: false,
            },
        )
        .await?;

    // Sever network connection to etcd completely!
    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await;

    let (_, csr) = generate_node_keypair_and_csr("worker-01")?;
    let err = svc
        .consume_bootstrap_token_and_enroll(
            "req-consume-during-disconnect",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token,
                node_name: "worker-01".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr,
            },
        )
        .await
        .err()
        .ok_or("consumption must fail when etcd is disconnected")?;
    assert!(
        matches!(err.code(), ErrorCode::Unavailable | ErrorCode::Timeout),
        "expected Unavailable/Timeout on etcd disconnect, got {:?}: {}",
        err.code(),
        err.message()
    );
    assert!(
        audit
            .snapshot()
            .iter()
            .any(|e| e.outcome == AuditOutcome::Failed)
    );

    // Reconnect directly to real etcd: token STILL unconsumed & ZERO orphan enrollment exists!
    let mut direct_cfg = EtcdConfig::local_default();
    direct_cfg.endpoints = common::etcd_endpoints();
    direct_cfg.keyspace_prefix = keyspace_prefix;
    let direct_store = EtcdStateStore::connect(direct_cfg, metrics).await?;
    let (direct_svc, _) =
        build_enrollment_service(Arc::new(direct_store), ks, BootstrapTokenPolicy::default())?;
    let token_after = direct_svc
        .get_token_record(&minted.token_id)
        .await?
        .ok_or("token must still exist in etcd")?;
    assert!(!token_after.consumed);
    assert!(token_after.enrollment_id.is_none());
    assert_eq!(direct_svc.list_enrollment_records(100).await?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn etcd_disconnection_fails_closed_cleanly_without_panicking()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_port = listener.local_addr()?.port();
    drop(listener);

    let mut cfg = EtcdConfig::local_default();
    cfg.endpoints = vec![format!("http://127.0.0.1:{dead_port}")];
    cfg.connect_timeout_secs = 1;
    cfg.request_timeout_secs = 1;
    cfg.retry_policy.max_attempts = 1;

    let metrics = PlatformMetrics::new("g2c3-disconnect");
    let connect_res = EtcdStateStore::connect(cfg, metrics).await;
    assert!(connect_res.is_err());
    Ok(())
}
