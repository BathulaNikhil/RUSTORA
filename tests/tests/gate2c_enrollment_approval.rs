//! Gate 2C.4 enrollment approval workflow tests (OIDC/RBAC HTTP + real etcd v3.5.17).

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

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use rustora_api::{ApiState, EnrollmentService, EnrollmentSubmitRequest, build_router};
use rustora_core::{ErrorCode, Result};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, AuditedNodeCa, BootstrapTokenCreateRequest, BootstrapTokenPolicy, CaPolicy,
    ClusterRole, ClusterRoleBinding, EnrollmentDecisionRequest, EnrollmentState, LocalClusterCa,
    PolicyRule, Principal, PrincipalKind, RbacAuthorizer, RbacPolicy, Subject,
    generate_node_keypair_and_csr,
};
use rustora_state::{EtcdConfig, EtcdStateStore, Keyspace, StateStore};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tower::ServiceExt;
use uuid::Uuid;

fn enrollment_admin_rbac() -> RbacPolicy {
    RbacPolicy {
        roles: vec![],
        role_bindings: vec![],
        cluster_roles: vec![
            ClusterRole {
                name: "enrollment-admin".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["nodes.rustora.io".to_owned()],
                    resources: vec!["enrollments".to_owned()],
                    verbs: vec![
                        Action::Get,
                        Action::List,
                        Action::Approve,
                        Action::Reject,
                        Action::Update,
                    ],
                }],
            },
            ClusterRole {
                name: "enrollment-viewer".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["nodes.rustora.io".to_owned()],
                    resources: vec!["enrollments".to_owned()],
                    verbs: vec![Action::Get, Action::List],
                }],
            },
        ],
        cluster_role_bindings: vec![
            ClusterRoleBinding {
                name: "bind-enrollment-admins".to_owned(),
                cluster_role_name: "enrollment-admin".to_owned(),
                subjects: vec![Subject::group("platform-admins")],
            },
            ClusterRoleBinding {
                name: "bind-enrollment-viewers".to_owned(),
                cluster_role_name: "enrollment-viewer".to_owned(),
                subjects: vec![Subject::user("viewer@rustora.io")],
            },
        ],
    }
}

fn build_enrollment_service(
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    policy: BootstrapTokenPolicy,
    audit: Arc<common::CapturingAuditSink>,
) -> Result<EnrollmentService> {
    let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
    let audited_ca = Arc::new(AuditedNodeCa::new(
        Arc::new(ca),
        Arc::clone(&audit) as Arc<dyn rustora_security::AuditSink>,
    ));
    EnrollmentService::new(
        store,
        keyspace,
        audited_ca,
        audit as Arc<dyn rustora_security::AuditSink>,
        policy,
    )
}

async fn mint_pending(
    svc: &EnrollmentService,
) -> Result<(
    rustora_security::MintedBootstrapToken,
    rustora_api::EnrollmentSubmitResponse,
)> {
    mint_pending_named(svc, "worker-01").await
}

async fn mint_pending_named(
    svc: &EnrollmentService,
    node_name: &str,
) -> Result<(
    rustora_security::MintedBootstrapToken,
    rustora_api::EnrollmentSubmitResponse,
)> {
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let minted = svc
        .create_bootstrap_token(
            "req-mint",
            admin,
            &BootstrapTokenCreateRequest {
                ttl_secs: Some(300),
                allowed_node_name: None,
                auto_approve: false,
            },
        )
        .await?;
    let (_, csr) = generate_node_keypair_and_csr(node_name)?;
    let enrolled = svc
        .consume_bootstrap_token_and_enroll(
            "req-enroll",
            &EnrollmentSubmitRequest {
                raw_token: minted.raw_token.clone(),
                node_name: node_name.to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: csr,
            },
        )
        .await?;
    Ok((minted, enrolled))
}

async fn build_http_app(
    label: &str,
) -> std::result::Result<
    (
        axum::Router,
        EnrollmentService,
        common::TestOidcIssuer,
        Arc<common::CapturingAuditSink>,
    ),
    Box<dyn std::error::Error>,
> {
    let metrics = PlatformMetrics::new(label);
    let (store, _cfg) = common::connect_real_etcd(label, metrics.clone()).await?;
    let keyspace = store.keyspace().clone();
    let store_arc: Arc<dyn StateStore> = Arc::new(store);
    let audit = Arc::new(common::CapturingAuditSink::new());
    let svc = build_enrollment_service(
        Arc::clone(&store_arc),
        keyspace.clone(),
        BootstrapTokenPolicy::default(),
        Arc::clone(&audit),
    )?;
    let oidc = common::TestOidcIssuer::generate()?;
    let health = HealthRegistry::new();
    let state = ApiState::new("rustora-control-plane", health, metrics)
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(enrollment_admin_rbac())))
        .with_audit_sink(Arc::clone(&audit) as Arc<dyn rustora_security::AuditSink>)
        .with_state_store(store_arc, keyspace)
        .with_enrollment_service(svc.clone());
    Ok((
        build_router(state, Duration::from_secs(15)),
        svc,
        oidc,
        audit,
    ))
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_http_authn_rbac_denials() -> std::result::Result<(), Box<dyn std::error::Error>>
{
    let (app, svc, oidc, _audit) = build_http_app("g2c4-authz").await?;
    let (_minted, enrolled) = mint_pending(&svc).await?;
    let enrollment_id = enrolled.enrollment.enrollment_id;

    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1alpha1/enrollments")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let bob = oidc.issue_token("bob@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1alpha1/enrollments/{enrollment_id}/approve"))
                .header(http::header::AUTHORIZATION, format!("Bearer {bob}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(unauth.status(), StatusCode::FORBIDDEN);

    let viewer = oidc.issue_token("viewer@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let denied = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1alpha1/enrollments/{enrollment_id}/approve"))
                .header(http::header::AUTHORIZATION, format!("Bearer {viewer}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_http_approve_poll_reject_and_secret_non_leakage()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let (app, svc, oidc, audit) = build_http_app("g2c4-http").await?;
    let (_minted, enrolled) = mint_pending(&svc).await?;
    let enrollment_id = enrolled.enrollment.enrollment_id;
    let admin_jwt = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;

    let approved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1alpha1/enrollments/{enrollment_id}/approve"))
                .header(http::header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"reason":"approved by admin"}"#))?,
        )
        .await?;
    assert_eq!(approved.status(), StatusCode::OK);

    let dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1alpha1/enrollments/{enrollment_id}/approve"))
                .header(http::header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    let poll_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1alpha1/enrollments/{enrollment_id}"))
                .header(
                    http::header::AUTHORIZATION,
                    format!("Bearer {}", enrolled.raw_poll_token.expose_secret()),
                )
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(poll_ok.status(), StatusCode::OK);
    let poll_body = axum::body::to_bytes(poll_ok.into_body(), usize::MAX).await?;
    let poll_json: serde_json::Value = serde_json::from_slice(&poll_body)?;
    assert!(poll_json["issuedCertChainPem"].as_str().is_some());

    let poll_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1alpha1/enrollments/{enrollment_id}"))
                .header(
                    http::header::AUTHORIZATION,
                    "Bearer ept_00000000-0000-4000-8000-000000000000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(poll_bad.status(), StatusCode::UNAUTHORIZED);

    for event in audit.snapshot() {
        let json = serde_json::to_string(&event)?;
        assert!(!json.contains(enrolled.raw_poll_token.expose_secret()));
        assert!(!json.contains("PRIVATE KEY"));
    }

    // Gate 2C.6 binds an Issued name to its UID. The reject path uses a second node
    // so this test still covers reject/non-leakage without reassigning worker-01.
    let (_m2, pending2) = mint_pending_named(&svc, "worker-02").await?;
    let rejected = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1alpha1/enrollments/{}/reject",
                    pending2.enrollment.enrollment_id
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"reason":"rejected by admin"}"#))?,
        )
        .await?;
    assert_eq!(rejected.status(), StatusCode::OK);

    let approve_after_reject = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1alpha1/enrollments/{}/approve",
                    pending2.enrollment.enrollment_id
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(approve_after_reject.status(), StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_concurrent_approval_has_exactly_one_winner()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c4-race");
    let (store, _cfg) = common::connect_real_etcd("g2c4-race", metrics).await?;
    let ks = store.keyspace().clone();
    let audit = Arc::new(common::CapturingAuditSink::new());
    let svc =
        build_enrollment_service(Arc::new(store), ks, BootstrapTokenPolicy::default(), audit)?;
    let (_minted, enrolled) = mint_pending(&svc).await?;
    let enrollment_id = enrolled.enrollment.enrollment_id;
    let admin_a = Principal::new("admin-a@rustora.io", PrincipalKind::HumanOidc);
    let admin_b = Principal::new("admin-b@rustora.io", PrincipalKind::HumanOidc);
    let barrier = Arc::new(Barrier::new(2));
    let (svc_a, svc_b) = (svc.clone(), svc.clone());
    let (bar_a, bar_b) = (Arc::clone(&barrier), Arc::clone(&barrier));

    let (res_a, res_b) = tokio::join!(
        async move {
            bar_a.wait().await;
            svc_a
                .approve_enrollment(
                    "req-race-a",
                    admin_a,
                    enrollment_id,
                    &EnrollmentDecisionRequest {
                        reason: Some("a".to_owned()),
                    },
                )
                .await
        },
        async move {
            bar_b.wait().await;
            svc_b
                .approve_enrollment(
                    "req-race-b",
                    admin_b,
                    enrollment_id,
                    &EnrollmentDecisionRequest {
                        reason: Some("b".to_owned()),
                    },
                )
                .await
        }
    );

    let winners: Vec<_> = [res_a, res_b].into_iter().filter_map(Result::ok).collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].state, EnrollmentState::Issued);
    let serial = winners[0]
        .issued_serial_hex
        .as_deref()
        .ok_or("winner must have serial")?;
    assert!(svc.get_issued_certificate_record(serial).await?.is_some());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_approval_expiry_and_restart_durability()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("g2c4-edge");
    let (store, cfg) = common::connect_real_etcd("g2c4-edge", metrics.clone()).await?;
    let ks = store.keyspace().clone();
    let store_arc: Arc<dyn StateStore> = Arc::new(store);
    let audit = Arc::new(common::CapturingAuditSink::new());
    let svc = build_enrollment_service(
        Arc::clone(&store_arc),
        ks.clone(),
        BootstrapTokenPolicy {
            pending_enrollment_ttl_secs: 2,
            ..BootstrapTokenPolicy::default()
        },
        Arc::clone(&audit),
    )?;
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);

    let (_m, pending) = mint_pending(&svc).await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let expired_err = svc
        .approve_enrollment(
            "req-expired",
            admin.clone(),
            pending.enrollment.enrollment_id,
            &EnrollmentDecisionRequest { reason: None },
        )
        .await
        .err()
        .ok_or("expired approval must fail")?;
    assert_eq!(expired_err.code(), ErrorCode::FailedPrecondition);

    let (_m2, pending2) = mint_pending(&svc).await?;
    let approved = svc
        .approve_enrollment(
            "req-before-restart",
            admin.clone(),
            pending2.enrollment.enrollment_id,
            &EnrollmentDecisionRequest {
                reason: Some("approve before restart".to_owned()),
            },
        )
        .await?;
    let serial = approved
        .issued_serial_hex
        .clone()
        .ok_or("serial required")?;
    drop(svc);
    drop(store_arc);

    let restarted = EtcdStateStore::connect(cfg, metrics).await?;
    let restarted_svc = build_enrollment_service(
        Arc::new(restarted),
        ks,
        BootstrapTokenPolicy::default(),
        audit,
    )?;
    let persisted = restarted_svc
        .get_enrollment_record(approved.enrollment_id)
        .await?
        .ok_or("enrollment must survive restart")?;
    assert_eq!(persisted.state, EnrollmentState::Issued);
    assert_eq!(
        persisted.issued_serial_hex.as_deref(),
        Some(serial.as_str())
    );
    assert!(
        restarted_svc
            .approve_enrollment(
                "req-dup-after-restart",
                admin,
                approved.enrollment_id,
                &EnrollmentDecisionRequest { reason: None },
            )
            .await
            .is_err()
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
async fn real_etcd_disconnection_during_approval_fails_closed()
-> std::result::Result<(), Box<dyn std::error::Error>> {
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

    let keyspace_prefix = common::unique_keyspace_prefix("g2c4-disconnect");
    let mut proxy_cfg = EtcdConfig::local_default();
    proxy_cfg.endpoints = vec![format!("http://127.0.0.1:{proxy_port}")];
    proxy_cfg.keyspace_prefix = keyspace_prefix.clone();
    proxy_cfg.connect_timeout_secs = 2;
    proxy_cfg.request_timeout_secs = 2;
    proxy_cfg.retry_policy.max_attempts = 1;

    let metrics = PlatformMetrics::new("g2c4-disconnect-proxy");
    let proxy_store = EtcdStateStore::connect(proxy_cfg, metrics.clone()).await?;
    let ks = proxy_store.keyspace().clone();
    let audit = Arc::new(common::CapturingAuditSink::new());
    let svc = build_enrollment_service(
        Arc::new(proxy_store),
        ks.clone(),
        BootstrapTokenPolicy::default(),
        Arc::clone(&audit),
    )?;
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    let (_minted, enrolled) = mint_pending(&svc).await?;
    let enrollment_id = enrolled.enrollment.enrollment_id;

    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await;

    let err = svc
        .approve_enrollment(
            "req-approve-during-disconnect",
            admin,
            enrollment_id,
            &EnrollmentDecisionRequest {
                reason: Some("should fail closed".to_owned()),
            },
        )
        .await
        .err()
        .ok_or("approval must fail when etcd is disconnected")?;
    assert!(
        matches!(
            err.code(),
            ErrorCode::Unavailable | ErrorCode::Timeout | ErrorCode::Internal
        ),
        "expected fail-closed disconnect error, got {:?}: {}",
        err.code(),
        err.message()
    );

    let mut direct_cfg = EtcdConfig::local_default();
    direct_cfg.endpoints = common::etcd_endpoints();
    direct_cfg.keyspace_prefix = keyspace_prefix;
    let direct_store = EtcdStateStore::connect(direct_cfg, metrics).await?;
    let direct_svc = build_enrollment_service(
        Arc::new(direct_store),
        ks,
        BootstrapTokenPolicy::default(),
        audit,
    )?;
    let still_pending = direct_svc
        .get_enrollment_record(enrollment_id)
        .await?
        .ok_or("enrollment must remain pending after failed approval")?;
    assert_eq!(still_pending.state, EnrollmentState::Pending);
    assert!(still_pending.issued_serial_hex.is_none());
    Ok(())
}

#[tokio::test]
async fn etcd_unreachable_endpoint_fails_closed_without_panic()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_port = listener.local_addr()?.port();
    drop(listener);
    let mut cfg = EtcdConfig::local_default();
    cfg.endpoints = vec![format!("http://127.0.0.1:{dead_port}")];
    cfg.connect_timeout_secs = 1;
    cfg.request_timeout_secs = 1;
    cfg.retry_policy.max_attempts = 1;
    let metrics = PlatformMetrics::new("g2c4-disconnect");
    assert!(EtcdStateStore::connect(cfg, metrics).await.is_err());
    Ok(())
}
