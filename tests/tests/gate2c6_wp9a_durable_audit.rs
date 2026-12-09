//! Gate 2C.6.9-A — durable PostgreSQL audit sink (`ADR-029`).
//!
//! Requires `RUSTORA_TEST_DATABASE_URL` (real Postgres 17).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use rustora_api::{PgAuditSink, authorize_audit_get};
use rustora_security::{
    Action, AuditEvent, AuditOutcome, AuditSink, DenyAllAuthorizer, Principal, PrincipalKind,
    ResourceRef, ensure_crypto_provider,
};
use uuid::Uuid;

fn database_url() -> Option<String> {
    std::env::var("RUSTORA_TEST_DATABASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn sample_event(request_id: &str) -> AuditEvent {
    AuditEvent::new(
        request_id,
        Principal::new("admin@example.com", PrincipalKind::HumanOidc),
        Action::Create,
        ResourceRef {
            api_group: "security.rustora.io".to_owned(),
            resource: "nodecertificates".to_owned(),
            namespace: None,
            name: Some("worker-a".to_owned()),
        },
        AuditOutcome::Allowed,
    )
    .with_source_component("wp9a_test")
    .with_reason("durable audit integration")
}

#[tokio::test]
#[ignore = "requires RUSTORA_TEST_DATABASE_URL (real PostgreSQL)"]
async fn t_aud_persist_retrieve_idempotent_and_integrity() {
    ensure_crypto_provider();
    let url = database_url().expect("RUSTORA_TEST_DATABASE_URL");
    let sink = PgAuditSink::connect(&url).await.expect("connect");

    let mut event = sample_event(&format!("wp9a-{}", Uuid::new_v4()));
    // Inject secret-like reason to prove redaction before persistence.
    event = event.with_reason(
        "ok token rbt_supersecretvalue -----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----",
    );
    let audit_id = event.audit_id;

    sink.record(&event).await.expect("persist");
    sink.record(&event).await.expect("idempotent duplicate");

    let loaded = sink
        .get_event(audit_id)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(loaded.audit_id, audit_id);
    let reason = loaded.reason.unwrap_or_default();
    assert!(
        reason.contains("REDACTED") || reason.contains("rbt_[REDACTED]"),
        "reason must be redacted: {reason}"
    );
    assert!(!reason.contains("supersecretvalue"));
    assert!(!reason.contains("BEGIN PRIVATE KEY"));

    assert!(sink.verify_integrity(audit_id).await.expect("verify"));

    // Concurrent writers
    let sink = Arc::new(sink);
    let mut joins = Vec::new();
    for i in 0..8 {
        let s = Arc::clone(&sink);
        joins.push(tokio::spawn(async move {
            let ev = sample_event(&format!("wp9a-concurrent-{i}-{}", Uuid::new_v4()));
            s.record(&ev).await.expect("concurrent persist");
            ev.audit_id
        }));
    }
    for j in joins {
        let id = j.await.expect("join");
        assert!(sink.get_event(id).await.unwrap().is_some());
    }
}

#[tokio::test]
#[ignore = "requires RUSTORA_TEST_DATABASE_URL (real PostgreSQL)"]
async fn t_aud_storage_down_fail_closed() {
    ensure_crypto_provider();
    let result = PgAuditSink::connect("postgres://invalid:invalid@127.0.0.1:1/nope").await;
    assert!(result.is_err(), "bad URL must fail closed at connect");
}

#[tokio::test]
#[ignore = "requires RUSTORA_TEST_DATABASE_URL (real PostgreSQL)"]
async fn t_aud_unauthorized_read_denied() {
    ensure_crypto_provider();
    let authorizer = DenyAllAuthorizer;
    let principal = Principal::new("nobody", PrincipalKind::HumanOidc);
    let allowed = authorize_audit_get(&authorizer, &principal, Uuid::new_v4()).expect("authz");
    assert!(!allowed, "DenyAll must deny audit reads");
}
