//! Gate 2C.5 WP6 â€” security audit integration coverage (schema, redaction, worker route audits).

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

use rustora_core::{Result, RustoraError};
use rustora_security::{
    AUDIT_EVENT_SCHEMA_VERSION, Action, AuditEvent, AuditOutcome, AuditSink, AuditStage,
    CompositeAuditSink, MAX_AUDIT_REASON_LEN, Principal, PrincipalKind, ResourceRef,
    TracingAuditSink, sanitize_audit_text,
};

#[derive(Debug, Default)]
struct RecordingAudit {
    events: std::sync::Mutex<Vec<AuditEvent>>,
}

#[async_trait]
impl AuditSink for RecordingAudit {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        let prepared = event.clone().prepare_for_record()?;
        self.events
            .lock()
            .map_err(|_| RustoraError::internal("audit lock poisoned"))?
            .push(prepared);
        Ok(())
    }
}

#[tokio::test]
async fn wp6_audit_schema_version_unique_ids_and_source_component()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let a = AuditEvent::new(
        "corr-1",
        Principal::new("admin@example.com", PrincipalKind::HumanOidc),
        Action::Get,
        ResourceRef {
            api_group: "platform.rustora.io".into(),
            resource: "resources".into(),
            namespace: Some("default".into()),
            name: Some("demo".into()),
        },
        AuditOutcome::Allowed,
    )
    .with_source_component("rest_oidc")
    .with_stage(AuditStage::ResponseComplete);

    assert_eq!(a.schema_version, AUDIT_EVENT_SCHEMA_VERSION);
    let b = AuditEvent::new(
        "corr-2",
        Principal::new("system:node:n1", PrincipalKind::WorkerNode),
        Action::Update,
        ResourceRef {
            api_group: "platform.rustora.io".into(),
            resource: "workerroutes".into(),
            namespace: None,
            name: Some("n1".into()),
        },
        AuditOutcome::Failed,
    );
    assert_ne!(a.audit_id, b.audit_id);

    let sink = RecordingAudit::default();
    sink.record(&a).await?;
    let stored = sink.events.lock().unwrap().clone();
    assert_eq!(stored[0].source_component.as_deref(), Some("rest_oidc"));
    assert_eq!(stored[0].schema_version, AUDIT_EVENT_SCHEMA_VERSION);
    Ok(())
}

#[test]
fn wp6_redaction_blocks_secret_categories_in_serialized_audit()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let secrets = [
        "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaaaaaa.bbbbbbbb",
        "rbt_0123456789abcdef.rawsecrettokenvaluehere",
        "poll_ABCDEF0123456789secret",
        "password=s3cretvalue",
        "api_key=ABCD1234",
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.aaaaaaaa.bbbbbbbb",
    ];
    for secret in secrets {
        let event = AuditEvent::new(
            "req",
            Principal::new("anonymous", PrincipalKind::HumanOidc),
            Action::Get,
            ResourceRef {
                api_group: "security.rustora.io".into(),
                resource: "bootstraptokens".into(),
                namespace: None,
                name: None,
            },
            AuditOutcome::Denied,
        )
        .with_reason(format!("denied detail {secret}"));
        let json = serde_json::to_string(&event)?;
        assert!(!json.contains("MIIE"), "pem leaked in {json}");
        assert!(!json.contains("rawsecrettokenvaluehere"), "{json}");
        assert!(!json.contains("s3cretvalue"), "{json}");
        assert!(!json.contains("ABCD1234"), "{json}");
        assert!(
            !json.contains("eyJhbGciOiJ"),
            "jwt material leaked in {json}"
        );
        let _ = sanitize_audit_text(secret, MAX_AUDIT_REASON_LEN);
    }
    Ok(())
}

#[tokio::test]
async fn wp6_tracing_and_composite_sink_prepare_events() -> Result<()> {
    let event = AuditEvent::new(
        "req-ok",
        Principal::new("system:node:a", PrincipalKind::WorkerNode),
        Action::List,
        ResourceRef {
            api_group: "platform.rustora.io".into(),
            resource: "workerroutes".into(),
            namespace: None,
            name: Some("a".into()),
        },
        AuditOutcome::Failed,
    )
    .with_reason("worker_route_response:unimplemented op=list_workloads http=501")
    .with_source_component("worker_routes");

    TracingAuditSink.record(&event).await?;
    let recorder = Arc::new(RecordingAudit::default());
    let composite = CompositeAuditSink::new(vec![
        Arc::new(TracingAuditSink) as Arc<dyn AuditSink>,
        Arc::clone(&recorder) as Arc<dyn AuditSink>,
    ]);
    composite.record(&event).await?;
    assert_eq!(recorder.events.lock().unwrap().len(), 1);
    Ok(())
}

#[test]
fn wp6_unauthenticated_actor_must_not_be_fabricated_as_worker() {
    let event = AuditEvent::new(
        "req",
        Principal::new("anonymous", PrincipalKind::HumanOidc),
        Action::Get,
        ResourceRef {
            api_group: "platform.rustora.io".into(),
            resource: "workersessions".into(),
            namespace: None,
            name: None,
        },
        AuditOutcome::Denied,
    )
    .with_reason("worker_authz_denied:authenticator_not_configured");
    assert_ne!(event.principal.kind, PrincipalKind::WorkerNode);
    assert!(!event.principal.subject.starts_with("system:node:"));
}
