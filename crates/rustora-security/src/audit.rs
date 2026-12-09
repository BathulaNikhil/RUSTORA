//! Structured audit event schema and production audit sinks (`ADR-016`, `ADR-020`, `ADR-029`).
//!
//! ## Durability (WP 2C.6.9-A / ADR-029)
//!
//! [`TracingAuditSink`] emits structured fields to the `rustora_audit` tracing target
//! (observability only). Authoritative durable persistence is PostgreSQL via
//! `rustora_api::PgAuditSink`, typically composed with tracing through
//! [`CompositeAuditSink`]. etcd is **not** an audit store. [`EventEngine`] is a
//! separate domain-event bus and is **not** an audit store.
//!
//! ## Failure classes
//!
//! Callers classify sink failures using domain error codes. Security-critical paths
//! (enrollment, CA issuance, worker mTLS authn/authz, worker route response audit)
//! MUST fail closed when `record` returns `Err`. Phase 1 OIDC REST/gRPC helpers may
//! log and continue (best-effort) — documented explicitly, not claimed as durable.

use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{Result, RustoraError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::authz::{Action, ResourceRef};
use crate::identity::Principal;

/// Explicit audit event schema version for SIEM / consumer contracts.
pub const AUDIT_EVENT_SCHEMA_VERSION: u32 = 1;

/// Maximum sanitized `request_id` length retained in audit records.
pub const MAX_AUDIT_REQUEST_ID_LEN: usize = 128;

/// Maximum sanitized `reason` length retained in audit records.
pub const MAX_AUDIT_REASON_LEN: usize = 512;

/// Maximum sanitized `source_component` length.
pub const MAX_AUDIT_SOURCE_COMPONENT_LEN: usize = 64;

fn default_schema_version() -> u32 {
    AUDIT_EVENT_SCHEMA_VERSION
}

/// Lifecycle stage at which an audit record was emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStage {
    RequestReceived,
    ResponseComplete,
}

/// Outcome of an audited security-sensitive action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allowed,
    Denied,
    Failed,
}

/// Classification of audit subsystem failures (documentation + tests; mapped to `RustoraError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFailureClass {
    /// Event construction or field validation rejected the record.
    Validation,
    /// Sink refused or could not accept the record (backend / tracing adapter error).
    SinkUnavailable,
    /// Composite fan-out stopped after a child sink failed (no silent partial success).
    FanoutRejected,
}

/// Immutable structured audit record.
///
/// Audit events MUST NEVER include raw secret payloads or credentials. Reasons and
/// identifiers are sanitized through [`sanitize_audit_text`] before sink delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub audit_id: Uuid,
    pub timestamp: Timestamp,
    pub stage: AuditStage,
    pub request_id: String,
    pub principal: Principal,
    pub action: Action,
    pub resource: ResourceRef,
    pub outcome: AuditOutcome,
    pub reason: Option<String>,
    /// Logical emitter (for example `worker_routes`, `mtls_authn`, `enrollment_store`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_component: Option<String>,
}

impl AuditEvent {
    pub fn new(
        request_id: impl Into<String>,
        principal: Principal,
        action: Action,
        resource: ResourceRef,
        outcome: AuditOutcome,
    ) -> Self {
        Self {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            audit_id: Uuid::new_v4(),
            timestamp: Timestamp::now(),
            stage: AuditStage::ResponseComplete,
            request_id: sanitize_audit_text(&request_id.into(), MAX_AUDIT_REQUEST_ID_LEN),
            principal,
            action,
            resource: sanitize_resource_ref(resource),
            outcome,
            reason: None,
            source_component: None,
        }
    }

    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(sanitize_audit_text(&reason.into(), MAX_AUDIT_REASON_LEN));
        self
    }

    #[must_use]
    pub fn with_stage(mut self, stage: AuditStage) -> Self {
        self.stage = stage;
        self
    }

    #[must_use]
    pub fn with_source_component(mut self, component: impl Into<String>) -> Self {
        let cleaned = sanitize_audit_text(&component.into(), MAX_AUDIT_SOURCE_COMPONENT_LEN);
        self.source_component = if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        };
        self
    }

    /// Re-applies field sanitization and validates non-empty request correlation id.
    pub fn prepare_for_record(mut self) -> Result<Self> {
        let cleaned_request_id = sanitize_audit_text(&self.request_id, MAX_AUDIT_REQUEST_ID_LEN)
            .trim()
            .to_owned();
        if cleaned_request_id.is_empty() {
            return Err(RustoraError::invalid_argument(
                "audit event requires a non-empty request_id after sanitization",
            ));
        }
        self.request_id = cleaned_request_id;
        if let Some(reason) = self.reason.take() {
            let cleaned = sanitize_audit_text(&reason, MAX_AUDIT_REASON_LEN);
            self.reason = if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            };
        }
        if let Some(component) = self.source_component.take() {
            let cleaned = sanitize_audit_text(&component, MAX_AUDIT_SOURCE_COMPONENT_LEN);
            self.source_component = if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            };
        }
        self.resource = sanitize_resource_ref(self.resource);
        self.schema_version = AUDIT_EVENT_SCHEMA_VERSION;
        Ok(self)
    }
}

/// Sink interface for audit delivery (`ADR-029`: durable backends await commit).
#[async_trait]
pub trait AuditSink: Send + Sync + std::fmt::Debug {
    async fn record(&self, event: &AuditEvent) -> Result<()>;
}

/// Structured audit sink emitting machine-parseable audit records through `tracing`
/// under dedicated target `rustora_audit`.
///
/// **Guarantee:** event accepted by the tracing subscriber pipeline when `record` returns
/// `Ok(())`. This is **not** durable persistence, restart recovery, or tamper evidence.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingAuditSink;

#[async_trait]
impl AuditSink for TracingAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        let event = event.clone().prepare_for_record()?;
        tracing::info!(
            target: "rustora_audit",
            schema_version = event.schema_version,
            audit_id = %event.audit_id,
            request_id = %event.request_id,
            subject = %event.principal.subject,
            principal_kind = ?event.principal.kind,
            action = ?event.action,
            api_group = %event.resource.api_group,
            resource = %event.resource.resource,
            namespace = ?event.resource.namespace,
            resource_name = ?event.resource.name,
            outcome = ?event.outcome,
            stage = ?event.stage,
            source_component = ?event.source_component,
            reason = ?event.reason,
            "security audit event"
        );
        Ok(())
    }
}

/// Fans out audit events across multiple registered [`AuditSink`] backends.
///
/// Fail-closed: the first child error aborts the fan-out (no silent partial delivery).
#[derive(Debug, Default, Clone)]
pub struct CompositeAuditSink {
    sinks: Vec<Arc<dyn AuditSink>>,
}

impl CompositeAuditSink {
    pub fn new(sinks: Vec<Arc<dyn AuditSink>>) -> Self {
        Self { sinks }
    }
}

#[async_trait]
impl AuditSink for CompositeAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        let prepared = event.clone().prepare_for_record()?;
        for sink in &self.sinks {
            sink.record(&prepared).await?;
        }
        Ok(())
    }
}

/// Strips control characters / CRLF, bounds length, and redacts common secret patterns.
#[must_use]
pub fn sanitize_audit_text(input: &str, max_len: usize) -> String {
    let without_controls: String = input
        .chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let redacted = redact_sensitive_patterns(&without_controls);
    truncate_chars(&redacted, max_len)
}

fn sanitize_resource_ref(mut resource: ResourceRef) -> ResourceRef {
    resource.api_group = sanitize_audit_text(&resource.api_group, 128);
    resource.resource = sanitize_audit_text(&resource.resource, 128);
    if let Some(ns) = resource.namespace.take() {
        let cleaned = sanitize_audit_text(&ns, 128);
        resource.namespace = if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        };
    }
    if let Some(name) = resource.name.take() {
        let cleaned = sanitize_audit_text(&name, 253);
        resource.name = if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        };
    }
    resource
}

fn truncate_chars(input: &str, max_len: usize) -> String {
    if input.chars().count() <= max_len {
        return input.to_owned();
    }
    input.chars().take(max_len).collect()
}

/// Allowlisted-safe redaction of high-risk substrings in free-form audit text.
fn redact_sensitive_patterns(input: &str) -> String {
    let mut out = input.to_owned();
    // PEM / key material
    for marker in [
        "-----BEGIN ",
        "-----END ",
        "PRIVATE KEY",
        "CERTIFICATE-----",
    ] {
        if out.contains(marker) {
            "[REDACTED_PEM_OR_KEY]".clone_into(&mut out);
            return out;
        }
    }
    // Authorization bearer / raw JWT-looking blobs
    out = redact_regexish_prefix(&out, "Bearer ");
    out = redact_jwt_like(&out);
    // Bootstrap / poll token wire formats (prefix only; never log secrets)
    out = redact_token_prefix(&out, "rbt_");
    out = redact_token_prefix(&out, "rpt_");
    out = redact_token_prefix(&out, "poll_");
    // Common secret key labels — keep prefix label, redact value through whitespace/end.
    for label in ["password=", "api_key=", "apikey=", "client_secret="] {
        let lower = out.to_ascii_lowercase();
        if let Some(idx) = lower.find(label) {
            let value_start = idx + label.len();
            let rest = &out[value_start..];
            let value_end = rest
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(rest.len());
            out = format!("{}[REDACTED]{}", &out[..value_start], &rest[value_end..]);
            break;
        }
    }
    out
}

fn redact_regexish_prefix(input: &str, prefix: &str) -> String {
    if let Some(idx) = input.find(prefix) {
        let after = idx + prefix.len();
        let rest = &input[after..];
        let token_end = rest
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(rest.len());
        format!(
            "{}{}[REDACTED]{}",
            &input[..idx],
            prefix,
            &rest[token_end..]
        )
    } else {
        input.to_owned()
    }
}

fn redact_jwt_like(input: &str) -> String {
    // Replace whitespace-delimited compact JWTs (three base64url segments).
    let mut parts = Vec::new();
    let mut changed = false;
    for token in input.split_whitespace() {
        if looks_like_jwt(token) {
            parts.push("[REDACTED_JWT]".to_owned());
            changed = true;
        } else {
            parts.push(token.to_owned());
        }
    }
    if changed {
        return parts.join(" ");
    }
    if looks_like_jwt(input.trim()) {
        "[REDACTED_JWT]".to_owned()
    } else {
        input.to_owned()
    }
}

fn looks_like_jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() >= 8
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn redact_token_prefix(input: &str, prefix: &str) -> String {
    if let Some(idx) = input.find(prefix) {
        let after = idx + prefix.len();
        let rest = &input[after..];
        let token_end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
            .unwrap_or(rest.len());
        format!(
            "{}{}[REDACTED]{}",
            &input[..idx],
            prefix,
            &rest[token_end..]
        )
    } else {
        input.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PrincipalKind;

    fn sample_event() -> AuditEvent {
        AuditEvent::new(
            "req-1234",
            Principal::new("node-01", PrincipalKind::WorkerNode),
            Action::Update,
            ResourceRef {
                api_group: "platform.rustora.io".to_owned(),
                resource: "nodes".to_owned(),
                namespace: None,
                name: Some("node-01".to_owned()),
            },
            AuditOutcome::Allowed,
        )
        .with_reason("matched ClusterRoleBinding")
        .with_source_component("unit_test")
    }

    #[tokio::test]
    async fn audit_event_serializes_schema_and_records_via_tracing_sink()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let event = sample_event();
        assert_eq!(event.schema_version, AUDIT_EVENT_SCHEMA_VERSION);
        assert!(!event.audit_id.is_nil());

        let encoded = serde_json::to_string(&event)?;
        assert!(encoded.contains("\"requestId\":\"req-1234\""));
        assert!(encoded.contains("\"outcome\":\"allowed\""));
        assert!(encoded.contains("\"schemaVersion\":1"));
        assert!(encoded.contains("\"sourceComponent\":\"unit_test\""));

        TracingAuditSink.record(&event).await?;
        Ok(())
    }

    #[test]
    fn unique_audit_ids_and_utc_timestamps() {
        let a = sample_event();
        let b = sample_event();
        assert_ne!(a.audit_id, b.audit_id);
        // jiff Timestamp::now is UTC-based; equality of instant is not required.
        let _ = a.timestamp;
        let _ = b.timestamp;
    }

    #[test]
    fn prepare_for_record_rejects_empty_request_id() {
        let mut event = sample_event();
        event.request_id = "\u{0000}\u{0001}".to_owned();
        let prepared = event.prepare_for_record();
        assert!(
            prepared
                .as_ref()
                .err()
                .is_some_and(|e| e.message().contains("request_id")),
            "control-only id must fail prepare_for_record: {prepared:?}"
        );
    }

    #[test]
    fn redacts_pem_jwt_bearer_bootstrap_poll_and_password_patterns() {
        let pem = sanitize_audit_text(
            "cert -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            MAX_AUDIT_REASON_LEN,
        );
        assert!(pem.contains("REDACTED_PEM"));
        assert!(!pem.contains("-----BEGIN"));

        let bearer = sanitize_audit_text(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaaaaaa.bbbbbbbb",
            MAX_AUDIT_REASON_LEN,
        );
        assert!(bearer.contains("Bearer [REDACTED]") || bearer.contains("REDACTED_JWT"));
        assert!(!bearer.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));

        let bootstrap = sanitize_audit_text(
            "token rbt_abcd1234efgh5678.supersecrettokenvalue",
            MAX_AUDIT_REASON_LEN,
        );
        assert!(bootstrap.contains("rbt_[REDACTED]"));
        assert!(!bootstrap.contains("supersecrettokenvalue"));

        let poll = sanitize_audit_text("poll_ABCDEF1234567890secret", MAX_AUDIT_REASON_LEN);
        assert!(poll.contains("poll_[REDACTED]"));

        let password = sanitize_audit_text("password=hunter2 nested", MAX_AUDIT_REASON_LEN);
        assert!(password.contains("password=[REDACTED]"));
        assert!(!password.contains("hunter2"));

        let jwt = sanitize_audit_text(
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.aaaaaaaa.bbbbbbbb",
            MAX_AUDIT_REASON_LEN,
        );
        assert_eq!(jwt, "[REDACTED_JWT]");

        let injected = sanitize_audit_text("line1\r\ninject\tcontrol", MAX_AUDIT_REASON_LEN);
        assert!(!injected.contains('\r'));
        assert!(!injected.contains('\n'));
        assert!(!injected.contains('\t'));
        assert!(injected.contains("inject"));
    }

    #[test]
    fn oversized_reason_is_truncated() {
        let huge = "a".repeat(MAX_AUDIT_REASON_LEN + 200);
        let cleaned = sanitize_audit_text(&huge, MAX_AUDIT_REASON_LEN);
        assert_eq!(cleaned.chars().count(), MAX_AUDIT_REASON_LEN);
    }

    #[tokio::test]
    async fn composite_sink_fail_closed_on_child_error() {
        #[derive(Debug)]
        struct OkSink;
        #[async_trait]
        impl AuditSink for OkSink {
            async fn record(&self, _: &AuditEvent) -> Result<()> {
                Ok(())
            }
        }
        #[derive(Debug)]
        struct ErrSink;
        #[async_trait]
        impl AuditSink for ErrSink {
            async fn record(&self, _: &AuditEvent) -> Result<()> {
                Err(RustoraError::unavailable("audit backend down"))
            }
        }

        let sink = CompositeAuditSink::new(vec![
            Arc::new(OkSink) as Arc<dyn AuditSink>,
            Arc::new(ErrSink) as Arc<dyn AuditSink>,
        ]);
        let recorded = sink.record(&sample_event()).await;
        assert!(
            recorded
                .as_ref()
                .err()
                .is_some_and(|e| e.code() == rustora_core::ErrorCode::Unavailable),
            "composite sink must fail closed on child error: {recorded:?}"
        );
    }
}
