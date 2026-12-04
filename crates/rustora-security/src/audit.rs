//! Structured audit event schema and production audit sinks (`ADR-016`, `ADR-020`).

use std::sync::Arc;

use jiff::Timestamp;
use rustora_core::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::authz::{Action, ResourceRef};
use crate::identity::Principal;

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

/// Immutable structured audit record.
///
/// Audit events MUST NEVER include raw secret payloads or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub audit_id: Uuid,
    pub timestamp: Timestamp,
    pub stage: AuditStage,
    pub request_id: String,
    pub principal: Principal,
    pub action: Action,
    pub resource: ResourceRef,
    pub outcome: AuditOutcome,
    pub reason: Option<String>,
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
            audit_id: Uuid::new_v4(),
            timestamp: Timestamp::now(),
            stage: AuditStage::ResponseComplete,
            request_id: request_id.into(),
            principal,
            action,
            resource,
            outcome,
            reason: None,
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// Sink interface for durable or streamed audit delivery.
pub trait AuditSink: Send + Sync + std::fmt::Debug {
    fn record(&self, event: &AuditEvent) -> Result<()>;
}

/// Structured audit sink emitting machine-parseable audit records through `tracing`
/// under dedicated target `rustora_audit`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingAuditSink;

impl AuditSink for TracingAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<()> {
        tracing::info!(
            target: "rustora_audit",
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
            reason = ?event.reason,
            "security audit event"
        );
        Ok(())
    }
}

/// Fans out audit events across multiple registered [`AuditSink`] backends.
#[derive(Debug, Default, Clone)]
pub struct CompositeAuditSink {
    sinks: Vec<Arc<dyn AuditSink>>,
}

impl CompositeAuditSink {
    pub fn new(sinks: Vec<Arc<dyn AuditSink>>) -> Self {
        Self { sinks }
    }
}

impl AuditSink for CompositeAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<()> {
        for sink in &self.sinks {
            sink.record(event)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PrincipalKind;

    #[test]
    fn audit_event_serializes_and_records_via_tracing_sink()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let event = AuditEvent::new(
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
        .with_reason("matched ClusterRoleBinding");

        let encoded = serde_json::to_string(&event)?;
        assert!(encoded.contains("\"requestId\":\"req-1234\""));
        assert!(encoded.contains("\"outcome\":\"allowed\""));

        let sink = TracingAuditSink;
        sink.record(&event)?;
        Ok(())
    }
}
