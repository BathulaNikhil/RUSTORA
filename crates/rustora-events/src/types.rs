//! Correlated domain event types emitted by the RUSTORA control plane (`ADR-021`).

use jiff::Timestamp;
use rustora_core::ResourceVersion;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Classification of control-plane domain events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    ResourceCreated,
    ResourceUpdated,
    ResourceDeleted,
    LeadershipAcquired,
    LeadershipLost,
}

impl EventType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResourceCreated => "resource_created",
            Self::ResourceUpdated => "resource_updated",
            Self::ResourceDeleted => "resource_deleted",
            Self::LeadershipAcquired => "leadership_acquired",
            Self::LeadershipLost => "leadership_lost",
        }
    }
}

/// Immutable, correlated event record published on committed control-plane transitions.
///
/// Payloads MUST NEVER contain raw secret values (`ADR-016`, `ADR-021`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainEvent {
    pub event_id: Uuid,
    pub correlation_id: String,
    pub timestamp: Timestamp,
    pub source: String,
    pub event_type: EventType,
    /// Ordering key (typically canonical etcd resource key). Events sharing a
    /// `partition_key` are guaranteed strict FIFO delivery per consumer.
    pub partition_key: String,
    pub resource_version: ResourceVersion,
    pub api_group: String,
    pub resource: String,
    pub namespace: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl DomainEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn resource_change(
        correlation_id: impl Into<String>,
        source: impl Into<String>,
        event_type: EventType,
        partition_key: impl Into<String>,
        resource_version: ResourceVersion,
        api_group: impl Into<String>,
        resource: impl Into<String>,
        namespace: Option<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4(),
            correlation_id: correlation_id.into(),
            timestamp: Timestamp::now(),
            source: source.into(),
            event_type,
            partition_key: partition_key.into(),
            resource_version,
            api_group: api_group.into(),
            resource: resource.into(),
            namespace,
            name: name.into(),
            summary: None,
        }
    }

    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }
}
