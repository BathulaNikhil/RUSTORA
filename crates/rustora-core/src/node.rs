//! Canonical Phase 2 worker node, enrollment, heartbeat, resource, and workload models
//! (`ADR-022`, `ADR-023`, `ADR-024`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, RustoraError};
use crate::resource::{
    Condition, ObjectMeta, ResourceVersion, TypeMeta, validate_dns_label, validate_dns_subdomain,
};

/// Native Node `apiVersion` (`nodes.rustora.io/v1alpha1`).
pub const NODE_API_VERSION: &str = "nodes.rustora.io/v1alpha1";
/// Native Node kind.
pub const NODE_OBJECT_KIND: &str = "Node";
/// Approved default heartbeat interval in seconds.
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 10;
/// Approved default heartbeat grace in seconds (`>= 3 * interval`).
pub const DEFAULT_HEARTBEAT_GRACE_SECS: u64 = 40;
/// Bounded CAS retries for Node mutations.
pub const NODE_CAS_MAX_ATTEMPTS: u32 = 8;

/// High-level lifecycle phase of an enrolled RUSTORA worker node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodePhase {
    Pending,
    Ready,
    NotReady,
    Unknown,
    Revoked,
}

impl NodePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Ready => "Ready",
            Self::NotReady => "NotReady",
            Self::Unknown => "Unknown",
            Self::Revoked => "Revoked",
        }
    }
}

/// Standard node condition types tracked by workers and `NodeHealthController`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeConditionType {
    Ready,
    RuntimeReady,
    MemoryPressure,
    DiskPressure,
    PIDPressure,
}

impl NodeConditionType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::RuntimeReady => "RuntimeReady",
            Self::MemoryPressure => "MemoryPressure",
            Self::DiskPressure => "DiskPressure",
            Self::PIDPressure => "PIDPressure",
        }
    }
}

/// Compute and storage resource quantities reported by a worker node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeResources {
    pub cpu_millicores: u64,
    pub memory_bytes: u64,
    pub ephemeral_storage_bytes: u64,
    pub max_pods: u32,
}

impl NodeResources {
    pub fn validate(&self, field_prefix: &str) -> Result<()> {
        if self.cpu_millicores == 0 {
            return Err(
                RustoraError::invalid_argument("invalid node resource report")
                    .with_detail(format!("{field_prefix}.cpuMillicores"), "must be >= 1"),
            );
        }
        if self.memory_bytes == 0 {
            return Err(
                RustoraError::invalid_argument("invalid node resource report")
                    .with_detail(format!("{field_prefix}.memoryBytes"), "must be >= 1"),
            );
        }
        if self.ephemeral_storage_bytes == 0 {
            return Err(
                RustoraError::invalid_argument("invalid node resource report").with_detail(
                    format!("{field_prefix}.ephemeralStorageBytes"),
                    "must be >= 1",
                ),
            );
        }
        if self.max_pods == 0 {
            return Err(
                RustoraError::invalid_argument("invalid node resource report")
                    .with_detail(format!("{field_prefix}.maxPods"), "must be >= 1"),
            );
        }
        Ok(())
    }

    /// Validates that every allocatable dimension is valid and never exceeds host capacity.
    pub fn validate_allocatable_within(&self, capacity: &Self) -> Result<()> {
        capacity.validate("capacity")?;
        self.validate("allocatable")?;
        if self.cpu_millicores > capacity.cpu_millicores {
            return Err(
                RustoraError::invalid_argument("allocatable exceeds node capacity").with_detail(
                    "allocatable.cpuMillicores",
                    "must not exceed capacity.cpuMillicores",
                ),
            );
        }
        if self.memory_bytes > capacity.memory_bytes {
            return Err(
                RustoraError::invalid_argument("allocatable exceeds node capacity").with_detail(
                    "allocatable.memoryBytes",
                    "must not exceed capacity.memoryBytes",
                ),
            );
        }
        if self.ephemeral_storage_bytes > capacity.ephemeral_storage_bytes {
            return Err(
                RustoraError::invalid_argument("allocatable exceeds node capacity").with_detail(
                    "allocatable.ephemeralStorageBytes",
                    "must not exceed capacity.ephemeralStorageBytes",
                ),
            );
        }
        if self.max_pods > capacity.max_pods {
            return Err(
                RustoraError::invalid_argument("allocatable exceeds node capacity")
                    .with_detail("allocatable.maxPods", "must not exceed capacity.maxPods"),
            );
        }
        Ok(())
    }
}

/// Host operating system, kernel, cgroup, and CRI runtime discovery metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeSystemInfo {
    pub os: String,
    pub architecture: String,
    pub kernel_version: String,
    pub cgroup_version: String,
    pub runtime_name: String,
    pub runtime_version: String,
    pub agent_version: String,
}

impl NodeSystemInfo {
    pub fn validate(&self) -> Result<()> {
        if self.os.trim().is_empty() || self.architecture.trim().is_empty() {
            return Err(RustoraError::invalid_argument("invalid node systemInfo")
                .with_detail("systemInfo", "os and architecture must not be empty"));
        }
        if self.runtime_name.trim().is_empty() || self.agent_version.trim().is_empty() {
            return Err(
                RustoraError::invalid_argument("invalid node systemInfo").with_detail(
                    "systemInfo",
                    "runtimeName and agentVersion must not be empty",
                ),
            );
        }
        for (field, value) in [
            ("systemInfo.os", self.os.as_str()),
            ("systemInfo.architecture", self.architecture.as_str()),
            ("systemInfo.kernelVersion", self.kernel_version.as_str()),
            ("systemInfo.cgroupVersion", self.cgroup_version.as_str()),
            ("systemInfo.runtimeName", self.runtime_name.as_str()),
            ("systemInfo.runtimeVersion", self.runtime_version.as_str()),
            ("systemInfo.agentVersion", self.agent_version.as_str()),
        ] {
            if value.len() > 256 || value.chars().any(char::is_control) {
                return Err(RustoraError::invalid_argument("invalid node systemInfo")
                    .with_detail(field, "must be <= 256 bytes with no control characters"));
            }
        }
        Ok(())
    }
}

fn validate_metadata_map(
    map: &BTreeMap<String, String>,
    field: &str,
    max_entries: usize,
    max_value_len: usize,
) -> Result<()> {
    if map.len() > max_entries {
        return Err(RustoraError::invalid_argument("metadata map exceeds limit")
            .with_detail(field, format!("must contain at most {max_entries} entries")));
    }
    for (k, v) in map {
        if k.trim().is_empty() || k.len() > 253 || k.chars().any(char::is_control) {
            return Err(
                RustoraError::invalid_argument("invalid metadata key").with_detail(
                    field,
                    "keys must be 1..=253 bytes with no control characters",
                ),
            );
        }
        if v.len() > max_value_len || v.chars().any(char::is_control) {
            return Err(
                RustoraError::invalid_argument("invalid metadata value").with_detail(
                    field,
                    format!("values must be <= {max_value_len} bytes with no control characters"),
                ),
            );
        }
    }
    Ok(())
}

fn validate_conditions(conditions: &[Condition], field: &str) -> Result<()> {
    if conditions.len() > 32 {
        return Err(RustoraError::invalid_argument("too many node conditions")
            .with_detail(field, "must contain at most 32 conditions"));
    }
    for cond in conditions {
        if cond.r#type.trim().is_empty()
            || cond.r#type.len() > 64
            || cond.r#type.chars().any(char::is_control)
        {
            return Err(RustoraError::invalid_argument("invalid condition type")
                .with_detail(field, "condition type must be 1..=64 printable bytes"));
        }
        if cond.reason.len() > 128 || cond.reason.chars().any(char::is_control) {
            return Err(RustoraError::invalid_argument("invalid condition reason")
                .with_detail(field, "condition reason must be <= 128 printable bytes"));
        }
        if cond.message.len() > 1024 || cond.message.chars().any(char::is_control) {
            return Err(RustoraError::invalid_argument("invalid condition message")
                .with_detail(field, "condition message must be <= 1024 printable bytes"));
        }
    }
    Ok(())
}

/// Desired / authoritative specification of a registered worker node stored in `etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeSpec {
    pub node_uid: Uuid,
    #[serde(default)]
    pub unschedulable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_serial_hex: Option<String>,
}

/// Observed status of a registered worker node reconciled from heartbeats and `NodeHealthController`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatus {
    pub phase: NodePhase,
    pub system_info: NodeSystemInfo,
    pub capacity: NodeResources,
    pub allocatable: NodeResources,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default, deserialize_with = "deserialize_lenient_heartbeat_time")]
    pub last_heartbeat_time: Option<Timestamp>,
    pub last_transition_time: Timestamp,
    #[serde(default)]
    pub running_containers: u32,
    /// Server-computed heartbeat liveness. Never trusted from a worker boolean.
    #[serde(default)]
    pub heartbeat_live: bool,
    /// Server time when the Node entered `Revoked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// Certificate serials that were outstanding when the Node was revoked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serials_outstanding_at_revocation: Vec<String>,
}

/// Authoritative stored Node object (`G2D-PRE-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    #[serde(flatten)]
    pub type_meta: TypeMeta,
    pub metadata: ObjectMeta,
    pub spec: NodeSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<NodeStatus>,
}

/// Successful registration result, including whether the Node was newly created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRegistrationOutcome {
    pub node: Node,
    pub created: bool,
}

/// Request body sent by an mTLS-authenticated worker on initial registration or reconnection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRegistrationInput {
    pub node_uid: Uuid,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    pub system_info: NodeSystemInfo,
    pub capacity: NodeResources,
    pub allocatable: NodeResources,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl NodeRegistrationInput {
    pub fn validate(&self) -> Result<()> {
        if self.node_uid.is_nil() {
            return Err(RustoraError::invalid_argument("invalid node registration")
                .with_detail("nodeUid", "must not be nil"));
        }
        validate_metadata_map(&self.labels, "labels", 64, 253)?;
        validate_metadata_map(&self.annotations, "annotations", 64, 4096)?;
        validate_conditions(&self.conditions, "conditions")?;
        self.system_info.validate()?;
        self.allocatable
            .validate_allocatable_within(&self.capacity)?;
        Ok(())
    }
}

/// Periodic heartbeat payload submitted by an mTLS-authenticated worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeHeartbeatInput {
    pub node_uid: Uuid,
    pub capacity: NodeResources,
    pub allocatable: NodeResources,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub running_containers: u32,
}

impl NodeHeartbeatInput {
    pub fn validate(&self) -> Result<()> {
        if self.node_uid.is_nil() {
            return Err(RustoraError::invalid_argument("invalid node heartbeat")
                .with_detail("nodeUid", "must not be nil"));
        }
        validate_conditions(&self.conditions, "conditions")?;
        self.allocatable
            .validate_allocatable_within(&self.capacity)?;
        Ok(())
    }
}

/// Control-plane response to a worker heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeHeartbeatResponse {
    pub phase: NodePhase,
    pub resource_version: ResourceVersion,
    pub next_heartbeat_secs: u64,
    pub server_time: Timestamp,
}

/// Validates approved heartbeat interval/grace bounds.
pub fn validate_heartbeat_timing(interval_secs: u64, grace_secs: u64) -> Result<()> {
    if !(1..=300).contains(&interval_secs) {
        return Err(RustoraError::invalid_argument("invalid heartbeat interval")
            .with_detail("heartbeatIntervalSecs", "must be between 1 and 300"));
    }
    let minimum_grace = interval_secs.saturating_mul(3);
    if grace_secs < minimum_grace {
        return Err(
            RustoraError::invalid_argument("invalid heartbeat grace").with_detail(
                "heartbeatGraceSecs",
                format!("must be >= 3 * heartbeatIntervalSecs ({minimum_grace})"),
            ),
        );
    }
    Ok(())
}

/// Returns true when `last` is present and within the grace window of `now`.
/// Missing or invalid stored timestamps are stale (`G2D-PRE-06`).
#[must_use]
pub fn heartbeat_is_fresh(now: Timestamp, last: Option<Timestamp>, grace_secs: u64) -> bool {
    let Some(last) = last else {
        return false;
    };
    let age = now.as_second().saturating_sub(last.as_second());
    age >= 0 && u64::try_from(age).is_ok_and(|secs| secs <= grace_secs)
}

fn deserialize_lenient_heartbeat_time<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Timestamp>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct TimestampVisitor;

    impl<'de> serde::de::Visitor<'de> for TimestampVisitor {
        type Value = Option<Timestamp>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an RFC 3339 heartbeat timestamp or null")
        }

        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> std::result::Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
            Ok(value.parse().ok())
        }
    }

    deserializer.deserialize_option(TimestampVisitor)
}

/// Native Node type metadata.
#[must_use]
pub fn node_type_meta() -> TypeMeta {
    TypeMeta {
        api_version: NODE_API_VERSION.to_owned(),
        kind: NODE_OBJECT_KIND.to_owned(),
    }
}

/// Validates a stored Node envelope.
pub fn validate_node_stored(node: &Node) -> Result<()> {
    if node.type_meta.api_version != NODE_API_VERSION || node.type_meta.kind != NODE_OBJECT_KIND {
        return Err(RustoraError::invalid_argument("invalid Node type metadata")
            .with_detail("kind", "must be nodes.rustora.io/v1alpha1 Node"));
    }
    validate_dns_subdomain(&node.metadata.name, "metadata.name")?;
    if node.metadata.namespace.is_some() {
        return Err(
            RustoraError::invalid_argument("cluster Node must not have a namespace")
                .with_detail("metadata.namespace", "must be absent"),
        );
    }
    if node.spec.node_uid.is_nil() {
        return Err(
            RustoraError::invalid_argument("invalid Node UID").with_detail("spec.nodeUid", "nil")
        );
    }
    if node.metadata.uid != node.spec.node_uid {
        return Err(
            RustoraError::invalid_argument("Node metadata.uid must equal spec.nodeUid")
                .with_detail("metadata.uid", "must match spec.nodeUid"),
        );
    }
    node.metadata.validate_write()?;
    Ok(())
}

fn require_status(node: &Node) -> Result<&NodeStatus> {
    node.status
        .as_ref()
        .ok_or_else(|| RustoraError::internal("stored Node is missing status"))
}

fn reject_revoked(node: &Node) -> Result<()> {
    if require_status(node)?.phase == NodePhase::Revoked {
        return Err(RustoraError::conflict("node is revoked")
            .with_detail("status.phase", "Revoked nodes cannot be mutated by workers"));
    }
    Ok(())
}

/// Builds a newly registered Node in `Pending` with server timestamps.
pub fn create_registered_node(
    name: &str,
    session_uid: Uuid,
    serial_hex: Option<String>,
    input: &NodeRegistrationInput,
    now: Timestamp,
) -> Result<Node> {
    validate_dns_subdomain(name, "metadata.name")?;
    input.validate()?;
    if input.node_uid != session_uid {
        return Err(RustoraError::permission_denied(
            "registration nodeUid does not match certificate identity",
        )
        .with_detail("nodeUid", "must match the authenticated worker identity"));
    }
    let mut metadata = ObjectMeta::new(name, None)?;
    metadata.uid = session_uid;
    metadata.labels = input.labels.clone();
    metadata.annotations = input.annotations.clone();
    let node = Node {
        type_meta: node_type_meta(),
        metadata,
        spec: NodeSpec {
            node_uid: session_uid,
            unschedulable: false,
            enrollment_serial_hex: serial_hex,
        },
        status: Some(NodeStatus {
            phase: NodePhase::Pending,
            system_info: input.system_info.clone(),
            capacity: input.capacity,
            allocatable: input.allocatable,
            conditions: input.conditions.clone(),
            last_heartbeat_time: Some(now),
            last_transition_time: now,
            running_containers: 0,
            heartbeat_live: true,
            revoked_at: None,
            serials_outstanding_at_revocation: Vec::new(),
        }),
    };
    validate_node_stored(&node)?;
    Ok(node)
}

/// Applies an idempotent same-UID reconnect. Identity fields stay immutable.
pub fn reconnect_registered_node(
    existing: &Node,
    session_uid: Uuid,
    serial_hex: Option<String>,
    input: &NodeRegistrationInput,
    now: Timestamp,
) -> Result<Node> {
    input.validate()?;
    validate_node_stored(existing)?;
    reject_revoked(existing)?;
    if existing.spec.node_uid != session_uid || input.node_uid != session_uid {
        return Err(
            RustoraError::conflict("node name is bound to a different node_uid")
                .with_detail("nodeUid", "must match the existing Node identity"),
        );
    }
    let mut next = existing.clone();
    next.metadata.labels = input.labels.clone();
    next.metadata.annotations = input.annotations.clone();
    next.spec.enrollment_serial_hex = serial_hex.or(existing.spec.enrollment_serial_hex.clone());
    let status = next
        .status
        .as_mut()
        .ok_or_else(|| RustoraError::internal("stored Node is missing status"))?;
    let previous_phase = status.phase;
    status.system_info = input.system_info.clone();
    status.capacity = input.capacity;
    status.allocatable = input.allocatable;
    status.conditions.clone_from(&input.conditions);
    status.last_heartbeat_time = Some(now);
    status.heartbeat_live = true;
    if previous_phase != NodePhase::Pending
        && previous_phase != NodePhase::Ready
        && previous_phase != NodePhase::NotReady
    {
        status.phase = NodePhase::Pending;
        status.last_transition_time = now;
    }
    validate_node_stored(&next)?;
    Ok(next)
}

/// Applies an authenticated heartbeat. Protected identity and phase ownership stay server-side.
pub fn apply_node_heartbeat(
    existing: &Node,
    session_uid: Uuid,
    input: &NodeHeartbeatInput,
    now: Timestamp,
) -> Result<Node> {
    input.validate()?;
    validate_node_stored(existing)?;
    reject_revoked(existing)?;
    if existing.spec.node_uid != session_uid || input.node_uid != session_uid {
        return Err(RustoraError::conflict(
            "heartbeat nodeUid does not match registered Node identity",
        )
        .with_detail("nodeUid", "must match the registered Node UID"));
    }
    let mut next = existing.clone();
    let status = next
        .status
        .as_mut()
        .ok_or_else(|| RustoraError::internal("stored Node is missing status"))?;
    status.capacity = input.capacity;
    status.allocatable = input.allocatable;
    status.conditions.clone_from(&input.conditions);
    status.running_containers = input.running_containers;
    status.last_heartbeat_time = Some(now);
    status.heartbeat_live = true;
    if status.phase == NodePhase::Unknown {
        status.phase = NodePhase::Pending;
        status.last_transition_time = now;
    }
    validate_node_stored(&next)?;
    Ok(next)
}

/// Marks a non-revoked Node `Unknown` when its heartbeat is stale.
pub fn apply_stale_node_health(
    existing: &Node,
    now: Timestamp,
    grace_secs: u64,
) -> Result<Option<Node>> {
    validate_node_stored(existing)?;
    let status = require_status(existing)?;
    if status.phase == NodePhase::Revoked {
        return Ok(None);
    }
    if heartbeat_is_fresh(now, status.last_heartbeat_time, grace_secs) {
        return Ok(None);
    }
    if status.phase == NodePhase::Unknown && !status.heartbeat_live {
        return Ok(None);
    }
    let mut next = existing.clone();
    let status = next
        .status
        .as_mut()
        .ok_or_else(|| RustoraError::internal("stored Node is missing status"))?;
    status.phase = NodePhase::Unknown;
    status.heartbeat_live = false;
    status.last_transition_time = now;
    validate_node_stored(&next)?;
    Ok(Some(next))
}

/// Marks an existing Node `Revoked`. Missing objects are not created.
pub fn mark_node_revoked(existing: &Node, now: Timestamp) -> Result<Node> {
    validate_node_stored(existing)?;
    let mut next = existing.clone();
    let status = next
        .status
        .as_mut()
        .ok_or_else(|| RustoraError::internal("stored Node is missing status"))?;
    if status.phase != NodePhase::Revoked {
        status.phase = NodePhase::Revoked;
        status.last_transition_time = now;
        status.revoked_at = Some(now);
    } else if status.revoked_at.is_none() {
        status.revoked_at = Some(status.last_transition_time);
    }
    status.heartbeat_live = false;
    if let Some(serial) = next.spec.enrollment_serial_hex.clone() {
        record_outstanding_serial(status, &serial);
    }
    validate_node_stored(&next)?;
    Ok(next)
}

/// Records a certificate serial that was outstanding at Node revocation.
pub fn record_outstanding_serial(status: &mut NodeStatus, serial_hex: &str) {
    if serial_hex.is_empty() {
        return;
    }
    if !status
        .serials_outstanding_at_revocation
        .iter()
        .any(|existing| existing == serial_hex)
    {
        status
            .serials_outstanding_at_revocation
            .push(serial_hex.to_owned());
    }
}

/// After Gate 2C.6 re-enrollment, a bound UID may return a revoked tombstone to `Pending`.
pub fn reregister_after_revocation(
    existing: &Node,
    session_uid: Uuid,
    serial_hex: Option<String>,
    input: &NodeRegistrationInput,
    now: Timestamp,
) -> Result<Node> {
    input.validate()?;
    validate_node_stored(existing)?;
    if existing.spec.node_uid != session_uid || input.node_uid != session_uid {
        return Err(
            RustoraError::conflict("node name is bound to a different node_uid")
                .with_detail("nodeUid", "must match the existing Node identity"),
        );
    }
    if require_status(existing)?.phase != NodePhase::Revoked {
        return reconnect_registered_node(existing, session_uid, serial_hex, input, now);
    }
    let mut next = existing.clone();
    next.metadata.labels = input.labels.clone();
    next.metadata.annotations = input.annotations.clone();
    next.spec.enrollment_serial_hex = serial_hex;
    let status = next
        .status
        .as_mut()
        .ok_or_else(|| RustoraError::internal("stored Node is missing status"))?;
    status.phase = NodePhase::Pending;
    status.system_info = input.system_info.clone();
    status.capacity = input.capacity;
    status.allocatable = input.allocatable;
    status.conditions.clone_from(&input.conditions);
    status.last_heartbeat_time = Some(now);
    status.last_transition_time = now;
    status.heartbeat_live = true;
    status.revoked_at = None;
    status.serials_outstanding_at_revocation.clear();
    validate_node_stored(&next)?;
    Ok(next)
}

/// Builds the typed heartbeat response from stored state and server clock.
#[must_use]
pub fn heartbeat_response(
    node: &Node,
    resource_version: ResourceVersion,
    next_heartbeat_secs: u64,
    server_time: Timestamp,
) -> NodeHeartbeatResponse {
    NodeHeartbeatResponse {
        phase: node
            .status
            .as_ref()
            .map_or(NodePhase::Unknown, |status| status.phase),
        resource_version,
        next_heartbeat_secs,
        server_time,
    }
}

/// Lifecycle state of a worker node enrollment request (`ADR-023`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EnrollmentState {
    Pending,
    Approved,
    Issued,
    Rejected,
    Revoked,
}

/// Restart behavior applied by the worker reconciler for a container workload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RestartPolicy {
    #[default]
    Always,
    OnFailure,
    Never,
}

/// Lifecycle phase of a node-assigned container workload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeWorkloadPhase {
    #[default]
    Pending,
    Pulling,
    Running,
    Succeeded,
    Failed,
    Terminating,
}

/// Declarative specification of a single OCI container inside a Phase 2 `NodeWorkload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit_millicores: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config_map_key_refs: BTreeMap<String, crate::configmap::ConfigMapKeyRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liveness_probe: Option<crate::probe::ProbeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness_probe: Option<crate::probe::ProbeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_probe: Option<crate::probe::ProbeSpec>,
}

impl ContainerSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dns_label(&self.name, "container.name")?;
        let image = self.image.trim();
        if image.is_empty() || image.len() > 512 || image.chars().any(char::is_whitespace) {
            return Err(
                RustoraError::invalid_argument("invalid container image").with_detail(
                    "container.image",
                    "must be a non-empty OCI reference without whitespace",
                ),
            );
        }
        if let Some(cpu) = self.cpu_limit_millicores
            && cpu == 0
        {
            return Err(
                RustoraError::invalid_argument("invalid container CPU limit")
                    .with_detail("container.cpuLimitMillicores", "must be >= 1 when set"),
            );
        }
        if let Some(mem) = self.memory_limit_bytes
            && mem < 4 * 1024 * 1024
        {
            return Err(
                RustoraError::invalid_argument("invalid container memory limit").with_detail(
                    "container.memoryLimitBytes",
                    "must be at least 4 MiB when set",
                ),
            );
        }
        if self.command.len() > 64 || self.command.iter().any(|s| s.len() > 4096) {
            return Err(
                RustoraError::invalid_argument("invalid container command").with_detail(
                    "container.command",
                    "must contain at most 64 items each <= 4096 bytes",
                ),
            );
        }
        if self.args.len() > 256 || self.args.iter().any(|s| s.len() > 4096) {
            return Err(
                RustoraError::invalid_argument("invalid container args").with_detail(
                    "container.args",
                    "must contain at most 256 items each <= 4096 bytes",
                ),
            );
        }
        self.validate_config_and_probes()?;
        if self.env.len() > 128 {
            return Err(
                RustoraError::invalid_argument("invalid container env").with_detail(
                    "container.env",
                    "must contain at most 128 environment variables",
                ),
            );
        }
        for (k, v) in &self.env {
            if k.trim().is_empty() || k.len() > 256 || k.chars().any(char::is_control) {
                return Err(RustoraError::invalid_argument("invalid container env key")
                    .with_detail("container.env", "env keys must be 1..=256 printable bytes"));
            }
            if v.len() > 4096 || v.contains('\0') {
                return Err(
                    RustoraError::invalid_argument("invalid container env value").with_detail(
                        "container.env",
                        "env values must be <= 4096 bytes without NUL",
                    ),
                );
            }
        }
        if let Some(dir) = &self.working_dir
            && (dir.is_empty()
                || dir.len() > 1024
                || !dir.starts_with('/')
                || dir.chars().any(char::is_control))
        {
            return Err(
                RustoraError::invalid_argument("invalid container workingDir").with_detail(
                    "container.workingDir",
                    "must be an absolute POSIX path <= 1024 printable bytes",
                ),
            );
        }
        Ok(())
    }

    fn validate_config_and_probes(&self) -> Result<()> {
        if self.config_map_key_refs.len() > 128 {
            return Err(
                RustoraError::invalid_argument("invalid container configMapKeyRefs").with_detail(
                    "container.configMapKeyRefs",
                    "must contain at most 128 references",
                ),
            );
        }
        for (name, key_ref) in &self.config_map_key_refs {
            if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
                return Err(
                    RustoraError::invalid_argument("invalid container configMapKeyRefs")
                        .with_detail(
                            "container.configMapKeyRefs",
                            "environment names must be bounded",
                        ),
                );
            }
            key_ref.validate()?;
        }
        if let Some(probe) = &self.liveness_probe {
            probe.validate("container.livenessProbe")?;
        }
        if let Some(probe) = &self.readiness_probe {
            probe.validate("container.readinessProbe")?;
        }
        if let Some(probe) = &self.startup_probe {
            probe.validate("container.startupProbe")?;
        }
        Ok(())
    }
}

/// Phase 2 node-assigned workload specification executed by `rustora-node-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeWorkloadSpec {
    pub node_name: String,
    pub containers: Vec<ContainerSpec>,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    #[serde(default)]
    pub deleted: bool,
}

impl NodeWorkloadSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dns_subdomain(&self.node_name, "spec.nodeName")?;
        if self.containers.is_empty() || self.containers.len() > 32 {
            return Err(
                RustoraError::invalid_argument("invalid node workload containers").with_detail(
                    "spec.containers",
                    "must contain between 1 and 32 containers",
                ),
            );
        }
        let mut seen = std::collections::HashSet::with_capacity(self.containers.len());
        for c in &self.containers {
            c.validate()?;
            if !seen.insert(c.name.as_str()) {
                return Err(
                    RustoraError::invalid_argument("duplicate container name in workload")
                        .with_detail("spec.containers", format!("duplicate name '{}'", c.name)),
                );
            }
        }
        Ok(())
    }
}

/// Observed runtime state of an individual container reported by the worker agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerObservedState {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    pub image: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub restart_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Observed execution status of a `NodeWorkload` reported to the control plane.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeWorkloadStatus {
    pub observed_generation: u64,
    pub phase: NodeWorkloadPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub containers: Vec<ContainerObservedState>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_node_capacity_and_allocatable_bounds() {
        let cap = NodeResources {
            cpu_millicores: 4000,
            memory_bytes: 8 * 1024 * 1024 * 1024,
            ephemeral_storage_bytes: 100 * 1024 * 1024 * 1024,
            max_pods: 110,
        };
        let alloc_ok = NodeResources {
            cpu_millicores: 3800,
            memory_bytes: 7 * 1024 * 1024 * 1024,
            ephemeral_storage_bytes: 90 * 1024 * 1024 * 1024,
            max_pods: 110,
        };
        assert!(alloc_ok.validate_allocatable_within(&cap).is_ok());

        let alloc_too_big = NodeResources {
            cpu_millicores: 4500,
            ..alloc_ok
        };
        assert!(alloc_too_big.validate_allocatable_within(&cap).is_err());

        let zero_mem = NodeResources {
            memory_bytes: 0,
            ..cap
        };
        assert!(zero_mem.validate("capacity").is_err());
    }

    #[test]
    fn validates_node_workload_and_rejects_duplicate_container_names() {
        let spec = NodeWorkloadSpec {
            node_name: "worker-01".to_owned(),
            containers: vec![ContainerSpec {
                name: "app".to_owned(),
                image: "docker.io/library/busybox:1.36".to_owned(),
                command: vec!["sleep".to_owned(), "60".to_owned()],
                args: Vec::new(),
                env: BTreeMap::new(),
                working_dir: None,
                cpu_limit_millicores: Some(250),
                memory_limit_bytes: Some(64 * 1024 * 1024),
                config_map_key_refs: BTreeMap::new(),
                liveness_probe: None,
                readiness_probe: None,
                startup_probe: None,
            }],
            restart_policy: RestartPolicy::Always,
            deleted: false,
        };
        assert!(spec.validate().is_ok());

        let mut dup = spec.clone();
        dup.containers.push(spec.containers[0].clone());
        assert!(dup.validate().is_err());
    }

    #[test]
    fn rejects_nil_node_uid_and_oversized_registration_metadata() {
        let cap = NodeResources {
            cpu_millicores: 2000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            ephemeral_storage_bytes: 20 * 1024 * 1024 * 1024,
            max_pods: 110,
        };
        let hb = NodeHeartbeatInput {
            node_uid: Uuid::nil(),
            capacity: cap,
            allocatable: cap,
            conditions: Vec::new(),
            running_containers: 0,
        };
        assert!(hb.validate().is_err());

        let mut labels = BTreeMap::new();
        for idx in 0..65 {
            labels.insert(format!("k-{idx}"), "v".to_owned());
        }
        let reg = NodeRegistrationInput {
            node_uid: Uuid::new_v4(),
            labels,
            annotations: BTreeMap::new(),
            system_info: NodeSystemInfo {
                os: "linux".to_owned(),
                architecture: "x86_64".to_owned(),
                kernel_version: "6.8.0".to_owned(),
                cgroup_version: "v2".to_owned(),
                runtime_name: "containerd".to_owned(),
                runtime_version: "1.7.20".to_owned(),
                agent_version: "0.1.0".to_owned(),
            },
            capacity: cap,
            allocatable: cap,
            conditions: Vec::new(),
        };
        assert!(reg.validate().is_err());
    }

    fn sample_resources() -> NodeResources {
        NodeResources {
            cpu_millicores: 2000,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            ephemeral_storage_bytes: 20 * 1024 * 1024 * 1024,
            max_pods: 50,
        }
    }

    fn sample_system_info() -> NodeSystemInfo {
        NodeSystemInfo {
            os: "linux".to_owned(),
            architecture: "x86_64".to_owned(),
            kernel_version: "6.8.0".to_owned(),
            cgroup_version: "v2".to_owned(),
            runtime_name: "containerd".to_owned(),
            runtime_version: "1.7.20".to_owned(),
            agent_version: "0.1.0".to_owned(),
        }
    }

    fn sample_registration(uid: Uuid) -> NodeRegistrationInput {
        NodeRegistrationInput {
            node_uid: uid,
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            system_info: sample_system_info(),
            capacity: sample_resources(),
            allocatable: sample_resources(),
            conditions: Vec::new(),
        }
    }

    #[test]
    fn heartbeat_timing_and_freshness_follow_approved_defaults() {
        assert!(validate_heartbeat_timing(10, 40).is_ok());
        assert!(validate_heartbeat_timing(10, 20).is_err());
        let now = Timestamp::now();
        assert!(heartbeat_is_fresh(now, Some(now), 40));
        assert!(!heartbeat_is_fresh(now, None, 40));
    }

    #[test]
    fn registration_stays_pending_and_never_ready() -> Result<()> {
        let uid = Uuid::new_v4();
        let now = Timestamp::now();
        let node = create_registered_node(
            "worker-01",
            uid,
            Some("aa".to_owned()),
            &sample_registration(uid),
            now,
        )?;
        let status = node
            .status
            .ok_or_else(|| RustoraError::internal("missing status"))?;
        assert_eq!(status.phase, NodePhase::Pending);
        assert!(status.heartbeat_live);
        assert_ne!(status.phase, NodePhase::Ready);
        Ok(())
    }

    #[test]
    fn uid_mismatch_and_revoked_are_rejected() -> Result<()> {
        let uid = Uuid::new_v4();
        let other = Uuid::new_v4();
        let now = Timestamp::now();
        let node = create_registered_node("worker-01", uid, None, &sample_registration(uid), now)?;
        assert!(
            reconnect_registered_node(&node, other, None, &sample_registration(other), now)
                .is_err()
        );
        let revoked = mark_node_revoked(&node, now)?;
        let hb = NodeHeartbeatInput {
            node_uid: uid,
            capacity: sample_resources(),
            allocatable: sample_resources(),
            conditions: Vec::new(),
            running_containers: 0,
        };
        assert!(apply_node_heartbeat(&revoked, uid, &hb, now).is_err());
        Ok(())
    }

    #[test]
    fn stale_unknown_and_heartbeat_recovery() -> Result<()> {
        let uid = Uuid::new_v4();
        let now = Timestamp::now();
        let mut node =
            create_registered_node("worker-01", uid, None, &sample_registration(uid), now)?;
        let stale_at = now
            .checked_sub(jiff::SignedDuration::from_secs(120))
            .map_err(|_| RustoraError::internal("timestamp underflow"))?;
        node.status
            .as_mut()
            .ok_or_else(|| RustoraError::internal("missing status"))?
            .last_heartbeat_time = Some(stale_at);
        let stale = apply_stale_node_health(&node, now, 40)?
            .ok_or_else(|| RustoraError::internal("expected stale transition"))?;
        assert_eq!(
            stale
                .status
                .as_ref()
                .ok_or_else(|| RustoraError::internal("missing status"))?
                .phase,
            NodePhase::Unknown
        );
        let hb = NodeHeartbeatInput {
            node_uid: uid,
            capacity: sample_resources(),
            allocatable: sample_resources(),
            conditions: Vec::new(),
            running_containers: 1,
        };
        let recovered = apply_node_heartbeat(&stale, uid, &hb, now)?;
        let status = recovered
            .status
            .ok_or_else(|| RustoraError::internal("missing status"))?;
        assert_eq!(status.phase, NodePhase::Pending);
        Ok(())
    }

    #[test]
    fn missing_or_invalid_heartbeat_timestamp_is_stale() -> Result<()> {
        let uid = Uuid::new_v4();
        let now = Timestamp::now();
        let mut node =
            create_registered_node("worker-01", uid, None, &sample_registration(uid), now)?;
        node.status
            .as_mut()
            .ok_or_else(|| RustoraError::internal("missing status"))?
            .last_heartbeat_time = None;
        let stale = apply_stale_node_health(&node, now, 40)?
            .ok_or_else(|| RustoraError::internal("expected missing timestamp to be stale"))?;
        assert_eq!(
            stale
                .status
                .as_ref()
                .ok_or_else(|| RustoraError::internal("missing status"))?
                .phase,
            NodePhase::Unknown
        );

        let mut payload =
            serde_json::to_value(&node).map_err(|_| RustoraError::internal("serialize node"))?;
        payload["status"]["lastHeartbeatTime"] =
            serde_json::Value::String("not-a-timestamp".into());
        let decoded: Node = serde_json::from_value(payload)
            .map_err(|_| RustoraError::internal("invalid timestamp must decode as missing"))?;
        assert!(
            decoded
                .status
                .as_ref()
                .ok_or_else(|| RustoraError::internal("missing status"))?
                .last_heartbeat_time
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn stored_node_projects_to_daemonset_node_record() -> Result<()> {
        let uid = Uuid::new_v4();
        let now = Timestamp::now();
        let node = create_registered_node("worker-01", uid, None, &sample_registration(uid), now)?;
        let payload = serde_json::to_vec(&node)
            .map_err(|_| RustoraError::internal("failed to serialize Node"))?;
        let record: crate::daemonset::NodeRecord = serde_json::from_slice(&payload)
            .map_err(|_| RustoraError::internal("DaemonSet NodeRecord projection failed"))?;
        assert_eq!(record.metadata.name, "worker-01");
        assert_eq!(record.metadata.uid, uid);
        assert!(!record.spec.unschedulable);
        assert_eq!(
            record
                .status
                .ok_or_else(|| RustoraError::internal("missing projected status"))?
                .phase,
            NodePhase::Pending
        );
        Ok(())
    }

    #[test]
    fn revoked_node_cannot_be_cleared_by_heartbeat_or_reconnect() -> Result<()> {
        let uid = Uuid::new_v4();
        let now = Timestamp::now();
        let node = create_registered_node("worker-01", uid, None, &sample_registration(uid), now)?;
        let revoked = mark_node_revoked(&node, now)?;
        assert!(apply_stale_node_health(&revoked, now, 40)?.is_none());
        let hb = NodeHeartbeatInput {
            node_uid: uid,
            capacity: sample_resources(),
            allocatable: sample_resources(),
            conditions: Vec::new(),
            running_containers: 0,
        };
        assert!(apply_node_heartbeat(&revoked, uid, &hb, now).is_err());
        assert!(
            reconnect_registered_node(&revoked, uid, None, &sample_registration(uid), now).is_err()
        );
        let restored = reregister_after_revocation(
            &revoked,
            uid,
            Some("bb".to_owned()),
            &sample_registration(uid),
            now,
        )?;
        let restored_status = restored
            .status
            .ok_or_else(|| RustoraError::internal("missing status"))?;
        assert_eq!(restored_status.phase, NodePhase::Pending);
        assert!(restored_status.revoked_at.is_none());
        assert_eq!(
            restored_status.serials_outstanding_at_revocation,
            Vec::<String>::new()
        );
        Ok(())
    }

    #[test]
    fn revoke_records_outstanding_enrollment_serial() -> Result<()> {
        let uid = Uuid::new_v4();
        let now = Timestamp::now();
        let node = create_registered_node(
            "worker-01",
            uid,
            Some("aa".repeat(16)),
            &sample_registration(uid),
            now,
        )?;
        let revoked = mark_node_revoked(&node, now)?;
        let status = revoked
            .status
            .ok_or_else(|| RustoraError::internal("missing status"))?;
        assert_eq!(status.phase, NodePhase::Revoked);
        assert_eq!(status.revoked_at, Some(now));
        assert_eq!(
            status.serials_outstanding_at_revocation,
            vec!["aa".repeat(16)]
        );
        Ok(())
    }
}
