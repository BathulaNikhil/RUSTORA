//! Canonical Phase 2 worker node, enrollment, heartbeat, resource, and workload models
//! (`ADR-022`, `ADR-023`, `ADR-024`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, RustoraError};
use crate::resource::{Condition, ResourceVersion, validate_dns_label, validate_dns_subdomain};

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
    pub last_heartbeat_time: Timestamp,
    pub last_transition_time: Timestamp,
    #[serde(default)]
    pub running_containers: u32,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeWorkloadPhase {
    Pending,
    Pulling,
    Running,
    Succeeded,
    Failed,
    Terminating,
}

/// Declarative specification of a single OCI container inside a Phase 2 `NodeWorkload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
}

/// Phase 2 node-assigned workload specification executed by `rustora-node-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
}
