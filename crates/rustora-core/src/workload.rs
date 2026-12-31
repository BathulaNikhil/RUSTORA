//! Native Workload and `NodeWorkload` API contracts (`ADR-032`, `ADR-035`).

use serde::{Deserialize, Serialize};

use crate::catalog::{
    catalog_by_kind, validate_catalog_api_version, validate_list_limit,
    validate_resource_version_input,
};
use crate::error::{Result, RustoraError};
use crate::node::{ContainerSpec, NodeWorkloadSpec, NodeWorkloadStatus, RestartPolicy};
use crate::resource::{
    Condition, ObjectEnvelope, ObjectMeta, ResourceVersion, TypeMeta, validate_dns_label,
    validate_dns_subdomain, validate_observed_generation,
};

/// User/controller-facing native execution kind.
pub const WORKLOAD_KIND: &str = "Workload";
/// Worker-facing assignment kind.
pub const NODE_WORKLOAD_KIND: &str = "NodeWorkload";

/// Desired-state specification for a native `Workload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadSpec {
    pub containers: Vec<ContainerSpec>,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
}

impl WorkloadSpec {
    pub fn validate(&self) -> Result<()> {
        if self.containers.is_empty() || self.containers.len() > 32 {
            return Err(
                RustoraError::invalid_argument("invalid workload containers").with_detail(
                    "spec.containers",
                    "must contain between 1 and 32 containers",
                ),
            );
        }
        let mut seen = std::collections::HashSet::with_capacity(self.containers.len());
        for container in &self.containers {
            container.validate()?;
            if !seen.insert(container.name.as_str()) {
                return Err(
                    RustoraError::invalid_argument("duplicate container name in workload")
                        .with_detail(
                            "spec.containers",
                            format!("duplicate name '{}'", container.name),
                        ),
                );
            }
        }
        if let Some(node_name) = &self.node_name {
            validate_dns_subdomain(node_name, "spec.nodeName")?;
        }
        Ok(())
    }
}

/// Observed `Workload` phase. Live runtime success is not claimed by this contract.
///
/// `Succeeded` and `Failed` are durable child-status values used by Job reconciliation.
/// They are not CRI exit-code claims.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkloadPhase {
    #[default]
    Pending,
    Assigned,
    Running,
    Succeeded,
    Failed,
}

/// Observed status for a native `Workload`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadStatus {
    pub observed_generation: u64,
    pub phase: WorkloadPhase,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl WorkloadStatus {
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)?;
        crate::resource::validate_catalog_conditions(&self.conditions, "status.conditions")
    }
}

/// Typed native `Workload` envelope.
pub type Workload = ObjectEnvelope<WorkloadSpec, WorkloadStatus>;
/// Typed native `NodeWorkload` envelope. Distinct from `Workload`.
pub type NodeWorkload = ObjectEnvelope<NodeWorkloadSpec, NodeWorkloadStatus>;

/// Create contract. Clients cannot supply status or deletion metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: WorkloadSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<WorkloadStatus>,
}

/// Spec/metadata update contract. Status uses the status subresource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: WorkloadSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<WorkloadStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: WorkloadStatus,
}

/// `NodeWorkload` create contract for assignment records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeWorkloadCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: NodeWorkloadSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<NodeWorkloadStatus>,
}

/// Spec/metadata update contract for `NodeWorkload`. Status uses the status subresource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeWorkloadUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: NodeWorkloadSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<NodeWorkloadStatus>,
}

/// Status-subresource update contract for `NodeWorkload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeWorkloadStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: NodeWorkloadStatus,
}

/// Typed list query contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CatalogListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continue_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<u64>,
}

/// Typed list response contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogListResponse<T> {
    pub resource_version: ResourceVersion,
    pub items: Vec<T>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continue_token: Option<String>,
}

/// Delete contract. Runtime CAS/finalizer enforcement remains later work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogDeleteRequest {
    pub resource_version: u64,
}

fn reject_client_status<T>(status: Option<&T>) -> Result<()> {
    if status.is_some() {
        return Err(RustoraError::invalid_argument(
            "status is not writable on the main resource path",
        )
        .with_detail("status", "use the status subresource"));
    }
    Ok(())
}

fn validate_namespaced_metadata(metadata: &ObjectMeta) -> Result<()> {
    validate_namespaced_metadata_common(metadata)?;
    crate::resource::reject_client_deletion_timestamp(metadata.deletion_timestamp)?;
    Ok(())
}

fn validate_namespaced_metadata_common(metadata: &ObjectMeta) -> Result<()> {
    metadata.validate_write()?;
    validate_dns_subdomain(&metadata.name, "metadata.name")?;
    let Some(namespace) = metadata.namespace.as_deref() else {
        return Err(RustoraError::invalid_argument(
            "namespaced resource requires metadata.namespace",
        )
        .with_detail("metadata.namespace", "required"));
    };
    validate_dns_label(namespace, "metadata.namespace")?;
    Ok(())
}

fn validate_stored_deletion_timestamp(metadata: &ObjectMeta) -> Result<()> {
    if metadata.deletion_timestamp.is_some() {
        crate::resource::validate_generation(metadata.generation)?;
    }
    Ok(())
}

/// Validates a Workload create contract.
pub fn validate_workload_create(request: &WorkloadCreateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, WORKLOAD_KIND)?;
    if request.kind != WORKLOAD_KIND {
        return Err(RustoraError::invalid_argument("invalid kind").with_detail("kind", "Workload"));
    }
    validate_namespaced_metadata(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    Ok(())
}

/// Validates a Workload update contract.
pub fn validate_workload_update(request: &WorkloadUpdateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, WORKLOAD_KIND)?;
    if request.kind != WORKLOAD_KIND {
        return Err(RustoraError::invalid_argument("invalid kind").with_detail("kind", "Workload"));
    }
    validate_namespaced_metadata_common(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))?;
    Ok(())
}

/// Validates a Workload status-subresource update.
pub fn validate_workload_status_update(request: &WorkloadStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)?;
    for condition in &request.status.conditions {
        if condition.r#type == "Ready"
            && condition.status == crate::resource::ConditionStatus::True
            && condition.observed_generation != request.metadata.generation
        {
            return Err(RustoraError::failed_precondition(
                "stale Ready observation cannot mark a new generation Ready",
            )
            .with_detail(
                "status.conditions",
                "Ready.observedGeneration must equal metadata.generation",
            ));
        }
    }
    Ok(())
}

/// Validates a stored or response Workload envelope.
pub fn validate_workload(workload: &Workload) -> Result<()> {
    validate_workload_envelope(workload, false)
}

/// Validates a persisted Workload, including server-owned `deletionTimestamp`.
pub fn validate_workload_stored(workload: &Workload) -> Result<()> {
    validate_workload_envelope(workload, true)
}

fn validate_workload_envelope(workload: &Workload, stored: bool) -> Result<()> {
    validate_catalog_api_version(&workload.type_meta.api_version, WORKLOAD_KIND)?;
    if workload.type_meta.kind != WORKLOAD_KIND {
        return Err(RustoraError::invalid_argument("invalid kind").with_detail("kind", "Workload"));
    }
    if stored {
        validate_namespaced_metadata_common(&workload.metadata)?;
        validate_stored_deletion_timestamp(&workload.metadata)?;
    } else {
        validate_namespaced_metadata(&workload.metadata)?;
    }
    workload.spec.validate()?;
    if let Some(status) = &workload.status {
        status.validate_against_generation(workload.metadata.generation)?;
    }
    Ok(())
}

/// Validates a `NodeWorkload` create contract.
pub fn validate_node_workload_create(request: &NodeWorkloadCreateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, NODE_WORKLOAD_KIND)?;
    if request.kind != NODE_WORKLOAD_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "NodeWorkload")
        );
    }
    validate_namespaced_metadata(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    Ok(())
}

/// Validates a `NodeWorkload` update contract.
pub fn validate_node_workload_update(request: &NodeWorkloadUpdateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, NODE_WORKLOAD_KIND)?;
    if request.kind != NODE_WORKLOAD_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "NodeWorkload")
        );
    }
    validate_namespaced_metadata_common(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))?;
    Ok(())
}

/// Validates a `NodeWorkload` status-subresource update.
pub fn validate_node_workload_status_update(
    request: &NodeWorkloadStatusUpdateRequest,
) -> Result<()> {
    request.metadata.validate_write()?;
    validate_observed_generation(
        request.status.observed_generation,
        request.metadata.generation,
    )?;
    Ok(())
}

/// Validates a stored or response `NodeWorkload` envelope.
pub fn validate_node_workload(object: &NodeWorkload) -> Result<()> {
    validate_node_workload_envelope(object, false)
}

/// Validates a persisted `NodeWorkload`, including server-owned `deletionTimestamp`.
pub fn validate_node_workload_stored(object: &NodeWorkload) -> Result<()> {
    validate_node_workload_envelope(object, true)
}

fn validate_node_workload_envelope(object: &NodeWorkload, stored: bool) -> Result<()> {
    validate_catalog_api_version(&object.type_meta.api_version, NODE_WORKLOAD_KIND)?;
    if object.type_meta.kind != NODE_WORKLOAD_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "NodeWorkload")
        );
    }
    if stored {
        validate_namespaced_metadata_common(&object.metadata)?;
        validate_stored_deletion_timestamp(&object.metadata)?;
    } else {
        validate_namespaced_metadata(&object.metadata)?;
    }
    object.spec.validate()?;
    if let Some(status) = &object.status {
        validate_observed_generation(status.observed_generation, object.metadata.generation)?;
    }
    Ok(())
}

/// Validates typed list query inputs.
pub fn validate_catalog_list_request(request: &CatalogListRequest) -> Result<usize> {
    validate_resource_version_input(request.resource_version)?;
    if let Some(token) = &request.continue_token
        && (token.is_empty() || token.len() > 1024)
    {
        return Err(RustoraError::invalid_argument("invalid continue token")
            .with_detail("continueToken", "must be 1..=1024 bytes when set"));
    }
    validate_list_limit(request.limit)
}

/// Validates a typed delete contract. Runtime deletion remains later work.
pub fn validate_catalog_delete(request: &CatalogDeleteRequest) -> Result<()> {
    validate_resource_version_input(Some(request.resource_version))
}

/// Builds a default Workload type metadata pair.
#[must_use]
pub fn workload_type_meta() -> TypeMeta {
    TypeMeta {
        api_version: catalog_by_kind(WORKLOAD_KIND).map_or_else(
            || "workloads.rustora.io/v1alpha1".to_owned(),
            super::catalog::CatalogEntry::api_version,
        ),
        kind: WORKLOAD_KIND.to_owned(),
    }
}

/// Builds a default `NodeWorkload` type metadata pair.
#[must_use]
pub fn node_workload_type_meta() -> TypeMeta {
    TypeMeta {
        api_version: catalog_by_kind(NODE_WORKLOAD_KIND).map_or_else(
            || "nodes.rustora.io/v1alpha1".to_owned(),
            super::catalog::CatalogEntry::api_version,
        ),
        kind: NODE_WORKLOAD_KIND.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::{OwnerReference, validate_owner_references};
    use uuid::Uuid;

    fn sample_container() -> ContainerSpec {
        ContainerSpec {
            name: "app".to_owned(),
            image: "docker.io/library/busybox:1.36".to_owned(),
            command: Vec::new(),
            args: Vec::new(),
            env: std::collections::BTreeMap::new(),
            working_dir: None,
            cpu_limit_millicores: None,
            memory_limit_bytes: None,
            config_map_key_refs: std::collections::BTreeMap::new(),
            liveness_probe: None,
            readiness_probe: None,
            startup_probe: None,
        }
    }

    fn sample_meta() -> Result<ObjectMeta> {
        ObjectMeta::new("web", Some("prod".to_owned()))
    }

    fn sample_workload() -> Result<Workload> {
        Ok(Workload {
            type_meta: workload_type_meta(),
            metadata: sample_meta()?,
            spec: WorkloadSpec {
                containers: vec![sample_container()],
                restart_policy: RestartPolicy::Always,
                node_name: None,
            },
            status: None,
        })
    }

    #[test]
    fn valid_workload_and_node_workload_round_trip() -> Result<()> {
        let workload = sample_workload()?;
        validate_workload(&workload)?;
        let encoded = serde_json::to_value(&workload)
            .map_err(|err| RustoraError::invalid_argument(format!("encode failed: {err}")))?;
        let decoded: Workload = serde_json::from_value(encoded)
            .map_err(|err| RustoraError::invalid_argument(format!("decode failed: {err}")))?;
        assert_eq!(decoded.type_meta.kind, "Workload");
        assert_eq!(decoded.metadata.generation, 1);
        assert_eq!(decoded.metadata.owner_references, [] as [OwnerReference; 0]);

        let node = NodeWorkload {
            type_meta: node_workload_type_meta(),
            metadata: sample_meta()?,
            spec: NodeWorkloadSpec {
                node_name: "worker-01".to_owned(),
                containers: vec![sample_container()],
                restart_policy: RestartPolicy::Always,
                deleted: false,
            },
            status: None,
        };
        validate_node_workload(&node)?;
        let encoded_node = serde_json::to_value(&node)
            .map_err(|err| RustoraError::invalid_argument(format!("encode failed: {err}")))?;
        let decoded_node: NodeWorkload = serde_json::from_value(encoded_node)
            .map_err(|err| RustoraError::invalid_argument(format!("decode failed: {err}")))?;
        assert_eq!(decoded_node.type_meta.kind, "NodeWorkload");
        assert_ne!(workload.type_meta.kind, node.type_meta.kind);
        assert_ne!(workload.type_meta.api_version, node.type_meta.api_version);
        Ok(())
    }

    #[test]
    fn invalid_workload_and_status_spec_separation() -> Result<()> {
        let mut request = WorkloadCreateRequest {
            api_version: "workloads.rustora.io/v1alpha1".to_owned(),
            kind: "Workload".to_owned(),
            metadata: sample_meta()?,
            spec: WorkloadSpec {
                containers: vec![sample_container()],
                restart_policy: RestartPolicy::Always,
                node_name: Some("worker-01".to_owned()),
            },
            status: None,
        };
        assert!(validate_workload_create(&request).is_ok());
        request.status = Some(WorkloadStatus {
            observed_generation: 0,
            phase: WorkloadPhase::Pending,
            conditions: Vec::new(),
        });
        assert!(validate_workload_create(&request).is_err());

        request.status = None;
        request.kind = "NodeWorkload".to_owned();
        assert!(validate_workload_create(&request).is_err());
        request.kind = "Workload".to_owned();
        request.api_version = "platform.rustora.io/v1alpha1".to_owned();
        assert!(validate_workload_create(&request).is_err());
        request.api_version = "workloads.rustora.io/v1alpha1".to_owned();
        request.spec.containers.clear();
        assert!(validate_workload_create(&request).is_err());
        request.spec.containers = vec![sample_container()];
        request.metadata.namespace = None;
        assert!(validate_workload_create(&request).is_err());
        request.metadata.namespace = Some("prod".to_owned());
        request.metadata.name = "Bad_Name".to_owned();
        assert!(validate_workload_create(&request).is_err());
        request.metadata.name.clear();
        assert!(validate_workload_create(&request).is_err());
        Ok(())
    }

    #[test]
    fn node_workload_rejects_invalid_assignment_and_client_status() -> Result<()> {
        let mut request = NodeWorkloadCreateRequest {
            api_version: "nodes.rustora.io/v1alpha1".to_owned(),
            kind: "NodeWorkload".to_owned(),
            metadata: sample_meta()?,
            spec: NodeWorkloadSpec {
                node_name: "worker-01".to_owned(),
                containers: vec![sample_container()],
                restart_policy: RestartPolicy::Never,
                deleted: false,
            },
            status: None,
        };
        assert!(validate_node_workload_create(&request).is_ok());
        request.spec.node_name = "Bad_Node".to_owned();
        assert!(validate_node_workload_create(&request).is_err());
        request.spec.node_name = "worker-01".to_owned();
        request.status = Some(NodeWorkloadStatus {
            observed_generation: 1,
            phase: crate::node::NodeWorkloadPhase::Pending,
            sandbox_id: None,
            message: None,
            containers: Vec::new(),
        });
        assert!(validate_node_workload_create(&request).is_err());
        Ok(())
    }

    #[test]
    fn metadata_owner_generation_and_legacy_compatibility() -> Result<()> {
        let mut workload = sample_workload()?;
        workload.metadata.owner_references = vec![OwnerReference {
            api_version: "apps.rustora.io/v1alpha1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            name: "web".to_owned(),
            uid: Uuid::new_v4(),
            controller: true,
            block_owner_deletion: false,
        }];
        assert!(validate_owner_references(&workload.metadata.owner_references).is_ok());
        assert!(validate_workload(&workload).is_ok());

        workload.status = Some(WorkloadStatus {
            observed_generation: 2,
            phase: WorkloadPhase::Assigned,
            conditions: Vec::new(),
        });
        assert!(validate_workload(&workload).is_err());

        let status_update = WorkloadStatusUpdateRequest {
            metadata: sample_meta()?,
            status: WorkloadStatus {
                observed_generation: 1,
                phase: WorkloadPhase::Pending,
                conditions: Vec::new(),
            },
        };
        assert!(validate_workload_status_update(&status_update).is_ok());

        let legacy = serde_json::json!({
            "apiVersion": "workloads.rustora.io/v1alpha1",
            "kind": "Workload",
            "metadata": {
                "name": "legacy",
                "namespace": "prod",
                "uid": "550e8400-e29b-41d4-a716-446655440000",
                "resourceVersion": 7,
                "generation": 1,
                "createdAt": "2026-12-22T00:00:00Z"
            },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "docker.io/library/busybox:1.36"
                }]
            }
        });
        let decoded: Workload = serde_json::from_value(legacy).map_err(|err| {
            RustoraError::invalid_argument(format!("legacy decode failed: {err}"))
        })?;
        assert_eq!(decoded.metadata.owner_references, [] as [OwnerReference; 0]);
        assert!(decoded.metadata.deletion_timestamp.is_none());
        validate_workload(&decoded)?;
        Ok(())
    }

    #[test]
    fn list_and_delete_contract_table() {
        assert!(validate_catalog_list_request(&CatalogListRequest::default()).is_ok());
        assert!(
            validate_catalog_list_request(&CatalogListRequest {
                limit: Some(0),
                continue_token: None,
                resource_version: None,
            })
            .is_err()
        );
        assert!(
            validate_catalog_list_request(&CatalogListRequest {
                limit: Some(10),
                continue_token: Some(String::new()),
                resource_version: None,
            })
            .is_err()
        );
        assert!(
            validate_catalog_delete(&CatalogDeleteRequest {
                resource_version: 0
            })
            .is_err()
        );
        assert!(
            validate_catalog_delete(&CatalogDeleteRequest {
                resource_version: 9
            })
            .is_ok()
        );
    }
}
