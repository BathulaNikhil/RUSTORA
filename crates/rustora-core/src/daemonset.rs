//! Native `DaemonSet` contracts (`ADR-032`, `ADR-034`).
//!
//! Desired children are one Workload per eligible node. Live worker execution is not claimed.
//! Taints and tolerations remain out of Phase 3 scope.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::catalog_contract::{
    catalog_type_meta, child_object_name, reject_client_status, validate_kind_create,
    validate_kind_update, validate_namespaced_metadata_common,
};
use crate::error::{Result, RustoraError};
use crate::node::NodePhase;
use crate::replicaset::{LabelSelector, WorkloadTemplate, selector_matches};
use crate::resource::{
    Condition, ObjectEnvelope, ObjectMeta, OwnerReference, TypeMeta, validate_observed_generation,
};

/// Native `DaemonSet` kind.
pub const DAEMONSET_KIND: &str = "DaemonSet";
/// Native `apiVersion` for `DaemonSet`.
pub const DAEMONSET_API_VERSION: &str = "apps.rustora.io/v1alpha1";
/// Finalizer that keeps a deleting `DaemonSet` until owned Workloads are gone.
pub const DAEMONSET_FINALIZER: &str = "daemonset-controller.apps.rustora.io";
/// Node inventory kind. `DaemonSet` reads a projection of the authoritative Node object.
pub const NODE_KIND: &str = "Node";

/// Minimal node inventory record used by `DaemonSet` eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRecord {
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: NodeRecordSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<NodeRecordStatus>,
}

/// Node inventory spec subset.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRecordSpec {
    #[serde(default)]
    pub unschedulable: bool,
}

/// Node inventory status subset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRecordStatus {
    pub phase: NodePhase,
}

/// Desired `DaemonSet` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonSetSpec {
    pub selector: LabelSelector,
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    pub template: WorkloadTemplate,
}

impl DaemonSetSpec {
    /// Validates selector, template, and node selector labels.
    pub fn validate(&self) -> Result<()> {
        if !self.selector.match_labels.is_empty() {
            self.selector.validate()?;
            if !selector_matches(&self.selector, &self.template.metadata.labels) {
                return Err(RustoraError::invalid_argument(
                    "DaemonSet selector must match template labels",
                ));
            }
        }
        self.template.spec.validate()?;
        if self.node_selector.len() > 32 {
            return Err(
                RustoraError::invalid_argument("invalid DaemonSet nodeSelector")
                    .with_detail("spec.nodeSelector", "must contain at most 32 labels"),
            );
        }
        Ok(())
    }
}

/// Observed `DaemonSet` status from child objects and eligible nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonSetStatus {
    pub observed_generation: u64,
    pub desired_number_scheduled: u32,
    pub current_number_scheduled: u32,
    pub number_available: u32,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl DaemonSetStatus {
    /// Rejects `observedGeneration` values above the parent generation.
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)?;
        crate::resource::validate_catalog_conditions(&self.conditions, "status.conditions")
    }
}

/// Typed native `DaemonSet` envelope.
pub type DaemonSet = ObjectEnvelope<DaemonSetSpec, DaemonSetStatus>;

/// Create contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonSetCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: DaemonSetSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<DaemonSetStatus>,
}

/// Update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonSetUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: DaemonSetSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<DaemonSetStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonSetStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: DaemonSetStatus,
}

/// Builds default `DaemonSet` type metadata.
#[must_use]
pub fn daemonset_type_meta() -> TypeMeta {
    catalog_type_meta(DAEMONSET_KIND, DAEMONSET_API_VERSION)
}

/// Deterministic child name for one eligible node.
pub fn daemonset_child_name(daemonset_name: &str, node_name: &str) -> Result<String> {
    child_object_name(daemonset_name, node_name)
}

/// Builds the controller owner reference for a generated `DaemonSet` child.
#[must_use]
pub fn daemonset_owner_reference(daemonset: &DaemonSet) -> OwnerReference {
    OwnerReference {
        api_version: daemonset.type_meta.api_version.clone(),
        kind: DAEMONSET_KIND.to_owned(),
        name: daemonset.metadata.name.clone(),
        uid: daemonset.metadata.uid,
        controller: true,
        block_owner_deletion: true,
    }
}

/// Returns true when `metadata` is controlled by the given `DaemonSet` UID.
#[must_use]
pub fn owned_by_daemonset(metadata: &ObjectMeta, daemonset_uid: uuid::Uuid) -> bool {
    if daemonset_uid.is_nil() {
        return false;
    }
    metadata
        .owner_references
        .iter()
        .any(|owner| owner.controller && owner.uid == daemonset_uid && owner.kind == DAEMONSET_KIND)
}

/// Returns true when a node is eligible for the `DaemonSet`.
#[must_use]
pub fn node_is_eligible(node: &NodeRecord, selector: &BTreeMap<String, String>) -> bool {
    if node.spec.unschedulable {
        return false;
    }
    if let Some(status) = &node.status
        && !matches!(status.phase, NodePhase::Ready | NodePhase::Pending)
    {
        return false;
    }
    selector
        .iter()
        .all(|(key, value)| node.metadata.labels.get(key) == Some(value))
}

/// Validates a `DaemonSet` create contract.
pub fn validate_daemonset_create(request: &DaemonSetCreateRequest) -> Result<()> {
    validate_kind_create(
        &request.api_version,
        &request.kind,
        DAEMONSET_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `DaemonSet` update contract.
pub fn validate_daemonset_update(request: &DaemonSetUpdateRequest) -> Result<()> {
    validate_kind_update(
        &request.api_version,
        &request.kind,
        DAEMONSET_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `DaemonSet` status-subresource update.
pub fn validate_daemonset_status_update(request: &DaemonSetStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)
}

/// Validates a stored `DaemonSet`.
pub fn validate_daemonset_stored(daemonset: &DaemonSet) -> Result<()> {
    crate::catalog::validate_catalog_api_version(&daemonset.type_meta.api_version, DAEMONSET_KIND)?;
    if daemonset.type_meta.kind != DAEMONSET_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", DAEMONSET_KIND)
        );
    }
    validate_namespaced_metadata_common(&daemonset.metadata)?;
    daemonset.spec.validate()?;
    if let Some(status) = &daemonset.status {
        status.validate_against_generation(daemonset.metadata.generation)?;
    }
    Ok(())
}

/// Validates a client-visible `DaemonSet`.
pub fn validate_daemonset(daemonset: &DaemonSet) -> Result<()> {
    validate_daemonset_stored(daemonset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_matches_node_labels() -> Result<()> {
        let mut labels = BTreeMap::new();
        labels.insert("disk".to_owned(), "ssd".to_owned());
        let node = NodeRecord {
            metadata: ObjectMeta::new("node-a", None)?,
            spec: NodeRecordSpec::default(),
            status: Some(NodeRecordStatus {
                phase: NodePhase::Ready,
            }),
        };
        let mut labeled = node.clone();
        labeled.metadata.labels = labels.clone();
        assert!(!node_is_eligible(&node, &labels));
        assert!(node_is_eligible(&labeled, &labels));
        Ok(())
    }
}
