//! Native `StatefulSet` identity contracts (`ADR-032`, OD-P3-15).
//!
//! Stable ordinal names and ordered create/delete only. PVC, CSI, DNS, and storage
//! fencing are out of scope.

use serde::{Deserialize, Serialize};

use crate::catalog_contract::{
    catalog_type_meta, child_object_name, reject_client_status, validate_kind_create,
    validate_kind_update, validate_namespaced_metadata_common,
};
use crate::error::{Result, RustoraError};
use crate::replicaset::{LabelSelector, MAX_REPLICAS, WorkloadTemplate, selector_matches};
use crate::resource::{
    Condition, ObjectEnvelope, ObjectMeta, OwnerReference, TypeMeta, validate_dns_label,
    validate_observed_generation,
};

/// Native `StatefulSet` kind.
pub const STATEFULSET_KIND: &str = "StatefulSet";
/// Native `apiVersion` for `StatefulSet`.
pub const STATEFULSET_API_VERSION: &str = "apps.rustora.io/v1alpha1";
/// Finalizer that keeps a deleting `StatefulSet` until owned ordinals are gone.
pub const STATEFULSET_FINALIZER: &str = "statefulset-controller.apps.rustora.io";
/// Annotation recording the stable ordinal.
pub const STATEFULSET_ORDINAL_ANNOTATION: &str = "ordinal.apps.rustora.io";

/// Desired `StatefulSet` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatefulSetSpec {
    #[serde(default)]
    pub replicas: u32,
    pub selector: LabelSelector,
    pub template: WorkloadTemplate,
    /// Reserved unused identity field. DNS guarantees are not claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
}

impl Default for StatefulSetSpec {
    fn default() -> Self {
        Self {
            replicas: 1,
            selector: LabelSelector {
                match_labels: std::collections::BTreeMap::new(),
            },
            template: WorkloadTemplate {
                metadata: crate::replicaset::WorkloadTemplateMeta::default(),
                spec: crate::workload::WorkloadSpec {
                    containers: Vec::new(),
                    restart_policy: crate::node::RestartPolicy::Always,
                    node_name: None,
                },
            },
            service_name: None,
        }
    }
}

impl StatefulSetSpec {
    /// Validates replicas, selector, template, and reserved `serviceName`.
    pub fn validate(&self) -> Result<()> {
        if self.replicas > MAX_REPLICAS {
            return Err(
                RustoraError::invalid_argument("invalid StatefulSet replicas")
                    .with_detail("spec.replicas", format!("must be 0..={MAX_REPLICAS}")),
            );
        }
        self.selector.validate()?;
        if !selector_matches(&self.selector, &self.template.metadata.labels) {
            return Err(RustoraError::invalid_argument(
                "StatefulSet selector must match template labels",
            ));
        }
        self.template.spec.validate()?;
        if let Some(service_name) = &self.service_name {
            validate_dns_label(service_name, "spec.serviceName")?;
        }
        Ok(())
    }
}

/// Observed `StatefulSet` status. Counts are child-object identity counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatefulSetStatus {
    pub observed_generation: u64,
    pub replicas: u32,
    pub ready_replicas: u32,
    pub current_replicas: u32,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl StatefulSetStatus {
    /// Rejects `observedGeneration` values above the parent generation.
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)?;
        crate::resource::validate_catalog_conditions(&self.conditions, "status.conditions")
    }
}

/// Typed native `StatefulSet` envelope.
pub type StatefulSet = ObjectEnvelope<StatefulSetSpec, StatefulSetStatus>;

/// Create contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatefulSetCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: StatefulSetSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatefulSetStatus>,
}

/// Update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatefulSetUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: StatefulSetSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatefulSetStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatefulSetStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: StatefulSetStatus,
}

/// Builds default `StatefulSet` type metadata.
#[must_use]
pub fn statefulset_type_meta() -> TypeMeta {
    catalog_type_meta(STATEFULSET_KIND, STATEFULSET_API_VERSION)
}

/// Stable ordinal Workload name `{statefulset}-{ordinal}`.
pub fn statefulset_ordinal_name(statefulset_name: &str, ordinal: u32) -> Result<String> {
    child_object_name(statefulset_name, &ordinal.to_string())
}

/// Builds the controller owner reference for a generated ordinal Workload.
#[must_use]
pub fn statefulset_owner_reference(statefulset: &StatefulSet) -> OwnerReference {
    OwnerReference {
        api_version: statefulset.type_meta.api_version.clone(),
        kind: STATEFULSET_KIND.to_owned(),
        name: statefulset.metadata.name.clone(),
        uid: statefulset.metadata.uid,
        controller: true,
        block_owner_deletion: true,
    }
}

/// Returns true when `metadata` is controlled by the given `StatefulSet` UID.
#[must_use]
pub fn owned_by_statefulset(metadata: &ObjectMeta, statefulset_uid: uuid::Uuid) -> bool {
    if statefulset_uid.is_nil() {
        return false;
    }
    metadata.owner_references.iter().any(|owner| {
        owner.controller && owner.uid == statefulset_uid && owner.kind == STATEFULSET_KIND
    })
}

/// Validates a `StatefulSet` create contract.
pub fn validate_statefulset_create(request: &StatefulSetCreateRequest) -> Result<()> {
    validate_kind_create(
        &request.api_version,
        &request.kind,
        STATEFULSET_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `StatefulSet` update contract.
pub fn validate_statefulset_update(request: &StatefulSetUpdateRequest) -> Result<()> {
    validate_kind_update(
        &request.api_version,
        &request.kind,
        STATEFULSET_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `StatefulSet` status-subresource update.
pub fn validate_statefulset_status_update(request: &StatefulSetStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)
}

/// Validates a stored `StatefulSet`.
pub fn validate_statefulset_stored(statefulset: &StatefulSet) -> Result<()> {
    crate::catalog::validate_catalog_api_version(
        &statefulset.type_meta.api_version,
        STATEFULSET_KIND,
    )?;
    if statefulset.type_meta.kind != STATEFULSET_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", STATEFULSET_KIND)
        );
    }
    validate_namespaced_metadata_common(&statefulset.metadata)?;
    statefulset.spec.validate()?;
    if let Some(status) = &statefulset.status {
        status.validate_against_generation(statefulset.metadata.generation)?;
    }
    Ok(())
}

/// Validates a client-visible `StatefulSet`.
pub fn validate_statefulset(statefulset: &StatefulSet) -> Result<()> {
    validate_statefulset_stored(statefulset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinal_names_are_stable() -> Result<()> {
        assert_eq!(statefulset_ordinal_name("db", 0)?, "db-0");
        assert_eq!(statefulset_ordinal_name("db", 2)?, "db-2");
        Ok(())
    }
}
