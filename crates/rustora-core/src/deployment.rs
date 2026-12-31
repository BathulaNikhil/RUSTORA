//! Native `Deployment` contracts (`ADR-032`, `ADR-034`, `ADR-035`).
//!
//! Replica and availability counts are child-object lifecycle counts. They are
//! not CRI readiness or live container replacement.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::catalog::{
    catalog_by_kind, validate_catalog_api_version, validate_resource_version_input,
};
use crate::error::{Result, RustoraError};
use crate::replicaset::{LabelSelector, MAX_REPLICAS, WorkloadTemplate, selector_matches};
use crate::resource::{
    Condition, ObjectEnvelope, ObjectMeta, OwnerReference, TypeMeta,
    reject_client_deletion_timestamp, validate_dns_label, validate_dns_subdomain,
    validate_observed_generation,
};

/// Native `Deployment` kind.
pub const DEPLOYMENT_KIND: &str = "Deployment";
/// Native API group for `Deployment`.
pub const DEPLOYMENT_GROUP: &str = "apps.rustora.io";
/// Native `apiVersion` for `Deployment`.
pub const DEPLOYMENT_API_VERSION: &str = "apps.rustora.io/v1alpha1";
/// Finalizer that keeps a deleting `Deployment` until owned `ReplicaSet` objects are gone.
pub const DEPLOYMENT_FINALIZER: &str = "deployment-controller.apps.rustora.io";
/// Label key that records the owning `Deployment` template hash on child `ReplicaSet` objects.
pub const DEPLOYMENT_TEMPLATE_HASH_LABEL: &str = "template-hash.apps.rustora.io";
/// Annotation key that records the `Deployment` revision on child `ReplicaSet` objects.
pub const DEPLOYMENT_REVISION_ANNOTATION: &str = "apps.rustora.io/revision";
/// Default number of historical `ReplicaSet` objects retained after a template change.
pub const DEFAULT_REVISION_HISTORY_LIMIT: u32 = 10;
/// Maximum revision history retained by the Deployment contract.
pub const MAX_REVISION_HISTORY_LIMIT: u32 = 20;

const TEMPLATE_HASH_HEX_LEN: usize = 10;
const MAX_DNS_SUBDOMAIN_LEN: usize = 253;

/// Rolling-update surge and unavailability bounds for native Deployments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollingUpdateStrategy {
    pub max_surge: u32,
    pub max_unavailable: u32,
}

impl Default for RollingUpdateStrategy {
    fn default() -> Self {
        Self {
            max_surge: 1,
            max_unavailable: 0,
        }
    }
}

impl RollingUpdateStrategy {
    /// Validates bounded surge and unavailability.
    pub fn validate(&self) -> Result<()> {
        if self.max_surge > MAX_REPLICAS {
            return Err(
                RustoraError::invalid_argument("invalid Deployment maxSurge").with_detail(
                    "spec.strategy.rollingUpdate.maxSurge",
                    format!("must be 0..={MAX_REPLICAS}"),
                ),
            );
        }
        if self.max_unavailable > MAX_REPLICAS {
            return Err(
                RustoraError::invalid_argument("invalid Deployment maxUnavailable").with_detail(
                    "spec.strategy.rollingUpdate.maxUnavailable",
                    format!("must be 0..={MAX_REPLICAS}"),
                ),
            );
        }
        if self.max_surge == 0 && self.max_unavailable == 0 {
            return Err(RustoraError::invalid_argument(
                "Deployment rolling update cannot set both maxSurge and maxUnavailable to 0",
            )
            .with_detail(
                "spec.strategy.rollingUpdate",
                "at least one of maxSurge or maxUnavailable must be greater than 0",
            ));
        }
        Ok(())
    }
}

/// Native `Deployment` update strategy. Only rolling update is in Phase 3 scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentStrategy {
    #[serde(default)]
    pub rolling_update: RollingUpdateStrategy,
}

/// Desired `Deployment` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentSpec {
    pub replicas: u32,
    pub selector: LabelSelector,
    pub template: WorkloadTemplate,
    #[serde(default)]
    pub strategy: DeploymentStrategy,
    #[serde(default = "default_revision_history_limit")]
    pub revision_history_limit: u32,
}

fn default_revision_history_limit() -> u32 {
    DEFAULT_REVISION_HISTORY_LIMIT
}

impl DeploymentSpec {
    /// Validates replica bounds, selector, template, and rolling-update limits.
    pub fn validate(&self) -> Result<()> {
        if self.replicas > MAX_REPLICAS {
            return Err(
                RustoraError::invalid_argument("invalid Deployment replicas")
                    .with_detail("spec.replicas", format!("must be 0..={MAX_REPLICAS}")),
            );
        }
        self.selector.validate()?;
        for (key, value) in &self.template.metadata.labels {
            if key.is_empty() || value.is_empty() {
                return Err(
                    RustoraError::invalid_argument("invalid Deployment template")
                        .with_detail("spec.template.metadata.labels", "labels must be non-empty"),
                );
            }
        }
        if !selector_matches(&self.selector, &self.template.metadata.labels) {
            return Err(RustoraError::invalid_argument(
                "Deployment selector must match template labels",
            )
            .with_detail(
                "spec.selector.matchLabels",
                "template metadata.labels must include every selector label",
            ));
        }
        self.template.spec.validate()?;
        self.strategy.rolling_update.validate()?;
        if self.revision_history_limit > MAX_REVISION_HISTORY_LIMIT {
            return Err(
                RustoraError::invalid_argument("invalid Deployment revisionHistoryLimit")
                    .with_detail(
                        "spec.revisionHistoryLimit",
                        format!("must be 0..={MAX_REVISION_HISTORY_LIMIT}"),
                    ),
            );
        }
        Ok(())
    }
}

/// Observed `Deployment` status. Counts describe child objects, not live containers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentStatus {
    pub observed_generation: u64,
    pub replicas: u32,
    pub updated_replicas: u32,
    pub ready_replicas: u32,
    pub available_replicas: u32,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl DeploymentStatus {
    /// Rejects `observedGeneration` values above the parent generation.
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)?;
        if self.ready_replicas > self.replicas
            || self.available_replicas > self.replicas
            || self.updated_replicas > self.replicas.saturating_add(MAX_REPLICAS)
        {
            return Err(
                RustoraError::invalid_argument("invalid Deployment status counts").with_detail(
                    "status",
                    "readyReplicas and availableReplicas cannot exceed replicas",
                ),
            );
        }
        Ok(())
    }
}

/// Typed native `Deployment` envelope.
pub type Deployment = ObjectEnvelope<DeploymentSpec, DeploymentStatus>;

/// Create contract. Clients cannot supply status or deletion metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: DeploymentSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<DeploymentStatus>,
}

/// Spec/metadata update contract. Status uses the status subresource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: DeploymentSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<DeploymentStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: DeploymentStatus,
}

/// Builds a default `Deployment` type metadata pair.
#[must_use]
pub fn deployment_type_meta() -> TypeMeta {
    TypeMeta {
        api_version: catalog_by_kind(DEPLOYMENT_KIND).map_or_else(
            || DEPLOYMENT_API_VERSION.to_owned(),
            crate::catalog::CatalogEntry::api_version,
        ),
        kind: DEPLOYMENT_KIND.to_owned(),
    }
}

/// Deterministic FNV-1a 64-bit fingerprint of the Deployment template.
pub fn deployment_template_hash(template: &WorkloadTemplate) -> Result<String> {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    hash_bytes(&mut hash, b"labels");
    for (key, value) in &template.metadata.labels {
        hash_bytes(&mut hash, key.as_bytes());
        hash_bytes(&mut hash, value.as_bytes());
    }
    hash_bytes(&mut hash, b"annotations");
    for (key, value) in &template.metadata.annotations {
        hash_bytes(&mut hash, key.as_bytes());
        hash_bytes(&mut hash, value.as_bytes());
    }
    hash_bytes(
        &mut hash,
        match template.spec.restart_policy {
            crate::node::RestartPolicy::Always => b"Always",
            crate::node::RestartPolicy::OnFailure => b"OnFailure",
            crate::node::RestartPolicy::Never => b"Never",
        },
    );
    if let Some(node_name) = &template.spec.node_name {
        hash_bytes(&mut hash, node_name.as_bytes());
    }
    for container in &template.spec.containers {
        hash_bytes(&mut hash, container.name.as_bytes());
        hash_bytes(&mut hash, container.image.as_bytes());
        for value in &container.command {
            hash_bytes(&mut hash, value.as_bytes());
        }
        for value in &container.args {
            hash_bytes(&mut hash, value.as_bytes());
        }
        for (key, value) in &container.env {
            hash_bytes(&mut hash, key.as_bytes());
            hash_bytes(&mut hash, value.as_bytes());
        }
        if let Some(working_dir) = &container.working_dir {
            hash_bytes(&mut hash, working_dir.as_bytes());
        }
    }
    let hex = format!("{hash:016x}");
    hex.get(..TEMPLATE_HASH_HEX_LEN)
        .map(ToOwned::to_owned)
        .ok_or_else(|| RustoraError::internal("deployment template hash is incomplete"))
}

fn hash_bytes(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

/// Deterministic child `ReplicaSet` name for one `Deployment` template hash.
pub fn deployment_replicaset_name(deployment_name: &str, template_hash: &str) -> Result<String> {
    validate_dns_subdomain(deployment_name, "metadata.name")?;
    if template_hash.len() != TEMPLATE_HASH_HEX_LEN
        || !template_hash
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    {
        return Err(
            RustoraError::invalid_argument("invalid Deployment template hash").with_detail(
                "templateHash",
                format!("must be {TEMPLATE_HASH_HEX_LEN} lowercase hex characters"),
            ),
        );
    }
    let candidate = format!("{deployment_name}-{template_hash}");
    if candidate.len() <= MAX_DNS_SUBDOMAIN_LEN
        && validate_dns_subdomain(&candidate, "replicaSetName").is_ok()
    {
        return Ok(candidate);
    }
    let suffix = format!("-{template_hash}");
    let budget = MAX_DNS_SUBDOMAIN_LEN.saturating_sub(suffix.len());
    if budget == 0 {
        return Err(
            RustoraError::invalid_argument("invalid Deployment ReplicaSet name")
                .with_detail("replicaSetName", "generated name exceeds 253 characters"),
        );
    }
    let truncated = deployment_name
        .get(..deployment_name.len().min(budget))
        .unwrap_or(deployment_name)
        .trim_end_matches(['-', '.']);
    let assembled = format!("{truncated}{suffix}");
    validate_dns_subdomain(&assembled, "replicaSetName")?;
    Ok(assembled)
}

/// Builds the controller owner reference for a generated `ReplicaSet`.
#[must_use]
pub fn deployment_owner_reference(deployment: &Deployment) -> OwnerReference {
    OwnerReference {
        api_version: deployment.type_meta.api_version.clone(),
        kind: DEPLOYMENT_KIND.to_owned(),
        name: deployment.metadata.name.clone(),
        uid: deployment.metadata.uid,
        controller: true,
        block_owner_deletion: true,
    }
}

/// Returns true when `metadata` is controlled by the given Deployment UID.
#[must_use]
pub fn owned_by_deployment(metadata: &ObjectMeta, deployment_uid: Uuid) -> bool {
    if deployment_uid.is_nil() {
        return false;
    }
    metadata.owner_references.iter().any(|owner| {
        owner.controller && owner.uid == deployment_uid && owner.kind == DEPLOYMENT_KIND
    })
}

/// Selector labels plus the template-hash label used by child `ReplicaSet` objects.
#[must_use]
pub fn deployment_child_selector(deployment: &Deployment, template_hash: &str) -> LabelSelector {
    let mut match_labels = deployment.spec.selector.match_labels.clone();
    match_labels.insert(
        DEPLOYMENT_TEMPLATE_HASH_LABEL.to_owned(),
        template_hash.to_owned(),
    );
    LabelSelector { match_labels }
}

/// Template labels plus the template-hash label used by child `ReplicaSet` objects.
#[must_use]
pub fn deployment_child_template_labels(
    deployment: &Deployment,
    template_hash: &str,
) -> BTreeMap<String, String> {
    let mut labels = deployment.spec.template.metadata.labels.clone();
    labels.insert(
        DEPLOYMENT_TEMPLATE_HASH_LABEL.to_owned(),
        template_hash.to_owned(),
    );
    labels
}

/// Validates a `Deployment` create contract.
pub fn validate_deployment_create(request: &DeploymentCreateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, DEPLOYMENT_KIND)?;
    if request.kind != DEPLOYMENT_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "Deployment")
        );
    }
    validate_namespaced_metadata(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    Ok(())
}

/// Validates a `Deployment` update contract.
pub fn validate_deployment_update(request: &DeploymentUpdateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, DEPLOYMENT_KIND)?;
    if request.kind != DEPLOYMENT_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "Deployment")
        );
    }
    validate_namespaced_metadata_common(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))?;
    Ok(())
}

/// Validates a `Deployment` status-subresource update.
pub fn validate_deployment_status_update(request: &DeploymentStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)?;
    Ok(())
}

/// Validates a stored or response `Deployment` envelope.
pub fn validate_deployment(deployment: &Deployment) -> Result<()> {
    validate_deployment_envelope_with_mode(deployment, false)
}

/// Validates a persisted `Deployment`, including server-owned `deletionTimestamp`.
pub fn validate_deployment_stored(deployment: &Deployment) -> Result<()> {
    validate_deployment_envelope_with_mode(deployment, true)
}

fn validate_deployment_envelope_with_mode(deployment: &Deployment, stored: bool) -> Result<()> {
    validate_catalog_api_version(&deployment.type_meta.api_version, DEPLOYMENT_KIND)?;
    if deployment.type_meta.kind != DEPLOYMENT_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "Deployment")
        );
    }
    if stored {
        validate_namespaced_metadata_common(&deployment.metadata)?;
        if deployment.metadata.deletion_timestamp.is_some() {
            crate::resource::validate_generation(deployment.metadata.generation)?;
        }
    } else {
        validate_namespaced_metadata(&deployment.metadata)?;
    }
    deployment.spec.validate()?;
    if let Some(status) = &deployment.status {
        status.validate_against_generation(deployment.metadata.generation)?;
    }
    Ok(())
}

fn reject_client_status(status: Option<&DeploymentStatus>) -> Result<()> {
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
    reject_client_deletion_timestamp(metadata.deletion_timestamp)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{ContainerSpec, RestartPolicy};
    use crate::workload::WorkloadSpec;

    fn sample_spec() -> DeploymentSpec {
        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), "web".to_owned());
        DeploymentSpec {
            replicas: 2,
            selector: LabelSelector {
                match_labels: labels.clone(),
            },
            template: WorkloadTemplate {
                metadata: crate::replicaset::WorkloadTemplateMeta {
                    labels,
                    annotations: BTreeMap::new(),
                },
                spec: WorkloadSpec {
                    containers: vec![ContainerSpec {
                        name: "app".to_owned(),
                        image: "docker.io/library/busybox:1.36".to_owned(),
                        command: Vec::new(),
                        args: Vec::new(),
                        env: BTreeMap::new(),
                        working_dir: None,
                        cpu_limit_millicores: None,
                        memory_limit_bytes: None,
                        config_map_key_refs: BTreeMap::new(),
                        liveness_probe: None,
                        readiness_probe: None,
                        startup_probe: None,
                    }],
                    restart_policy: RestartPolicy::Always,
                    node_name: None,
                },
            },
            strategy: DeploymentStrategy::default(),
            revision_history_limit: DEFAULT_REVISION_HISTORY_LIMIT,
        }
    }

    #[test]
    fn template_hash_changes_when_image_changes() -> Result<()> {
        let spec = sample_spec();
        let first = deployment_template_hash(&spec.template)?;
        let mut next = spec.template.clone();
        if let Some(container) = next.spec.containers.first_mut() {
            container.image = "docker.io/library/busybox:1.37".to_owned();
        }
        let second = deployment_template_hash(&next)?;
        assert_ne!(first, second);
        assert_eq!(first.len(), TEMPLATE_HASH_HEX_LEN);
        Ok(())
    }

    #[test]
    fn replicaset_name_is_deterministic() -> Result<()> {
        let hash = deployment_template_hash(&sample_spec().template)?;
        let name = deployment_replicaset_name("web", &hash)?;
        assert_eq!(name, format!("web-{hash}"));
        Ok(())
    }

    #[test]
    fn rolling_update_rejects_zero_surge_and_unavailable() {
        let strategy = RollingUpdateStrategy {
            max_surge: 0,
            max_unavailable: 0,
        };
        assert!(strategy.validate().is_err());
    }

    #[test]
    fn create_rejects_client_status() -> Result<()> {
        let spec = sample_spec();
        let request = DeploymentCreateRequest {
            api_version: DEPLOYMENT_API_VERSION.to_owned(),
            kind: DEPLOYMENT_KIND.to_owned(),
            metadata: ObjectMeta::new("web", Some("team-a".to_owned()))?,
            spec,
            status: Some(DeploymentStatus::default()),
        };
        assert!(validate_deployment_create(&request).is_err());
        Ok(())
    }

    #[test]
    fn finalizer_uses_dns_subdomain_grammar() {
        assert!(validate_dns_subdomain(DEPLOYMENT_FINALIZER, "finalizer").is_ok());
    }

    #[test]
    fn child_replicaset_labels_pass_replicaset_validation() -> Result<()> {
        let spec = sample_spec();
        let mut metadata = ObjectMeta::new("web", Some("team-a".to_owned()))?;
        let deployment = Deployment {
            type_meta: deployment_type_meta(),
            metadata: metadata.clone(),
            spec,
            status: None,
        };
        let hash = deployment_template_hash(&deployment.spec.template)?;
        let rs_name = deployment_replicaset_name("web", &hash)?;
        metadata = ObjectMeta::new(rs_name, Some("team-a".to_owned()))?;
        metadata.labels = deployment_child_template_labels(&deployment, &hash);
        metadata.owner_references = vec![deployment_owner_reference(&deployment)];
        metadata
            .finalizers
            .push(crate::replicaset::REPLICASET_FINALIZER.to_owned());
        let mut template = deployment.spec.template.clone();
        template.metadata.labels = deployment_child_template_labels(&deployment, &hash);
        let replicaset = crate::replicaset::ReplicaSet {
            type_meta: crate::replicaset::replicaset_type_meta(),
            metadata,
            spec: crate::replicaset::ReplicaSetSpec {
                replicas: deployment.spec.replicas,
                selector: deployment_child_selector(&deployment, &hash),
                template,
            },
            status: None,
        };
        crate::replicaset::validate_replicaset_stored(&replicaset)?;
        Ok(())
    }
}
