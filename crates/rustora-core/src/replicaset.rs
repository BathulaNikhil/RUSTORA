//! Native `ReplicaSet` contracts (`ADR-032`, `ADR-034`, `ADR-035`).
//!
//! Replica counts are child-object lifecycle counts. They are not CRI readiness.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::catalog::{
    catalog_by_kind, validate_catalog_api_version, validate_resource_version_input,
};
use crate::error::{Result, RustoraError};
use crate::resource::{
    Condition, ObjectEnvelope, ObjectMeta, OwnerReference, TypeMeta,
    reject_client_deletion_timestamp, validate_dns_label, validate_dns_subdomain,
    validate_observed_generation,
};
use crate::workload::{Workload, WorkloadSpec};

/// Native `ReplicaSet` kind.
pub const REPLICASET_KIND: &str = "ReplicaSet";
/// Native API group for `ReplicaSet`.
pub const REPLICASET_GROUP: &str = "apps.rustora.io";
/// Native `apiVersion` for `ReplicaSet`.
pub const REPLICASET_API_VERSION: &str = "apps.rustora.io/v1alpha1";
/// Finalizer that keeps a deleting `ReplicaSet` until owned Workloads are gone.
pub const REPLICASET_FINALIZER: &str = "replicaset-controller.apps.rustora.io";
/// Maximum desired replicas accepted by the `ReplicaSet` contract.
pub const MAX_REPLICAS: u32 = 1000;

const MAX_SELECTOR_LABELS: usize = 32;
const MAX_TEMPLATE_LABELS: usize = 32;
const MAX_LABEL_LEN: usize = 63;
const MAX_DNS_SUBDOMAIN_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;
const REPLICA_UID_HEX_LEN: usize = 8;

/// Equality-only label selector used by `ReplicaSet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabelSelector {
    pub match_labels: BTreeMap<String, String>,
}

impl LabelSelector {
    /// Validates a non-empty selector.
    pub fn validate(&self) -> Result<()> {
        if self.match_labels.is_empty() {
            return Err(
                RustoraError::invalid_argument("invalid ReplicaSet selector").with_detail(
                    "spec.selector.matchLabels",
                    "must contain at least one label",
                ),
            );
        }
        if self.match_labels.len() > MAX_SELECTOR_LABELS {
            return Err(
                RustoraError::invalid_argument("invalid ReplicaSet selector").with_detail(
                    "spec.selector.matchLabels",
                    format!("must contain at most {MAX_SELECTOR_LABELS} labels"),
                ),
            );
        }
        for (key, value) in &self.match_labels {
            validate_label_key(key, "spec.selector.matchLabels")?;
            validate_label_value(value, "spec.selector.matchLabels")?;
        }
        Ok(())
    }
}

/// Returns true when every selector label is present and equal.
#[must_use]
pub fn selector_matches(selector: &LabelSelector, labels: &BTreeMap<String, String>) -> bool {
    if selector.match_labels.is_empty() {
        return false;
    }
    selector
        .match_labels
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
}

/// Metadata copied onto generated Workloads. Server-owned fields are omitted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadTemplateMeta {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// Workload template stored on a `ReplicaSet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadTemplate {
    #[serde(default)]
    pub metadata: WorkloadTemplateMeta,
    pub spec: WorkloadSpec,
}

/// Desired `ReplicaSet` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplicaSetSpec {
    pub replicas: u32,
    pub selector: LabelSelector,
    pub template: WorkloadTemplate,
}

impl ReplicaSetSpec {
    /// Validates replica bounds, selector, and template consistency.
    pub fn validate(&self) -> Result<()> {
        if self.replicas > MAX_REPLICAS {
            return Err(
                RustoraError::invalid_argument("invalid ReplicaSet replicas")
                    .with_detail("spec.replicas", format!("must be 0..={MAX_REPLICAS}")),
            );
        }
        self.selector.validate()?;
        if self.template.metadata.labels.len() > MAX_TEMPLATE_LABELS {
            return Err(
                RustoraError::invalid_argument("invalid ReplicaSet template").with_detail(
                    "spec.template.metadata.labels",
                    format!("must contain at most {MAX_TEMPLATE_LABELS} labels"),
                ),
            );
        }
        for (key, value) in &self.template.metadata.labels {
            validate_label_key(key, "spec.template.metadata.labels")?;
            validate_label_value(value, "spec.template.metadata.labels")?;
        }
        if !selector_matches(&self.selector, &self.template.metadata.labels) {
            return Err(RustoraError::invalid_argument(
                "ReplicaSet selector must match template labels",
            )
            .with_detail(
                "spec.selector.matchLabels",
                "template metadata.labels must include every selector label",
            ));
        }
        self.template.spec.validate()?;
        Ok(())
    }
}

/// Observed `ReplicaSet` status. Counts describe child objects, not live containers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplicaSetStatus {
    pub observed_generation: u64,
    pub replicas: u32,
    pub ready_replicas: u32,
    pub available_replicas: u32,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl ReplicaSetStatus {
    /// Rejects `observedGeneration` values above the parent generation.
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)?;
        if self.ready_replicas > self.replicas || self.available_replicas > self.replicas {
            return Err(
                RustoraError::invalid_argument("invalid ReplicaSet status counts").with_detail(
                    "status",
                    "readyReplicas and availableReplicas cannot exceed replicas",
                ),
            );
        }
        Ok(())
    }
}

/// Typed native `ReplicaSet` envelope.
pub type ReplicaSet = ObjectEnvelope<ReplicaSetSpec, ReplicaSetStatus>;

/// Create contract. Clients cannot supply status or deletion metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplicaSetCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: ReplicaSetSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ReplicaSetStatus>,
}

/// Spec/metadata update contract. Status uses the status subresource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplicaSetUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: ReplicaSetSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ReplicaSetStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplicaSetStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: ReplicaSetStatus,
}

/// Builds a default `ReplicaSet` type metadata pair.
#[must_use]
pub fn replicaset_type_meta() -> TypeMeta {
    TypeMeta {
        api_version: catalog_by_kind(REPLICASET_KIND).map_or_else(
            || REPLICASET_API_VERSION.to_owned(),
            crate::catalog::CatalogEntry::api_version,
        ),
        kind: REPLICASET_KIND.to_owned(),
    }
}

/// Deterministic child Workload name for one `ReplicaSet` ordinal.
pub fn replica_name(replicaset_name: &str, replicaset_uid: Uuid, ordinal: u32) -> Result<String> {
    validate_dns_subdomain(replicaset_name, "metadata.name")?;
    if replicaset_uid.is_nil() {
        return Err(RustoraError::invalid_argument("invalid ReplicaSet uid")
            .with_detail("metadata.uid", "nil UUID is not allowed"));
    }
    if ordinal >= MAX_REPLICAS {
        return Err(RustoraError::invalid_argument("invalid replica ordinal")
            .with_detail("ordinal", format!("must be less than {MAX_REPLICAS}")));
    }

    let uid_hex = replicaset_uid.simple().to_string();
    let uid_prefix = uid_hex.get(..REPLICA_UID_HEX_LEN).ok_or_else(|| {
        RustoraError::invalid_argument("invalid ReplicaSet uid")
            .with_detail("metadata.uid", "uid encoding is incomplete")
    })?;
    let suffix = format!("{uid_prefix}-{ordinal}");
    validate_dns_label(&suffix, "replicaName")?;
    build_replica_name(replicaset_name, &suffix)
}

/// Returns the controller owner reference, if any.
#[must_use]
pub fn controller_owner(metadata: &ObjectMeta) -> Option<&OwnerReference> {
    metadata
        .owner_references
        .iter()
        .find(|owner| owner.controller)
}

/// Returns true when any owner reference matches the given `ReplicaSet` UID.
#[must_use]
pub fn owner_references_owned_by_replicaset(
    owner_references: &[OwnerReference],
    replicaset_uid: Uuid,
) -> bool {
    if replicaset_uid.is_nil() {
        return false;
    }
    owner_references
        .iter()
        .any(|owner| owner.uid == replicaset_uid && owner.kind == REPLICASET_KIND)
}

/// Returns true when `metadata` is controlled by the given `ReplicaSet` UID.
#[must_use]
pub fn owned_by_replicaset(metadata: &ObjectMeta, replicaset_uid: Uuid) -> bool {
    controller_owner(metadata)
        .is_some_and(|owner| owner.uid == replicaset_uid && owner.kind == REPLICASET_KIND)
}

/// Returns true when `workload` is controlled by the given `ReplicaSet` UID.
#[must_use]
pub fn workload_owned_by_replicaset(workload: &Workload, replicaset_uid: Uuid) -> bool {
    owned_by_replicaset(&workload.metadata, replicaset_uid)
}

/// Builds the controller owner reference for a generated Workload.
#[must_use]
pub fn replicaset_owner_reference(replicaset: &ReplicaSet) -> OwnerReference {
    OwnerReference {
        api_version: replicaset.type_meta.api_version.clone(),
        kind: REPLICASET_KIND.to_owned(),
        name: replicaset.metadata.name.clone(),
        uid: replicaset.metadata.uid,
        controller: true,
        block_owner_deletion: true,
    }
}

/// Validates a `ReplicaSet` create contract.
pub fn validate_replicaset_create(request: &ReplicaSetCreateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, REPLICASET_KIND)?;
    if request.kind != REPLICASET_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "ReplicaSet")
        );
    }
    validate_namespaced_metadata(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    Ok(())
}

/// Validates a `ReplicaSet` update contract.
pub fn validate_replicaset_update(request: &ReplicaSetUpdateRequest) -> Result<()> {
    validate_catalog_api_version(&request.api_version, REPLICASET_KIND)?;
    if request.kind != REPLICASET_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "ReplicaSet")
        );
    }
    validate_namespaced_metadata_common(&request.metadata)?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))?;
    Ok(())
}

/// Validates a `ReplicaSet` status-subresource update.
pub fn validate_replicaset_status_update(request: &ReplicaSetStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)?;
    Ok(())
}

/// Validates a stored or response `ReplicaSet` envelope.
pub fn validate_replicaset(replicaset: &ReplicaSet) -> Result<()> {
    validate_replicaset_envelope_with_mode(replicaset, false)
}

/// Validates a `ReplicaSet` envelope on the client-visible path.
pub fn validate_replicaset_envelope(replicaset: &ReplicaSet) -> Result<()> {
    validate_replicaset(replicaset)
}

/// Validates a persisted `ReplicaSet`, including server-owned `deletionTimestamp`.
pub fn validate_replicaset_stored(replicaset: &ReplicaSet) -> Result<()> {
    validate_replicaset_envelope_with_mode(replicaset, true)
}

fn validate_replicaset_envelope_with_mode(replicaset: &ReplicaSet, stored: bool) -> Result<()> {
    validate_catalog_api_version(&replicaset.type_meta.api_version, REPLICASET_KIND)?;
    if replicaset.type_meta.kind != REPLICASET_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", "ReplicaSet")
        );
    }
    if stored {
        validate_namespaced_metadata_common(&replicaset.metadata)?;
        validate_stored_deletion_timestamp(&replicaset.metadata)?;
    } else {
        validate_namespaced_metadata(&replicaset.metadata)?;
    }
    replicaset.spec.validate()?;
    if let Some(status) = &replicaset.status {
        status.validate_against_generation(replicaset.metadata.generation)?;
    }
    Ok(())
}

fn reject_client_status(status: Option<&ReplicaSetStatus>) -> Result<()> {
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

fn validate_stored_deletion_timestamp(metadata: &ObjectMeta) -> Result<()> {
    if metadata.deletion_timestamp.is_some() {
        crate::resource::validate_generation(metadata.generation)?;
    }
    Ok(())
}

fn validate_label_key(value: &str, field: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_LABEL_LEN {
        return Err(RustoraError::invalid_argument("invalid label key")
            .with_detail(field, "keys must be 1..=63 characters"));
    }
    if value.contains('.') {
        for segment in value.split('.') {
            validate_dns_label(segment, field)?;
        }
        Ok(())
    } else {
        validate_dns_label(value, field)
    }
}

fn validate_label_value(value: &str, field: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_LABEL_LEN {
        return Err(RustoraError::invalid_argument("invalid label value")
            .with_detail(field, "values must be 1..=63 characters"));
    }
    if value.chars().any(char::is_control) {
        return Err(RustoraError::invalid_argument("invalid label value")
            .with_detail(field, "values must not contain control characters"));
    }
    Ok(())
}

fn build_replica_name(replicaset_name: &str, suffix: &str) -> Result<String> {
    let candidate = format!("{replicaset_name}-{suffix}");
    if candidate.len() <= MAX_DNS_SUBDOMAIN_LEN
        && validate_dns_subdomain(&candidate, "replicaName").is_ok()
    {
        return Ok(candidate);
    }

    let (head, last) = match replicaset_name.rsplit_once('.') {
        Some((head, last)) => (Some(head), last),
        None => (None, replicaset_name),
    };
    let max_last = MAX_DNS_LABEL_LEN
        .checked_sub(suffix.len().saturating_add(1))
        .filter(|budget| *budget > 0)
        .ok_or_else(|| {
            RustoraError::invalid_argument("invalid replica name")
                .with_detail("replicaName", "suffix exceeds DNS label limit")
        })?;
    let truncated_last = truncate_dns_label(last, max_last)?;
    let last_with_suffix = format!("{truncated_last}-{suffix}");
    validate_dns_label(&last_with_suffix, "replicaName")?;

    let mut assembled = match head {
        Some(head) => format!("{head}.{last_with_suffix}"),
        None => last_with_suffix.clone(),
    };
    if assembled.len() > MAX_DNS_SUBDOMAIN_LEN {
        let Some(head) = head else {
            return Err(RustoraError::invalid_argument("invalid replica name")
                .with_detail("replicaName", "generated name exceeds 253 characters"));
        };
        let max_head = MAX_DNS_SUBDOMAIN_LEN
            .checked_sub(last_with_suffix.len().saturating_add(1))
            .filter(|budget| *budget > 0)
            .ok_or_else(|| {
                RustoraError::invalid_argument("invalid replica name")
                    .with_detail("replicaName", "generated name exceeds 253 characters")
            })?;
        let truncated_head = truncate_dns_subdomain(head, max_head)?;
        assembled = format!("{truncated_head}.{last_with_suffix}");
    }
    if assembled.len() > MAX_DNS_SUBDOMAIN_LEN {
        return Err(RustoraError::invalid_argument("invalid replica name")
            .with_detail("replicaName", "generated name exceeds 253 characters"));
    }
    validate_dns_subdomain(&assembled, "replicaName")?;
    Ok(assembled)
}

fn truncate_dns_label(label: &str, max_len: usize) -> Result<String> {
    if max_len == 0 {
        return Err(RustoraError::invalid_argument("invalid replica name")
            .with_detail("replicaName", "cannot truncate DNS label to empty"));
    }
    let end = label.len().min(max_len);
    let slice = label.get(..end).ok_or_else(|| {
        RustoraError::invalid_argument("invalid replica name").with_detail(
            "replicaName",
            "DNS label truncation is not on a valid boundary",
        )
    })?;
    let trimmed = slice.trim_end_matches('-');
    if trimmed.is_empty() {
        return Err(RustoraError::invalid_argument("invalid replica name")
            .with_detail("replicaName", "truncated DNS label is empty"));
    }
    validate_dns_label(trimmed, "replicaName")?;
    Ok(trimmed.to_owned())
}

fn truncate_dns_subdomain(value: &str, max_len: usize) -> Result<String> {
    if max_len == 0 {
        return Err(RustoraError::invalid_argument("invalid replica name")
            .with_detail("replicaName", "cannot truncate DNS subdomain to empty"));
    }
    if value.len() <= max_len {
        validate_dns_subdomain(value, "replicaName")?;
        return Ok(value.to_owned());
    }
    let mut end = max_len;
    while end > 0 {
        if let Some(slice) = value.get(..end) {
            let trimmed = slice.trim_end_matches(['-', '.']);
            if !trimmed.is_empty() && validate_dns_subdomain(trimmed, "replicaName").is_ok() {
                return Ok(trimmed.to_owned());
            }
        }
        end -= 1;
    }
    Err(RustoraError::invalid_argument("invalid replica name")
        .with_detail("replicaName", "unable to truncate DNS subdomain"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{ContainerSpec, RestartPolicy};
    use crate::resource::ObjectMeta;

    fn sample_spec() -> ReplicaSetSpec {
        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), "web".to_owned());
        ReplicaSetSpec {
            replicas: 2,
            selector: LabelSelector {
                match_labels: labels.clone(),
            },
            template: WorkloadTemplate {
                metadata: WorkloadTemplateMeta {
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
        }
    }

    #[test]
    fn valid_replicaset_spec_is_accepted() -> Result<()> {
        sample_spec().validate()?;
        let type_meta = replicaset_type_meta();
        assert_eq!(type_meta.kind, REPLICASET_KIND);
        assert_eq!(type_meta.api_version, REPLICASET_API_VERSION);
        crate::resource::validate_finalizers(&[REPLICASET_FINALIZER.to_owned()])?;
        Ok(())
    }

    #[test]
    fn empty_selector_is_rejected() {
        let mut spec = sample_spec();
        spec.selector.match_labels.clear();
        assert!(spec.validate().is_err());
    }

    #[test]
    fn template_missing_selector_labels_is_rejected() {
        let mut spec = sample_spec();
        spec.template.metadata.labels.clear();
        assert!(spec.validate().is_err());
    }

    #[test]
    fn replicas_above_limit_are_rejected() {
        let mut spec = sample_spec();
        spec.replicas = MAX_REPLICAS + 1;
        assert!(spec.validate().is_err());
    }

    #[test]
    fn selector_match_and_mismatch() {
        let spec = sample_spec();
        assert!(selector_matches(
            &spec.selector,
            &spec.template.metadata.labels
        ));
        let mut other = spec.template.metadata.labels.clone();
        other.insert("app".to_owned(), "other".to_owned());
        assert!(!selector_matches(&spec.selector, &other));
    }

    #[test]
    fn replica_name_is_deterministic_and_unique_per_ordinal() -> Result<()> {
        let uid = Uuid::from_u128(0x550e_8400_e29b_41d4_a716_4466_5544_0000);
        let first = replica_name("web", uid, 0)?;
        let again = replica_name("web", uid, 0)?;
        let second = replica_name("web", uid, 1)?;
        assert_eq!(first, again);
        assert_ne!(first, second);
        validate_dns_subdomain(&first, "replicaName")?;
        validate_dns_subdomain(&second, "replicaName")?;
        assert!(first.len() <= MAX_DNS_SUBDOMAIN_LEN);
        assert!(second.len() <= MAX_DNS_SUBDOMAIN_LEN);

        let long_name = "a".repeat(63);
        let truncated = replica_name(&long_name, uid, 0)?;
        validate_dns_subdomain(&truncated, "replicaName")?;
        assert!(truncated.len() <= MAX_DNS_SUBDOMAIN_LEN);
        Ok(())
    }

    #[test]
    fn status_observed_generation_cannot_exceed_generation() {
        let status = ReplicaSetStatus {
            observed_generation: 3,
            replicas: 1,
            ready_replicas: 1,
            available_replicas: 1,
            conditions: Vec::new(),
        };
        assert!(status.validate_against_generation(2).is_err());
        assert!(status.validate_against_generation(3).is_ok());
    }

    #[test]
    fn create_rejects_client_status() -> Result<()> {
        let metadata = ObjectMeta::new("web", Some("prod".to_owned()))?;
        let request = ReplicaSetCreateRequest {
            api_version: REPLICASET_API_VERSION.to_owned(),
            kind: REPLICASET_KIND.to_owned(),
            metadata,
            spec: sample_spec(),
            status: Some(ReplicaSetStatus::default()),
        };
        assert!(validate_replicaset_create(&request).is_err());
        Ok(())
    }
}
