//! Declarative resource envelope and metadata model (`03-TECHNICAL-SPECIFICATIONS.md` §4.3).

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, RustoraError};

/// Maximum owner references stored on one object (`ADR-035`).
pub const MAX_OWNER_REFERENCES: usize = 16;
/// Maximum finalizers stored on one object (`ADR-035`).
pub const MAX_FINALIZERS: usize = 16;

/// Versioned API group + version pair (e.g., `platform.rustora.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApiVersion {
    pub group: String,
    pub version: String,
}

impl ApiVersion {
    pub fn new(group: impl Into<String>, version: impl Into<String>) -> Result<Self> {
        let group = group.into();
        let version = version.into();
        if !group.is_empty() {
            validate_dns_subdomain(&group, "apiVersion.group")?;
        }
        if version.is_empty()
            || !version
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err(RustoraError::invalid_argument("invalid API version")
                .with_detail("apiVersion.version", "must be lowercase alphanumeric"));
        }
        Ok(Self { group, version })
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            write!(f, "{}", self.version)
        } else {
            write!(f, "{}/{}", self.group, self.version)
        }
    }
}

/// Type discriminator included on every RUSTORA declarative API resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeMeta {
    pub api_version: String,
    pub kind: String,
}

/// Opaque monotonically advancing resource version backed by authoritative etcd `mod_revision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceVersion(pub u64);

impl ResourceVersion {
    pub const UNSET: Self = Self(0);

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Native owner reference (`ADR-035`). Namespace is derived from the dependent object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerReference {
    pub api_version: String,
    pub kind: String,
    pub name: String,
    pub uid: Uuid,
    #[serde(default)]
    pub controller: bool,
    #[serde(default)]
    pub block_owner_deletion: bool,
}

impl OwnerReference {
    /// Validates identifier grammar. Does not authorize writers or check owner existence.
    pub fn validate(&self) -> Result<()> {
        validate_owner_api_version(&self.api_version)?;
        validate_kind(&self.kind, "ownerReferences.kind")?;
        validate_dns_subdomain(&self.name, "ownerReferences.name")?;
        if self.uid.is_nil() {
            return Err(RustoraError::invalid_argument("invalid owner UID")
                .with_detail("ownerReferences.uid", "nil UUID is not allowed"));
        }
        Ok(())
    }
}

/// Dependent or owner object scope used for native ownership checks (`ADR-035`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataScope {
    Namespaced,
    Cluster,
}

impl MetadataScope {
    #[must_use]
    pub const fn from_namespace(namespace: Option<&str>) -> Self {
        if namespace.is_some() {
            Self::Namespaced
        } else {
            Self::Cluster
        }
    }
}

/// Standard metadata attached to every RUSTORA declarative object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObjectMeta {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub uid: Uuid,
    pub resource_version: ResourceVersion,
    pub generation: u64,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finalizers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owner_references: Vec<OwnerReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion_timestamp: Option<Timestamp>,
}

impl ObjectMeta {
    pub fn new(name: impl Into<String>, namespace: Option<String>) -> Result<Self> {
        let name = name.into();
        validate_dns_subdomain(&name, "metadata.name")?;
        if let Some(ref ns) = namespace {
            validate_dns_label(ns, "metadata.namespace")?;
        }
        Ok(Self {
            name,
            namespace,
            uid: Uuid::new_v4(),
            resource_version: ResourceVersion::UNSET,
            generation: 1,
            created_at: Timestamp::now(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            finalizers: Vec::new(),
            owner_references: Vec::new(),
            deletion_timestamp: None,
        })
    }

    /// Write-path validation for catalog metadata. Deserialize remains lenient for legacy objects.
    pub fn validate_write(&self) -> Result<()> {
        validate_generation(self.generation)?;
        validate_finalizers(&self.finalizers)?;
        validate_owner_references(&self.owner_references)?;
        Ok(())
    }
}

/// Standard three-valued condition status used across controllers and health reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConditionStatus {
    True,
    False,
    Unknown,
}

/// Observable status condition attached to reconciled resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    pub r#type: String,
    pub status: ConditionStatus,
    pub observed_generation: u64,
    pub last_transition_time: Timestamp,
    pub reason: String,
    pub message: String,
}

/// Maximum conditions stored on one catalog status object.
pub const MAX_CATALOG_CONDITIONS: usize = 16;
/// Maximum catalog condition type length.
pub const MAX_CONDITION_TYPE_LEN: usize = 64;
/// Maximum catalog condition reason length.
pub const MAX_CONDITION_REASON_LEN: usize = 128;
/// Maximum catalog condition message length.
pub const MAX_CONDITION_MESSAGE_LEN: usize = 256;

/// Validates catalog condition count and bounded reason/message fields.
pub fn validate_catalog_conditions(conditions: &[Condition], field: &str) -> Result<()> {
    if conditions.len() > MAX_CATALOG_CONDITIONS {
        return Err(
            RustoraError::invalid_argument("too many conditions").with_detail(
                field,
                format!("must contain at most {MAX_CATALOG_CONDITIONS} conditions"),
            ),
        );
    }
    for condition in conditions {
        if condition.r#type.trim().is_empty()
            || condition.r#type.len() > MAX_CONDITION_TYPE_LEN
            || condition.r#type.chars().any(char::is_control)
        {
            return Err(RustoraError::invalid_argument("invalid condition type")
                .with_detail(field, "condition type must be 1..=64 printable bytes"));
        }
        if condition.reason.len() > MAX_CONDITION_REASON_LEN
            || condition.reason.chars().any(char::is_control)
        {
            return Err(RustoraError::invalid_argument("invalid condition reason")
                .with_detail(field, "condition reason must be <= 128 printable bytes"));
        }
        if condition.message.len() > MAX_CONDITION_MESSAGE_LEN
            || condition.message.chars().any(char::is_control)
        {
            return Err(
                RustoraError::invalid_argument("invalid condition message").with_detail(
                    field,
                    "condition message must be <= 256 printable bytes and must not contain secrets",
                ),
            );
        }
        if condition.message.to_ascii_lowercase().contains("secret")
            && condition.message.contains('=')
        {
            return Err(RustoraError::invalid_argument("invalid condition message")
                .with_detail(field, "condition messages must not include secret values"));
        }
    }
    Ok(())
}

/// Canonical declarative object envelope (`apiVersion`, `kind`, `metadata`, `spec`, `status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectEnvelope<Spec, Status = ()> {
    #[serde(flatten)]
    pub type_meta: TypeMeta,
    pub metadata: ObjectMeta,
    pub spec: Spec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
}

/// Validates an RFC 1123 DNS label (1..=63 chars, lowercase alphanumeric or '-',
/// starting and ending with an alphanumeric character).
pub fn validate_dns_label(value: &str, field: &str) -> Result<()> {
    if value.is_empty() || value.len() > 63 {
        return Err(RustoraError::invalid_argument("invalid DNS label")
            .with_detail(field, "length must be between 1 and 63 characters"));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(RustoraError::invalid_argument("invalid DNS label")
            .with_detail(field, "must start with a lowercase alphanumeric character"));
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(RustoraError::invalid_argument("invalid DNS label")
            .with_detail(field, "must end with a lowercase alphanumeric character"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(
            RustoraError::invalid_argument("invalid DNS label").with_detail(
                field,
                "may only contain lowercase alphanumeric characters and '-'",
            ),
        );
    }
    Ok(())
}

/// Validates an RFC 1123 DNS subdomain (1..=253 chars, dot-separated DNS labels).
pub fn validate_dns_subdomain(value: &str, field: &str) -> Result<()> {
    if value.is_empty() || value.len() > 253 {
        return Err(RustoraError::invalid_argument("invalid DNS subdomain")
            .with_detail(field, "length must be between 1 and 253 characters"));
    }
    for segment in value.split('.') {
        validate_dns_label(segment, field)?;
    }
    Ok(())
}

fn validate_kind(kind: &str, field: &str) -> Result<()> {
    let mut chars = kind.chars();
    let Some(first) = chars.next() else {
        return Err(RustoraError::invalid_argument("invalid kind")
            .with_detail(field, "must be 1 to 63 characters"));
    };
    if kind.len() > 63 || !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric())
    {
        return Err(RustoraError::invalid_argument("invalid kind")
            .with_detail(field, "must match ^[A-Za-z][A-Za-z0-9]{0,62}$"));
    }
    Ok(())
}

fn validate_owner_api_version(api_version: &str) -> Result<()> {
    let Some((group, version)) = api_version.split_once('/') else {
        return Err(
            RustoraError::invalid_argument("invalid owner API version").with_detail(
                "ownerReferences.apiVersion",
                "must be '{group}/{version}' with a non-empty group",
            ),
        );
    };
    if group.is_empty() || version.contains('/') {
        return Err(
            RustoraError::invalid_argument("invalid owner API version").with_detail(
                "ownerReferences.apiVersion",
                "must contain exactly one '/' and a non-empty group",
            ),
        );
    }
    ApiVersion::new(group, version).map(|_| ())
}

/// Validates a candidate owner-reference list. Does not authorize the writer.
pub fn validate_owner_references(refs: &[OwnerReference]) -> Result<()> {
    if refs.len() > MAX_OWNER_REFERENCES {
        return Err(
            RustoraError::invalid_argument("too many owner references").with_detail(
                "metadata.ownerReferences",
                format!("must contain at most {MAX_OWNER_REFERENCES} entries"),
            ),
        );
    }

    let mut seen_uids = HashSet::with_capacity(refs.len());
    let mut seen_identities = HashSet::with_capacity(refs.len());
    let mut controllers = 0_usize;
    for owner in refs {
        owner.validate()?;
        if !seen_uids.insert(owner.uid) {
            return Err(
                RustoraError::invalid_argument("duplicate owner reference").with_detail(
                    "metadata.ownerReferences",
                    format!("duplicate uid '{}'", owner.uid),
                ),
            );
        }
        let identity = (
            owner.api_version.as_str(),
            owner.kind.as_str(),
            owner.name.as_str(),
        );
        if !seen_identities.insert(identity) {
            return Err(
                RustoraError::invalid_argument("duplicate owner reference").with_detail(
                    "metadata.ownerReferences",
                    format!(
                        "duplicate identity '{}/{}/{}'",
                        owner.api_version, owner.kind, owner.name
                    ),
                ),
            );
        }
        if owner.controller {
            controllers = controllers.saturating_add(1);
        }
    }
    if controllers > 1 {
        return Err(
            RustoraError::invalid_argument("multiple controller owners").with_detail(
                "metadata.ownerReferences",
                "at most one controller owner is allowed",
            ),
        );
    }
    Ok(())
}

/// Phase 3 native ownership is same-scope only. Cross-scope ownership is rejected.
pub fn validate_owner_scope(dependent: MetadataScope, owner: MetadataScope) -> Result<()> {
    if dependent != owner {
        return Err(
            RustoraError::invalid_argument("invalid owner scope").with_detail(
                "metadata.ownerReferences",
                "namespaced and cluster-scoped objects cannot own each other",
            ),
        );
    }
    Ok(())
}

/// Owner references have no namespace field. A supplied owner namespace must match the dependent.
pub fn validate_owner_namespace(
    dependent_namespace: Option<&str>,
    owner_namespace: Option<&str>,
) -> Result<()> {
    if dependent_namespace != owner_namespace {
        return Err(
            RustoraError::invalid_argument("cross-namespace owner reference").with_detail(
                "metadata.ownerReferences",
                "owner namespace must match the dependent namespace",
            ),
        );
    }
    Ok(())
}

/// After deletion begins, owner references are immutable. UID swaps for an existing identity are rejected.
pub fn validate_owner_reference_update(
    previous: &[OwnerReference],
    next: &[OwnerReference],
    deletion_started: bool,
) -> Result<()> {
    validate_owner_references(next)?;
    if deletion_started && previous != next {
        return Err(RustoraError::invalid_argument(
            "owner references are immutable during deletion",
        )
        .with_detail(
            "metadata.ownerReferences",
            "cannot change owner references after deletionTimestamp is set",
        ));
    }
    for old in previous {
        if let Some(updated) = next.iter().find(|candidate| {
            candidate.api_version == old.api_version
                && candidate.kind == old.kind
                && candidate.name == old.name
        }) && updated.uid != old.uid
        {
            return Err(
                RustoraError::invalid_argument("owner UID is immutable").with_detail(
                    "metadata.ownerReferences",
                    format!(
                        "uid for '{}/{}/{}' cannot change",
                        old.api_version, old.kind, old.name
                    ),
                ),
            );
        }
    }
    Ok(())
}

/// Write-path finalizer validation. Deserialize of legacy lists remains lenient.
pub fn validate_finalizers(finalizers: &[String]) -> Result<()> {
    if finalizers.len() > MAX_FINALIZERS {
        return Err(
            RustoraError::invalid_argument("too many finalizers").with_detail(
                "metadata.finalizers",
                format!("must contain at most {MAX_FINALIZERS} entries"),
            ),
        );
    }
    let mut seen = HashSet::with_capacity(finalizers.len());
    for finalizer in finalizers {
        if finalizer.is_empty() {
            return Err(RustoraError::invalid_argument("invalid finalizer")
                .with_detail("metadata.finalizers", "finalizer must not be empty"));
        }
        validate_dns_subdomain(finalizer, "metadata.finalizers")?;
        if !seen.insert(finalizer.as_str()) {
            return Err(
                RustoraError::invalid_argument("duplicate finalizer").with_detail(
                    "metadata.finalizers",
                    format!("duplicate finalizer '{finalizer}'"),
                ),
            );
        }
    }
    Ok(())
}

/// After deletion starts, finalizers may be removed but not added.
pub fn validate_finalizer_update(
    previous: &[String],
    next: &[String],
    deletion_started: bool,
) -> Result<()> {
    validate_finalizers(next)?;
    if deletion_started {
        for finalizer in next {
            if !previous.iter().any(|existing| existing == finalizer) {
                return Err(RustoraError::invalid_argument(
                    "cannot add finalizers during deletion",
                )
                .with_detail(
                    "metadata.finalizers",
                    format!("finalizer '{finalizer}' was not present before deletion"),
                ));
            }
        }
    }
    Ok(())
}

/// Clients cannot assign `deletionTimestamp`. The delete path owns this field.
pub fn reject_client_deletion_timestamp(value: Option<Timestamp>) -> Result<()> {
    if value.is_some() {
        return Err(
            RustoraError::invalid_argument("deletionTimestamp is not client-writable").with_detail(
                "metadata.deletionTimestamp",
                "clients cannot set or clear deletionTimestamp",
            ),
        );
    }
    Ok(())
}

/// Once assigned, `deletionTimestamp` cannot change or be cleared.
pub fn validate_deletion_timestamp_transition(
    stored: Option<Timestamp>,
    incoming: Option<Timestamp>,
) -> Result<()> {
    match (stored, incoming) {
        (None, None) => Ok(()),
        (Some(previous), Some(next)) if previous == next => Ok(()),
        (Some(_), _) => Err(
            RustoraError::invalid_argument("deletionTimestamp is immutable").with_detail(
                "metadata.deletionTimestamp",
                "deletionTimestamp cannot be changed or cleared",
            ),
        ),
        (None, Some(_)) => Err(RustoraError::invalid_argument(
            "deletionTimestamp is not client-writable",
        )
        .with_detail(
            "metadata.deletionTimestamp",
            "clients cannot set deletionTimestamp",
        )),
    }
}

/// Constructed objects must use generation >= 1.
pub fn validate_generation(generation: u64) -> Result<()> {
    if generation == 0 {
        return Err(RustoraError::invalid_argument("invalid generation")
            .with_detail("metadata.generation", "must be greater than or equal to 1"));
    }
    Ok(())
}

/// Computes the next generation. This helper does not inspect historical spec bytes.
pub fn next_generation(current: u64, spec_changed: bool) -> Result<u64> {
    validate_generation(current)?;
    if spec_changed {
        current.checked_add(1).ok_or_else(|| {
            RustoraError::invalid_argument("generation overflow")
                .with_detail("metadata.generation", "generation cannot exceed u64::MAX")
        })
    } else {
        Ok(current)
    }
}

/// `observedGeneration` may be 0 or stale, but must not exceed the object generation.
pub fn validate_observed_generation(observed: u64, generation: u64) -> Result<()> {
    validate_generation(generation)?;
    if observed > generation {
        return Err(
            RustoraError::invalid_argument("invalid observedGeneration").with_detail(
                "observedGeneration",
                "must be less than or equal to metadata.generation",
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_owner(name: &str, controller: bool) -> OwnerReference {
        OwnerReference {
            api_version: "apps.rustora.io/v1alpha1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            name: name.to_owned(),
            uid: Uuid::new_v4(),
            controller,
            block_owner_deletion: false,
        }
    }

    #[test]
    fn valid_dns_names_succeed() {
        assert!(validate_dns_label("default", "namespace").is_ok());
        assert!(validate_dns_label("prod-us-east-1", "namespace").is_ok());
        assert!(validate_dns_subdomain("platform.rustora.io", "group").is_ok());
    }

    #[test]
    fn invalid_dns_names_are_rejected() {
        assert!(validate_dns_label("", "namespace").is_err());
        assert!(validate_dns_label("-bad", "namespace").is_err());
        assert!(validate_dns_label("bad-", "namespace").is_err());
        assert!(validate_dns_label("UPPER", "namespace").is_err());
        assert!(validate_dns_subdomain("bad..name", "name").is_err());
    }

    #[test]
    fn object_envelope_round_trips_json() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let meta = ObjectMeta::new("cluster-alpha", Some("prod".to_owned()))?;
        let env = ObjectEnvelope {
            type_meta: TypeMeta {
                api_version: ApiVersion::new("platform.rustora.io", "v1alpha1")?.to_string(),
                kind: "ClusterProfile".to_owned(),
            },
            metadata: meta,
            spec: serde_json::json!({"region": "on-prem"}),
            status: None::<serde_json::Value>,
        };

        let encoded = serde_json::to_string(&env)?;
        let decoded: ObjectEnvelope<serde_json::Value, serde_json::Value> =
            serde_json::from_str(&encoded)?;
        assert_eq!(
            decoded.type_meta.api_version,
            "platform.rustora.io/v1alpha1"
        );
        assert_eq!(decoded.metadata.name, "cluster-alpha");
        assert_eq!(decoded.metadata.namespace.as_deref(), Some("prod"));
        assert_eq!(
            decoded.metadata.owner_references,
            Vec::<OwnerReference>::new()
        );
        assert!(decoded.metadata.deletion_timestamp.is_none());
        Ok(())
    }

    #[test]
    fn object_meta_new_defaults_lifecycle_fields() -> Result<()> {
        let meta = ObjectMeta::new("web", Some("prod".to_owned()))?;
        assert_eq!(meta.generation, 1);
        assert_eq!(meta.finalizers, Vec::<String>::new());
        assert_eq!(meta.owner_references, Vec::<OwnerReference>::new());
        assert!(meta.deletion_timestamp.is_none());
        Ok(())
    }

    #[test]
    fn owner_reference_validation_table() {
        let valid = sample_owner("web", true);
        assert!(valid.validate().is_ok());
        assert!(validate_owner_references(&[]).is_ok());
        assert!(validate_owner_references(std::slice::from_ref(&valid)).is_ok());
        assert!(validate_owner_references(&[sample_owner("web", false)]).is_ok());
        assert!(
            validate_owner_references(&[sample_owner("web", true), sample_owner("api", false)])
                .is_ok()
        );

        let mut empty_kind = valid.clone();
        empty_kind.kind.clear();
        assert!(empty_kind.validate().is_err());

        let mut empty_api_version = valid.clone();
        empty_api_version.api_version = String::new();
        assert!(empty_api_version.validate().is_err());

        let mut empty_name = valid.clone();
        empty_name.name = String::new();
        assert!(empty_name.validate().is_err());

        let mut bad_version = valid.clone();
        bad_version.api_version = "v1alpha1".to_owned();
        assert!(bad_version.validate().is_err());

        let mut bad_kind = valid.clone();
        bad_kind.kind = "Replica-Set".to_owned();
        assert!(bad_kind.validate().is_err());

        let mut bad_name = valid.clone();
        bad_name.name = "Bad_Name".to_owned();
        assert!(bad_name.validate().is_err());

        let mut nil_uid = valid.clone();
        nil_uid.uid = Uuid::nil();
        assert!(nil_uid.validate().is_err());

        let duplicate_uid = OwnerReference {
            uid: valid.uid,
            name: "other".to_owned(),
            controller: false,
            ..valid.clone()
        };
        assert!(validate_owner_references(&[valid.clone(), duplicate_uid]).is_err());

        let duplicate_identity = OwnerReference {
            uid: Uuid::new_v4(),
            controller: false,
            ..valid.clone()
        };
        assert!(validate_owner_references(&[valid.clone(), duplicate_identity]).is_err());

        assert!(
            validate_owner_references(&[sample_owner("web", true), sample_owner("api", true)])
                .is_err()
        );

        let max_ok: Vec<_> = (0..MAX_OWNER_REFERENCES)
            .map(|i| sample_owner(&format!("owner-{i}"), false))
            .collect();
        assert!(validate_owner_references(&max_ok).is_ok());
        let mut too_many = max_ok;
        too_many.push(sample_owner("owner-extra", false));
        assert!(validate_owner_references(&too_many).is_err());
    }

    #[test]
    fn owner_scope_and_namespace_combinations() {
        assert!(validate_owner_scope(MetadataScope::Namespaced, MetadataScope::Namespaced).is_ok());
        assert!(validate_owner_scope(MetadataScope::Cluster, MetadataScope::Cluster).is_ok());
        assert!(validate_owner_scope(MetadataScope::Namespaced, MetadataScope::Cluster).is_err());
        assert!(validate_owner_scope(MetadataScope::Cluster, MetadataScope::Namespaced).is_err());
        assert!(validate_owner_namespace(Some("prod"), Some("prod")).is_ok());
        assert!(validate_owner_namespace(None, None).is_ok());
        assert!(validate_owner_namespace(Some("prod"), Some("dev")).is_err());
        assert!(validate_owner_namespace(Some("prod"), None).is_err());
        assert_eq!(
            MetadataScope::from_namespace(Some("prod")),
            MetadataScope::Namespaced
        );
        assert_eq!(MetadataScope::from_namespace(None), MetadataScope::Cluster);
    }

    #[test]
    fn owner_reference_update_rules() {
        let original = sample_owner("web", true);
        let mut swapped = original.clone();
        swapped.uid = Uuid::new_v4();
        assert!(
            validate_owner_reference_update(
                std::slice::from_ref(&original),
                std::slice::from_ref(&swapped),
                false
            )
            .is_err()
        );
        assert!(
            validate_owner_reference_update(
                std::slice::from_ref(&original),
                std::slice::from_ref(&original),
                true
            )
            .is_ok()
        );
        assert!(
            validate_owner_reference_update(
                std::slice::from_ref(&original),
                &[original.clone(), sample_owner("api", false)],
                true
            )
            .is_err()
        );
    }

    #[test]
    fn finalizer_validation_table() {
        assert!(validate_finalizers(&[]).is_ok());
        assert!(validate_finalizers(&["foreground.workloads.rustora.io".to_owned()]).is_ok());
        assert!(validate_finalizers(&[String::new()]).is_err());
        assert!(validate_finalizers(&["INVALID".to_owned()]).is_err());
        assert!(
            validate_finalizers(&[
                "foreground.workloads.rustora.io".to_owned(),
                "foreground.workloads.rustora.io".to_owned()
            ])
            .is_err()
        );

        let label = "a".repeat(63);
        let max_len = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(max_len.len(), 253);
        assert!(validate_finalizers(std::slice::from_ref(&max_len)).is_ok());
        let too_long = format!("{label}.{label}.{label}.{}", "b".repeat(62));
        assert_eq!(too_long.len(), 254);
        assert!(validate_finalizers(&[too_long]).is_err());

        let max_ok: Vec<_> = (0..MAX_FINALIZERS)
            .map(|i| format!("finalizer-{i}.rustora.io"))
            .collect();
        assert!(validate_finalizers(&max_ok).is_ok());
        let mut too_many = max_ok;
        too_many.push("finalizer-extra.rustora.io".to_owned());
        assert!(validate_finalizers(&too_many).is_err());
    }

    #[test]
    fn finalizer_update_allows_removing_legacy_invalid_entries() {
        let previous = vec!["LEGACY_INVALID".to_owned()];
        assert!(validate_finalizers(&previous).is_err());
        assert!(validate_finalizer_update(&previous, &[], true).is_ok());
        assert!(
            validate_finalizer_update(
                &["foreground.workloads.rustora.io".to_owned()],
                &[
                    "foreground.workloads.rustora.io".to_owned(),
                    "extra.workloads.rustora.io".to_owned()
                ],
                true
            )
            .is_err()
        );
    }

    #[test]
    fn deletion_timestamp_serde_and_immutability()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut meta = ObjectMeta::new("web", Some("prod".to_owned()))?;
        assert!(meta.deletion_timestamp.is_none());
        let encoded = serde_json::to_value(&meta)?;
        assert!(encoded.get("deletionTimestamp").is_none());

        let ts = Timestamp::now();
        meta.deletion_timestamp = Some(ts);
        let round_trip: ObjectMeta = serde_json::from_value(serde_json::to_value(&meta)?)?;
        assert_eq!(round_trip.deletion_timestamp, Some(ts));

        assert!(reject_client_deletion_timestamp(None).is_ok());
        assert!(reject_client_deletion_timestamp(Some(ts)).is_err());
        assert!(validate_deletion_timestamp_transition(None, None).is_ok());
        assert!(validate_deletion_timestamp_transition(Some(ts), Some(ts)).is_ok());
        assert!(validate_deletion_timestamp_transition(Some(ts), None).is_err());
        assert!(validate_deletion_timestamp_transition(None, Some(ts)).is_err());
        Ok(())
    }

    #[test]
    fn malformed_deletion_timestamp_is_rejected() -> Result<()> {
        let meta = ObjectMeta::new("web", Some("prod".to_owned()))?;
        let mut value = serde_json::to_value(&meta).map_err(|err| {
            RustoraError::invalid_argument(format!("failed to encode fixture: {err}"))
        })?;
        value["deletionTimestamp"] = serde_json::Value::String("not-a-timestamp".to_owned());
        assert!(serde_json::from_value::<ObjectMeta>(value).is_err());
        Ok(())
    }

    #[test]
    fn legacy_object_meta_without_new_fields_deserializes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let legacy = serde_json::json!({
            "name": "legacy",
            "namespace": "prod",
            "uid": "550e8400-e29b-41d4-a716-446655440000",
            "resourceVersion": 7,
            "generation": 1,
            "createdAt": "2026-12-22T00:00:00Z",
            "finalizers": ["LEGACY_INVALID"]
        });
        let decoded: ObjectMeta = serde_json::from_value(legacy)?;
        assert_eq!(decoded.owner_references, Vec::<OwnerReference>::new());
        assert!(decoded.deletion_timestamp.is_none());
        assert_eq!(decoded.finalizers, vec!["LEGACY_INVALID".to_owned()]);
        assert!(decoded.validate_write().is_err());
        Ok(())
    }

    #[test]
    fn generation_and_observed_generation_table() {
        assert!(validate_generation(1).is_ok());
        assert!(validate_generation(0).is_err());
        assert_eq!(next_generation(1, true).ok(), Some(2));
        assert_eq!(next_generation(1, false).ok(), Some(1));
        assert!(next_generation(u64::MAX, true).is_err());
        assert_eq!(next_generation(u64::MAX, false).ok(), Some(u64::MAX));

        assert!(validate_observed_generation(0, 1).is_ok());
        assert!(validate_observed_generation(1, 1).is_ok());
        assert!(validate_observed_generation(1, 2).is_ok());
        assert!(validate_observed_generation(3, 2).is_err());
    }

    #[test]
    fn owner_reference_serde_and_identifier_table()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let owner = sample_owner("web", true);
        let encoded = serde_json::to_value(&owner)?;
        assert!(encoded.get("apiVersion").is_some());
        assert!(encoded.get("blockOwnerDeletion").is_some());
        assert!(encoded.get("api_version").is_none());

        let missing_flags = serde_json::json!({
            "apiVersion": "apps.rustora.io/v1alpha1",
            "kind": "ReplicaSet",
            "name": "web",
            "uid": "550e8400-e29b-41d4-a716-446655440000"
        });
        let decoded: OwnerReference = serde_json::from_value(missing_flags)?;
        assert!(!decoded.controller);
        assert!(!decoded.block_owner_deletion);
        assert!(decoded.validate().is_ok());

        let malformed_uid = serde_json::json!({
            "apiVersion": "apps.rustora.io/v1alpha1",
            "kind": "ReplicaSet",
            "name": "web",
            "uid": "not-a-uuid"
        });
        assert!(serde_json::from_value::<OwnerReference>(malformed_uid).is_err());

        let identifier_cases = [
            ("", "ReplicaSet", "web", false),
            ("apps.rustora.io/v1alpha1", "", "web", false),
            ("apps.rustora.io/v1alpha1", "ReplicaSet", "", false),
            ("apps.rustora.io/v1alpha1", "ReplicaSet", "web", true),
        ];
        for (api_version, kind, name, expect_ok) in identifier_cases {
            let candidate = OwnerReference {
                api_version: api_version.to_owned(),
                kind: kind.to_owned(),
                name: name.to_owned(),
                uid: owner.uid,
                controller: false,
                block_owner_deletion: false,
            };
            assert_eq!(candidate.validate().is_ok(), expect_ok);
        }
        Ok(())
    }

    #[test]
    fn generation_update_class_table() {
        // Core cannot inspect historical object bytes. Callers classify the update
        // and pass `spec_changed`. Status, labels, annotations, and resourceVersion
        // updates are represented here as `spec_changed = false`.
        let cases = [
            ("initial", 1_u64, false, Some(1_u64)),
            ("spec_changed", 1, true, Some(2)),
            ("spec_unchanged", 1, false, Some(1)),
            ("status_only", 3, false, Some(3)),
            ("labels_annotations_only", 4, false, Some(4)),
            ("resource_version_only", 5, false, Some(5)),
            ("overflow", u64::MAX, true, None),
            ("max_without_spec_change", u64::MAX, false, Some(u64::MAX)),
        ];
        for (name, current, spec_changed, expected) in cases {
            assert_eq!(
                next_generation(current, spec_changed).ok(),
                expected,
                "{name}"
            );
        }
        assert_eq!(
            ObjectMeta::new("web", Some("prod".to_owned()))
                .ok()
                .map(|meta| meta.generation),
            Some(1)
        );
    }
}
