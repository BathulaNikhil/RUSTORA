//! Shared namespaced catalog envelope validators for later Phase 3 kinds.

use crate::catalog::{
    catalog_by_kind, validate_catalog_api_version, validate_resource_version_input,
};
use crate::error::{Result, RustoraError};
use crate::resource::{
    ObjectMeta, TypeMeta, reject_client_deletion_timestamp, validate_dns_label,
    validate_dns_subdomain,
};

/// Builds catalog `TypeMeta` for a registered kind.
#[must_use]
pub fn catalog_type_meta(kind: &str, fallback_api_version: &str) -> TypeMeta {
    TypeMeta {
        api_version: catalog_by_kind(kind).map_or_else(
            || fallback_api_version.to_owned(),
            crate::catalog::CatalogEntry::api_version,
        ),
        kind: kind.to_owned(),
    }
}

/// Rejects client-supplied status on the main resource path.
pub fn reject_client_status<T>(status: Option<&T>) -> Result<()> {
    if status.is_some() {
        return Err(RustoraError::invalid_argument(
            "status is not writable on the main resource path",
        )
        .with_detail("status", "use the status subresource"));
    }
    Ok(())
}

/// Validates namespaced metadata and rejects client `deletionTimestamp`.
pub fn validate_namespaced_create_metadata(metadata: &ObjectMeta) -> Result<()> {
    validate_namespaced_metadata_common(metadata)?;
    reject_client_deletion_timestamp(metadata.deletion_timestamp)?;
    Ok(())
}

/// Validates namespaced metadata for stored or update paths.
pub fn validate_namespaced_metadata_common(metadata: &ObjectMeta) -> Result<()> {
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

/// Validates kind, `apiVersion`, and namespaced create metadata.
pub fn validate_kind_create(
    api_version: &str,
    kind: &str,
    expected_kind: &str,
    metadata: &ObjectMeta,
) -> Result<()> {
    validate_catalog_api_version(api_version, expected_kind)?;
    if kind != expected_kind {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", expected_kind)
        );
    }
    validate_namespaced_create_metadata(metadata)
}

/// Validates kind, `apiVersion`, namespaced update metadata, and `resourceVersion`.
pub fn validate_kind_update(
    api_version: &str,
    kind: &str,
    expected_kind: &str,
    metadata: &ObjectMeta,
) -> Result<()> {
    validate_catalog_api_version(api_version, expected_kind)?;
    if kind != expected_kind {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", expected_kind)
        );
    }
    validate_namespaced_metadata_common(metadata)?;
    validate_resource_version_input(Some(metadata.resource_version.as_u64()))
}

/// Builds a deterministic `{parent}-{suffix}` name that remains a DNS subdomain.
pub fn child_object_name(parent: &str, suffix: &str) -> Result<String> {
    validate_dns_subdomain(parent, "metadata.name")?;
    let candidate = format!("{parent}-{suffix}");
    if candidate.len() <= 253 && validate_dns_subdomain(&candidate, "childName").is_ok() {
        return Ok(candidate);
    }
    let keep = 253_usize.saturating_sub(suffix.len().saturating_add(1));
    let truncated = parent.get(..keep.min(parent.len())).unwrap_or(parent);
    let truncated = truncated.trim_end_matches(['-', '.']);
    let fallback = format!("{truncated}-{suffix}");
    validate_dns_subdomain(&fallback, "childName")?;
    Ok(fallback)
}
