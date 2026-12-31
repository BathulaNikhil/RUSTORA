//! Native `ConfigMap` contracts (`ADR-032`, OD-P3-09).
//!
//! `ConfigMap` objects are non-secret configuration. Live container mounts are not claimed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::catalog_contract::{
    catalog_type_meta, reject_client_status, validate_kind_create, validate_kind_update,
    validate_namespaced_metadata_common,
};
use crate::error::{Result, RustoraError};
use crate::resource::{
    ObjectEnvelope, ObjectMeta, TypeMeta, validate_dns_subdomain, validate_observed_generation,
};

/// Native `ConfigMap` kind.
pub const CONFIGMAP_KIND: &str = "ConfigMap";
/// Native `apiVersion` for `ConfigMap`.
pub const CONFIGMAP_API_VERSION: &str = "config.rustora.io/v1alpha1";
/// Maximum `ConfigMap` payload size in bytes.
pub const MAX_CONFIGMAP_BYTES: usize = 1_048_576;
/// Maximum `ConfigMap` keys.
pub const MAX_CONFIGMAP_KEYS: usize = 256;

/// Same-namespace `ConfigMap` key reference used by Workload containers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigMapKeyRef {
    pub name: String,
    pub key: String,
}

impl ConfigMapKeyRef {
    /// Validates the referenced `ConfigMap` name and key.
    pub fn validate(&self) -> Result<()> {
        validate_dns_subdomain(&self.name, "configMapKeyRef.name")?;
        validate_configmap_key(&self.key, "configMapKeyRef.key")
    }
}

/// Desired `ConfigMap` specification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigMapSpec {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub binary_data: BTreeMap<String, String>,
    #[serde(default)]
    pub immutable: bool,
}

impl ConfigMapSpec {
    /// Validates keys, uniqueness, and total size.
    pub fn validate(&self) -> Result<()> {
        if self.data.len().saturating_add(self.binary_data.len()) > MAX_CONFIGMAP_KEYS {
            return Err(
                RustoraError::invalid_argument("invalid ConfigMap").with_detail(
                    "spec",
                    format!("must contain at most {MAX_CONFIGMAP_KEYS} keys"),
                ),
            );
        }
        let mut size = 0_usize;
        for (key, value) in &self.data {
            validate_configmap_key(key, "spec.data")?;
            if self.binary_data.contains_key(key) {
                return Err(
                    RustoraError::invalid_argument("duplicate ConfigMap key").with_detail(
                        "spec.data",
                        format!("key '{key}' also exists in binaryData"),
                    ),
                );
            }
            size = size.saturating_add(key.len()).saturating_add(value.len());
        }
        for (key, value) in &self.binary_data {
            validate_configmap_key(key, "spec.binaryData")?;
            size = size.saturating_add(key.len()).saturating_add(value.len());
        }
        if size > MAX_CONFIGMAP_BYTES {
            return Err(
                RustoraError::invalid_argument("ConfigMap exceeds size limit")
                    .with_detail("spec", format!("must be <= {MAX_CONFIGMAP_BYTES} bytes")),
            );
        }
        Ok(())
    }

    /// Returns true when `key` exists in data or binaryData.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.data.contains_key(key) || self.binary_data.contains_key(key)
    }
}

/// Observed `ConfigMap` status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigMapStatus {
    pub observed_generation: u64,
}

impl ConfigMapStatus {
    /// Rejects `observedGeneration` values above the parent generation.
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)
    }
}

/// Typed native `ConfigMap` envelope.
pub type ConfigMap = ObjectEnvelope<ConfigMapSpec, ConfigMapStatus>;

/// Create contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigMapCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: ConfigMapSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ConfigMapStatus>,
}

/// Update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigMapUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: ConfigMapSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ConfigMapStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigMapStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: ConfigMapStatus,
}

/// Builds default `ConfigMap` type metadata.
#[must_use]
pub fn configmap_type_meta() -> TypeMeta {
    catalog_type_meta(CONFIGMAP_KIND, CONFIGMAP_API_VERSION)
}

/// Validates a `ConfigMap` key.
pub fn validate_configmap_key(key: &str, field: &str) -> Result<()> {
    if key.is_empty() || key.len() > 253 {
        return Err(RustoraError::invalid_argument("invalid ConfigMap key")
            .with_detail(field, "keys must be 1..=253 characters"));
    }
    if !key
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(
            RustoraError::invalid_argument("invalid ConfigMap key").with_detail(
                field,
                "keys may contain only alphanumeric characters, '-', '_', and '.'",
            ),
        );
    }
    Ok(())
}

/// Validates a `ConfigMap` create contract.
pub fn validate_configmap_create(request: &ConfigMapCreateRequest) -> Result<()> {
    validate_kind_create(
        &request.api_version,
        &request.kind,
        CONFIGMAP_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `ConfigMap` update contract.
pub fn validate_configmap_update(request: &ConfigMapUpdateRequest) -> Result<()> {
    validate_kind_update(
        &request.api_version,
        &request.kind,
        CONFIGMAP_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `ConfigMap` status-subresource update.
pub fn validate_configmap_status_update(request: &ConfigMapStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)
}

/// Validates a stored `ConfigMap`.
pub fn validate_configmap_stored(configmap: &ConfigMap) -> Result<()> {
    crate::catalog::validate_catalog_api_version(&configmap.type_meta.api_version, CONFIGMAP_KIND)?;
    if configmap.type_meta.kind != CONFIGMAP_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", CONFIGMAP_KIND)
        );
    }
    validate_namespaced_metadata_common(&configmap.metadata)?;
    configmap.spec.validate()?;
    if let Some(status) = &configmap.status {
        status.validate_against_generation(configmap.metadata.generation)?;
    }
    Ok(())
}

/// Validates a client-visible `ConfigMap`.
pub fn validate_configmap(configmap: &ConfigMap) -> Result<()> {
    validate_configmap_stored(configmap)
}

/// Resolves a same-namespace `ConfigMap` key. Cross-namespace names are rejected by DNS rules.
pub fn resolve_configmap_key<'a>(
    configmap: Option<&'a ConfigMap>,
    key_ref: &ConfigMapKeyRef,
) -> Result<&'a str> {
    key_ref.validate()?;
    let Some(configmap) = configmap else {
        return Err(RustoraError::not_found(format!(
            "ConfigMap '{}' not found",
            key_ref.name
        )));
    };
    if configmap.metadata.name != key_ref.name {
        return Err(RustoraError::invalid_argument(
            "ConfigMap reference name mismatch",
        ));
    }
    configmap
        .spec
        .data
        .get(&key_ref.key)
        .map(String::as_str)
        .ok_or_else(|| {
            RustoraError::not_found(format!(
                "ConfigMap '{}' is missing key '{}'",
                key_ref.name, key_ref.key
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_key_and_oversize() {
        assert!(validate_configmap_key("ok.key", "spec.data").is_ok());
        assert!(validate_configmap_key("bad/key", "spec.data").is_err());
        let mut spec = ConfigMapSpec::default();
        spec.data
            .insert("big".to_owned(), "x".repeat(MAX_CONFIGMAP_BYTES));
        assert!(spec.validate().is_err());
    }
}
