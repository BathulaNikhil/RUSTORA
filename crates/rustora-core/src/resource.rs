//! Declarative resource envelope and metadata model (`03-TECHNICAL-SPECIFICATIONS.md` §4.3).

use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, RustoraError};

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

/// Standard metadata attached to every RUSTORA declarative object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
        })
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

#[cfg(test)]
mod tests {
    use super::*;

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
        Ok(())
    }
}
