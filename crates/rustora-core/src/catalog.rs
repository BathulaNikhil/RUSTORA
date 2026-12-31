//! Approved native Phase 3 API catalog (`ADR-032`).

use serde::{Deserialize, Serialize};

use crate::error::{Result, RustoraError};
use crate::resource::{MetadataScope, validate_dns_label, validate_dns_subdomain};

/// Native contract version used by every Phase 3 catalog object.
pub const CATALOG_API_VERSION: &str = "v1alpha1";
/// Default typed list page size, matching current REST bounds.
pub const DEFAULT_LIST_LIMIT: usize = 500;
/// Maximum typed list page size, matching current REST bounds.
pub const MAX_LIST_LIMIT: usize = 1000;

/// One approved native resource catalog entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogEntry {
    pub kind: &'static str,
    pub group: &'static str,
    pub plural: &'static str,
    pub scope: MetadataScope,
    pub enabled: bool,
}

impl CatalogEntry {
    #[must_use]
    pub fn api_version(&self) -> String {
        format!("{}/{}", self.group, CATALOG_API_VERSION)
    }

    #[must_use]
    pub fn namespaced_collection_path(self, namespace: &str) -> String {
        format!(
            "/api/{CATALOG_API_VERSION}/namespaces/{namespace}/{}",
            self.plural
        )
    }

    #[must_use]
    pub fn namespaced_item_path(self, namespace: &str, name: &str) -> String {
        format!(
            "/api/{CATALOG_API_VERSION}/namespaces/{namespace}/{}/{name}",
            self.plural
        )
    }

    #[must_use]
    pub fn namespaced_status_path(self, namespace: &str, name: &str) -> String {
        format!("{}/status", self.namespaced_item_path(namespace, name))
    }

    /// Canonical etcd key for this catalog entry.
    pub fn etcd_key(self, namespace: Option<&str>, name: &str) -> Result<String> {
        validate_dns_subdomain(name, "metadata.name")?;
        match (self.scope, namespace) {
            (MetadataScope::Namespaced, Some(ns)) => {
                validate_dns_label(ns, "metadata.namespace")?;
                Ok(format!(
                    "/rustora/v1/{}/{}/namespaces/{ns}/{name}",
                    self.group, self.plural
                ))
            }
            (MetadataScope::Cluster, None) => Ok(format!(
                "/rustora/v1/{}/{}/cluster/{name}",
                self.group, self.plural
            )),
            (MetadataScope::Namespaced, None) => Err(RustoraError::invalid_argument(
                "namespaced catalog resource requires a namespace",
            )
            .with_detail("metadata.namespace", "required")),
            (MetadataScope::Cluster, Some(_)) => Err(RustoraError::invalid_argument(
                "cluster-scoped catalog resource must not have a namespace",
            )
            .with_detail("metadata.namespace", "must be absent")),
        }
    }
}

/// Approved Phase 3 catalog. Secret is reserved and not enabled.
pub const CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        kind: "Workload",
        group: "workloads.rustora.io",
        plural: "workloads",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "NodeWorkload",
        group: "nodes.rustora.io",
        plural: "nodeworkloads",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "ConfigMap",
        group: "config.rustora.io",
        plural: "configmaps",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "ReplicaSet",
        group: "apps.rustora.io",
        plural: "replicasets",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "Deployment",
        group: "apps.rustora.io",
        plural: "deployments",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "StatefulSet",
        group: "apps.rustora.io",
        plural: "statefulsets",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "DaemonSet",
        group: "apps.rustora.io",
        plural: "daemonsets",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "Job",
        group: "batch.rustora.io",
        plural: "jobs",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "CronJob",
        group: "batch.rustora.io",
        plural: "cronjobs",
        scope: MetadataScope::Namespaced,
        enabled: true,
    },
    CatalogEntry {
        kind: "Node",
        group: "nodes.rustora.io",
        plural: "nodes",
        scope: MetadataScope::Cluster,
        enabled: true,
    },
];

/// Forbidden Phase 3 key prefixes from ADR-032.
pub const FORBIDDEN_KEY_PREFIXES: &[&str] = &[
    "/rustora/v1/platform.rustora.io/workloads/",
    "/rustora/v1/nodes.rustora.io/workloads/",
    "/rustora/v1/core.rustora.io/pods/",
    "/rustora/v1/core/pods/",
    "/rustora/v1/security.rustora.io/",
];

/// Looks up a catalog entry by kind.
#[must_use]
pub fn catalog_by_kind(kind: &str) -> Option<&'static CatalogEntry> {
    CATALOG.iter().find(|entry| entry.kind == kind)
}

/// Looks up a catalog entry by plural.
#[must_use]
pub fn catalog_by_plural(plural: &str) -> Option<&'static CatalogEntry> {
    CATALOG.iter().find(|entry| entry.plural == plural)
}

/// Looks up a catalog entry by group and kind.
pub fn catalog_by_group_kind(group: &str, kind: &str) -> Result<&'static CatalogEntry> {
    CATALOG
        .iter()
        .find(|entry| entry.group == group && entry.kind == kind)
        .ok_or_else(|| {
            RustoraError::invalid_argument("unknown catalog resource")
                .with_detail("kind", format!("no catalog entry for '{group}/{kind}'"))
        })
}

/// Validates `apiVersion` `{group}/v1alpha1` against a catalog kind.
pub fn validate_catalog_api_version(
    api_version: &str,
    kind: &str,
) -> Result<&'static CatalogEntry> {
    let entry = catalog_by_kind(kind).ok_or_else(|| {
        RustoraError::invalid_argument("unknown catalog kind").with_detail("kind", kind)
    })?;
    if api_version != entry.api_version() {
        return Err(RustoraError::invalid_argument("invalid catalog apiVersion")
            .with_detail("apiVersion", format!("expected '{}'", entry.api_version())));
    }
    Ok(entry)
}

/// Catalog plurals are reserved. Generic `/resources/{plural}` must not serve them after typed APIs ship.
#[must_use]
pub fn is_catalog_plural(plural: &str) -> bool {
    catalog_by_plural(plural).is_some()
}

/// Rejects a generic CRUD plural when it is reserved by the native catalog.
pub fn reject_generic_catalog_plural(plural: &str) -> Result<()> {
    if is_catalog_plural(plural) {
        return Err(
            RustoraError::invalid_argument("typed API required").with_detail(
                "resource",
                format!("plural '{plural}' is reserved by the native catalog"),
            ),
        );
    }
    validate_dns_label(plural, "resource")?;
    Ok(())
}

/// Validates list pagination inputs for typed catalog contracts.
pub fn validate_list_limit(limit: Option<usize>) -> Result<usize> {
    let limit = limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(RustoraError::invalid_argument("invalid list limit")
            .with_detail("limit", format!("must be between 1 and {MAX_LIST_LIMIT}")));
    }
    Ok(limit)
}

/// Validates an optional resourceVersion query or body value.
pub fn validate_resource_version_input(resource_version: Option<u64>) -> Result<()> {
    if resource_version == Some(0) {
        return Err(
            RustoraError::invalid_argument("invalid resourceVersion").with_detail(
                "resourceVersion",
                "0 is unset and cannot be used as a precondition",
            ),
        );
    }
    Ok(())
}

/// Rejects forbidden Phase 3 etcd keys.
pub fn reject_forbidden_catalog_key(key: &str) -> Result<()> {
    if FORBIDDEN_KEY_PREFIXES
        .iter()
        .any(|prefix| key.starts_with(prefix))
    {
        return Err(RustoraError::invalid_argument("forbidden catalog key").with_detail("key", key));
    }
    Ok(())
}

/// Catalog identity for one native object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceIdentity {
    pub api_version: String,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

impl ResourceIdentity {
    /// Validates group/kind/scope/name against the approved catalog.
    pub fn validate(&self) -> Result<&'static CatalogEntry> {
        let entry = validate_catalog_api_version(&self.api_version, &self.kind)?;
        validate_dns_subdomain(&self.name, "metadata.name")?;
        match (entry.scope, self.namespace.as_deref()) {
            (MetadataScope::Namespaced, Some(namespace)) => {
                validate_dns_label(namespace, "metadata.namespace")?;
            }
            (MetadataScope::Namespaced, None) => {
                return Err(RustoraError::invalid_argument(
                    "namespaced catalog resource requires a namespace",
                )
                .with_detail("metadata.namespace", "required"));
            }
            (MetadataScope::Cluster, None) => {}
            (MetadataScope::Cluster, Some(_)) => {
                return Err(RustoraError::invalid_argument(
                    "cluster-scoped catalog resource must not have a namespace",
                )
                .with_detail("metadata.namespace", "must be absent"));
            }
        }
        Ok(entry)
    }
}

/// Typed catalog operation names used by contract validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CatalogOperation {
    Create,
    Get,
    List,
    Update,
    Delete,
    Status,
}

/// Rejects unknown, disabled, or otherwise unsupported catalog operations.
pub fn validate_catalog_operation(
    kind: &str,
    operation: CatalogOperation,
) -> Result<&'static CatalogEntry> {
    let entry = catalog_by_kind(kind).ok_or_else(|| {
        RustoraError::invalid_argument("unknown catalog kind").with_detail("kind", kind)
    })?;
    if !entry.enabled {
        return Err(RustoraError::unimplemented(format!(
            "catalog kind '{}' is reserved and not enabled",
            entry.kind
        ))
        .with_detail("kind", entry.kind));
    }
    if entry.kind == "Node" && !matches!(operation, CatalogOperation::Get | CatalogOperation::List)
    {
        return Err(
            RustoraError::unimplemented("catalog Node supports typed Get/List only")
                .with_detail("kind", "Node")
                .with_detail("operation", format!("{operation:?}")),
        );
    }
    Ok(entry)
}

/// Rejects a kind that is outside the approved native catalog.
pub fn reject_unknown_catalog_kind(kind: &str) -> Result<&'static CatalogEntry> {
    catalog_by_kind(kind).ok_or_else(|| {
        RustoraError::invalid_argument("unknown catalog kind").with_detail("kind", kind)
    })
}

/// Discovery metadata for one catalog entry. Compatibility remains unverified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDiscoveryEntry {
    pub group: String,
    pub version: String,
    pub kind: String,
    pub plural: String,
    pub namespaced: bool,
    pub enabled: bool,
}

/// Returns discovery entries for the approved catalog.
#[must_use]
pub fn catalog_discovery() -> Vec<ResourceDiscoveryEntry> {
    CATALOG
        .iter()
        .map(|entry| ResourceDiscoveryEntry {
            group: entry.group.to_owned(),
            version: CATALOG_API_VERSION.to_owned(),
            kind: entry.kind.to_owned(),
            plural: entry.plural.to_owned(),
            namespaced: matches!(entry.scope, MetadataScope::Namespaced),
            enabled: entry.enabled,
        })
        .collect()
}

/// Ensures catalog kinds, plurals, and group/kind pairs are unique.
pub fn validate_catalog_uniqueness() -> Result<()> {
    let mut kinds = std::collections::HashSet::new();
    let mut plurals = std::collections::HashSet::new();
    let mut group_kinds = std::collections::HashSet::new();
    for entry in CATALOG {
        if !kinds.insert(entry.kind) {
            return Err(RustoraError::invalid_argument("duplicate catalog kind")
                .with_detail("kind", entry.kind));
        }
        if !plurals.insert(entry.plural) {
            return Err(RustoraError::invalid_argument("duplicate catalog plural")
                .with_detail("plural", entry.plural));
        }
        if !group_kinds.insert((entry.group, entry.kind)) {
            return Err(
                RustoraError::invalid_argument("duplicate catalog group/kind")
                    .with_detail("kind", format!("{}/{}", entry.group, entry.kind)),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_matches_adr_032_names() -> Result<()> {
        validate_catalog_uniqueness()?;
        let workload = catalog_by_kind("Workload")
            .ok_or_else(|| RustoraError::invalid_argument("missing Workload catalog entry"))?;
        assert_eq!(workload.group, "workloads.rustora.io");
        assert_eq!(workload.plural, "workloads");
        assert_eq!(workload.api_version(), "workloads.rustora.io/v1alpha1");
        let node_workload = catalog_by_kind("NodeWorkload")
            .ok_or_else(|| RustoraError::invalid_argument("missing NodeWorkload catalog entry"))?;
        assert_eq!(node_workload.plural, "nodeworkloads");
        assert_eq!(
            node_workload.etcd_key(Some("prod"), "web-0")?,
            "/rustora/v1/nodes.rustora.io/nodeworkloads/namespaces/prod/web-0"
        );
        let node = catalog_by_kind("Node")
            .ok_or_else(|| RustoraError::invalid_argument("missing Node catalog entry"))?;
        assert_eq!(node.scope, MetadataScope::Cluster);
        assert!(node.enabled);
        assert!(catalog_by_kind("Pod").is_none());
        assert!(catalog_by_kind("Secret").is_none());
        Ok(())
    }

    #[test]
    fn catalog_scope_and_identifier_table() -> Result<()> {
        let workload = *catalog_by_kind("Workload")
            .ok_or_else(|| RustoraError::invalid_argument("missing Workload catalog entry"))?;
        assert!(workload.etcd_key(Some("prod"), "web").is_ok());
        assert!(workload.etcd_key(None, "web").is_err());
        assert!(workload.etcd_key(Some("Bad_NS"), "web").is_err());
        assert!(workload.etcd_key(Some("prod"), "Bad_Name").is_err());
        let node = *catalog_by_kind("Node")
            .ok_or_else(|| RustoraError::invalid_argument("missing Node catalog entry"))?;
        assert!(node.etcd_key(None, "worker-01").is_ok());
        assert!(node.etcd_key(Some("prod"), "worker-01").is_err());
        Ok(())
    }

    #[test]
    fn catalog_api_version_and_generic_plural_table() {
        assert!(validate_catalog_api_version("workloads.rustora.io/v1alpha1", "Workload").is_ok());
        assert!(validate_catalog_api_version("platform.rustora.io/v1alpha1", "Workload").is_err());
        assert!(validate_catalog_api_version("workloads.rustora.io/v1", "Workload").is_err());
        assert!(validate_catalog_api_version("apps.rustora.io/v1alpha1", "Workload").is_err());
        assert!(reject_generic_catalog_plural("workloads").is_err());
        assert!(reject_generic_catalog_plural("nodeworkloads").is_err());
        assert!(reject_generic_catalog_plural("widgets").is_ok());
        assert!(reject_generic_catalog_plural("BadPlural").is_err());
        assert!(!is_catalog_plural("widgets"));
    }

    #[test]
    fn forbidden_keys_and_pagination_table() {
        assert!(
            reject_forbidden_catalog_key(
                "/rustora/v1/platform.rustora.io/workloads/namespaces/prod/a"
            )
            .is_err()
        );
        assert!(
            reject_forbidden_catalog_key(
                "/rustora/v1/nodes.rustora.io/workloads/namespaces/prod/a"
            )
            .is_err()
        );
        assert!(
            reject_forbidden_catalog_key(
                "/rustora/v1/workloads.rustora.io/workloads/namespaces/prod/a"
            )
            .is_ok()
        );
        assert_eq!(validate_list_limit(None).ok(), Some(DEFAULT_LIST_LIMIT));
        assert!(validate_list_limit(Some(0)).is_err());
        assert!(validate_list_limit(Some(MAX_LIST_LIMIT + 1)).is_err());
        assert!(validate_resource_version_input(Some(0)).is_err());
        assert!(validate_resource_version_input(Some(7)).is_ok());
        assert!(validate_resource_version_input(None).is_ok());
    }

    #[test]
    fn catalog_identity_scope_kind_and_operation_table() -> Result<()> {
        let valid = ResourceIdentity {
            api_version: "workloads.rustora.io/v1alpha1".to_owned(),
            kind: "Workload".to_owned(),
            name: "web".to_owned(),
            namespace: Some("prod".to_owned()),
        };
        assert_eq!(valid.validate()?.plural, "workloads");

        let unknown_plural = ResourceIdentity {
            api_version: "workloads.rustora.io/v1alpha1".to_owned(),
            kind: "Widget".to_owned(),
            name: "web".to_owned(),
            namespace: Some("prod".to_owned()),
        };
        assert!(unknown_plural.validate().is_err());
        assert!(reject_unknown_catalog_kind("Pod").is_err());
        assert!(reject_unknown_catalog_kind("Secret").is_err());
        assert!(validate_catalog_operation("Workload", CatalogOperation::Create).is_ok());
        assert!(validate_catalog_operation("Node", CatalogOperation::Get).is_ok());
        assert!(validate_catalog_operation("Node", CatalogOperation::List).is_ok());
        assert!(validate_catalog_operation("Node", CatalogOperation::Create).is_err());
        assert!(validate_catalog_operation("Secret", CatalogOperation::Create).is_err());

        let missing_namespace = ResourceIdentity {
            api_version: "workloads.rustora.io/v1alpha1".to_owned(),
            kind: "Workload".to_owned(),
            name: "web".to_owned(),
            namespace: None,
        };
        assert!(missing_namespace.validate().is_err());

        let cluster_with_namespace = ResourceIdentity {
            api_version: "nodes.rustora.io/v1alpha1".to_owned(),
            kind: "Node".to_owned(),
            name: "worker-01".to_owned(),
            namespace: Some("prod".to_owned()),
        };
        assert!(cluster_with_namespace.validate().is_err());
        assert!(reject_generic_catalog_plural("unknownplural").is_ok());
        Ok(())
    }
}
