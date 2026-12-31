//! Versioned etcd keyspace layout and key validation (`03-TECHNICAL-SPECIFICATIONS.md` §4.1).

use rustora_core::{
    CatalogEntry, Result, RustoraError, catalog_by_kind, reject_forbidden_catalog_key,
    validate_dns_label, validate_dns_subdomain,
};

/// Initial authoritative keyspace schema prefix version.
pub const KEYSPACE_SCHEMA_VERSION: &str = "v1";

/// Validated etcd keyspace configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyspace {
    root_prefix: String,
    schema_version: String,
}

impl Keyspace {
    pub fn new(root_prefix: impl Into<String>) -> Result<Self> {
        let root_prefix = root_prefix.into();
        if !root_prefix.starts_with('/')
            || root_prefix.len() < 2
            || root_prefix.ends_with('/')
            || root_prefix.contains("..")
            || !root_prefix
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '/' || c == '-')
        {
            return Err(
                RustoraError::invalid_argument("invalid etcd keyspace root prefix")
                    .with_detail("root_prefix", "must start with '/', not end with '/', and contain only lowercase alphanumeric, '-', or '/'"),
            );
        }
        Ok(Self {
            root_prefix,
            schema_version: KEYSPACE_SCHEMA_VERSION.to_owned(),
        })
    }

    pub fn default_rustora() -> Self {
        Self {
            root_prefix: "/rustora".to_owned(),
            schema_version: KEYSPACE_SCHEMA_VERSION.to_owned(),
        }
    }

    /// Builds a validated key for a cluster-scoped or namespaced declarative resource.
    pub fn resource_key(
        &self,
        api_group: &str,
        resource_plural: &str,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<ResourceKey> {
        let group_segment = if api_group.is_empty() {
            "core"
        } else {
            validate_dns_subdomain(api_group, "api_group")?;
            api_group
        };
        validate_dns_label(resource_plural, "resource_plural")?;
        validate_dns_subdomain(name, "name")?;

        let raw = match namespace {
            Some(ns) => {
                validate_dns_label(ns, "namespace")?;
                format!(
                    "{}/{}/{group_segment}/{resource_plural}/namespaces/{ns}/{name}",
                    self.root_prefix, self.schema_version
                )
            }
            None => format!(
                "{}/{}/{group_segment}/{resource_plural}/cluster/{name}",
                self.root_prefix, self.schema_version
            ),
        };

        Ok(ResourceKey(raw))
    }

    /// Builds a prefix suitable for range-listing or watching a resource collection.
    pub fn collection_prefix(
        &self,
        api_group: &str,
        resource_plural: &str,
        namespace: Option<&str>,
    ) -> Result<String> {
        let group_segment = if api_group.is_empty() {
            "core"
        } else {
            validate_dns_subdomain(api_group, "api_group")?;
            api_group
        };
        validate_dns_label(resource_plural, "resource_plural")?;

        let prefix = match namespace {
            Some(ns) => {
                validate_dns_label(ns, "namespace")?;
                format!(
                    "{}/{}/{group_segment}/{resource_plural}/namespaces/{ns}/",
                    self.root_prefix, self.schema_version
                )
            }
            None => format!(
                "{}/{}/{group_segment}/{resource_plural}/",
                self.root_prefix, self.schema_version
            ),
        };
        Ok(prefix)
    }

    /// Builds the approved ADR-032 catalog key. Generic Phase 1 keys remain on [`Self::resource_key`].
    pub fn catalog_resource_key(
        &self,
        kind: &str,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<ResourceKey> {
        let entry = catalog_by_kind(kind).ok_or_else(|| {
            RustoraError::invalid_argument("unknown catalog kind").with_detail("kind", kind)
        })?;
        self.catalog_resource_key_for(*entry, namespace, name)
    }

    /// Builds a catalog key from an approved entry and rejects forbidden prefixes.
    ///
    /// Default `/rustora` keyspaces keep the ADR-032 `/rustora/v1/...` layout. Isolated
    /// test keyspaces rewrite the same group/plural/namespace/name suffix under their root.
    pub fn catalog_resource_key_for(
        &self,
        entry: CatalogEntry,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<ResourceKey> {
        let canonical = entry.etcd_key(namespace, name)?;
        reject_forbidden_catalog_key(&canonical)?;
        let suffix = canonical.strip_prefix("/rustora/v1/").ok_or_else(|| {
            RustoraError::invalid_argument("catalog key is missing the ADR-032 canonical prefix")
                .with_detail("key", canonical.clone())
        })?;
        let key = format!("{}/{}/{}", self.root_prefix, self.schema_version, suffix);
        Ok(ResourceKey(key))
    }

    /// Builds the ADR-019 leader election key for the given election name.
    pub fn leader_election_key(&self, election_name: &str) -> Result<ResourceKey> {
        self.resource_key("coordination.rustora.io", "leaders", None, election_name)
    }

    /// Prefix for listing or watching a namespaced catalog collection.
    pub fn catalog_collection_prefix(
        &self,
        entry: CatalogEntry,
        namespace: &str,
    ) -> Result<String> {
        validate_dns_label(namespace, "namespace")?;
        Ok(format!(
            "{}/{}/{}/{}/namespaces/{namespace}/",
            self.root_prefix, self.schema_version, entry.group, entry.plural
        ))
    }

    /// Prefix covering every namespace of one approved catalog kind.
    pub fn catalog_kind_prefix(&self, kind: &str) -> Result<String> {
        let entry = catalog_by_kind(kind).ok_or_else(|| {
            RustoraError::invalid_argument("unknown catalog kind").with_detail("kind", kind)
        })?;
        Ok(format!(
            "{}/{}/{}/{}/",
            self.root_prefix, self.schema_version, entry.group, entry.plural
        ))
    }
}

/// Validated canonical etcd storage key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceKey(String);

impl ResourceKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_namespaced_and_cluster_scoped_keys() -> Result<()> {
        let ks = Keyspace::default_rustora();
        let ns_key = ks.resource_key("platform.rustora.io", "workloads", Some("prod"), "api-01")?;
        assert_eq!(
            ns_key.as_str(),
            "/rustora/v1/platform.rustora.io/workloads/namespaces/prod/api-01"
        );

        let cluster_key = ks.resource_key("", "nodes", None, "worker-01")?;
        assert_eq!(
            cluster_key.as_str(),
            "/rustora/v1/core/nodes/cluster/worker-01"
        );
        Ok(())
    }

    #[test]
    fn rejects_path_traversal_and_invalid_prefixes() {
        assert!(Keyspace::new("/rustora/../evil").is_err());
        assert!(Keyspace::new("relative/prefix").is_err());
        assert!(Keyspace::new("/trailing/").is_err());

        let ks = Keyspace::default_rustora();
        assert!(
            ks.resource_key("platform.rustora.io", "pods", Some("../escape"), "a")
                .is_err()
        );
    }

    #[test]
    fn catalog_keys_match_adr_032_and_reject_forbidden_plurals() -> Result<()> {
        let ks = Keyspace::default_rustora();
        let workload = ks.catalog_resource_key("Workload", Some("prod"), "web")?;
        assert_eq!(
            workload.as_str(),
            "/rustora/v1/workloads.rustora.io/workloads/namespaces/prod/web"
        );
        let assigned = ks.catalog_resource_key("NodeWorkload", Some("prod"), "web-0")?;
        assert_eq!(
            assigned.as_str(),
            "/rustora/v1/nodes.rustora.io/nodeworkloads/namespaces/prod/web-0"
        );
        assert!(ks.catalog_resource_key("Pod", Some("prod"), "web").is_err());
        assert!(ks.catalog_resource_key("Workload", None, "web").is_err());
        assert!(ks.catalog_resource_key("Node", None, "worker-01").is_ok());
        Ok(())
    }

    #[test]
    fn catalog_keys_honor_isolated_keyspace_prefix() -> Result<()> {
        let ks = Keyspace::new("/rustora-test-catalog")?;
        let workload = ks.catalog_resource_key("Workload", Some("prod"), "web")?;
        assert_eq!(
            workload.as_str(),
            "/rustora-test-catalog/v1/workloads.rustora.io/workloads/namespaces/prod/web"
        );
        let entry = rustora_core::catalog_by_kind("Workload")
            .ok_or_else(|| RustoraError::internal("Workload catalog entry is required"))?;
        assert_eq!(
            ks.catalog_collection_prefix(*entry, "prod")?,
            "/rustora-test-catalog/v1/workloads.rustora.io/workloads/namespaces/prod/"
        );
        Ok(())
    }
}
