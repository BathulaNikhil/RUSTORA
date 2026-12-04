//! Versioned etcd keyspace layout and key validation (`03-TECHNICAL-SPECIFICATIONS.md` §4.1).

use rustora_core::{Result, RustoraError, validate_dns_label, validate_dns_subdomain};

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
}
