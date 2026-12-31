//! Shared catalog encode/decode and list helpers for controllers.

use rustora_core::{Result, RustoraError, catalog_by_kind};
use rustora_state::Keyspace;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::controller::ReconcileContext;
use crate::informer::list_snapshot;

/// Parsed namespaced catalog key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogKey {
    pub plural: String,
    pub namespace: String,
    pub name: String,
}

/// Parses a namespaced catalog object key.
#[must_use]
pub fn parse_catalog_key(key: &str) -> Option<CatalogKey> {
    let mut parts = key.rsplit('/');
    let name = parts.next()?.to_owned();
    let namespace = parts.next()?.to_owned();
    let marker = parts.next()?;
    let plural = parts.next()?.to_owned();
    if marker != "namespaces" || name.is_empty() || namespace.is_empty() {
        return None;
    }
    Some(CatalogKey {
        plural,
        namespace,
        name,
    })
}

/// Serializes a controller object.
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|_| RustoraError::internal("failed to serialize controller object"))
}

/// Deserializes a stored catalog object and stamps `resourceVersion`.
pub fn decode_stamped<T: DeserializeOwned>(
    payload: &[u8],
    rv: rustora_core::ResourceVersion,
) -> Result<T> {
    let mut value: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|_| RustoraError::internal("failed to decode stored catalog resource"))?;
    if let Some(metadata) = value.get_mut("metadata") {
        metadata["resourceVersion"] = serde_json::json!(rv.as_u64());
    }
    serde_json::from_value(value)
        .map_err(|_| RustoraError::internal("failed to decode stored catalog resource"))
}

/// Lists one namespaced catalog kind.
pub async fn list_namespaced<T: DeserializeOwned>(
    ctx: &ReconcileContext,
    kind: &str,
    namespace: &str,
) -> Result<Vec<T>> {
    let entry = catalog_by_kind(kind)
        .copied()
        .ok_or_else(|| RustoraError::internal("catalog kind is not registered"))?;
    let prefix = ctx.keyspace.catalog_collection_prefix(entry, namespace)?;
    list_prefix(ctx, &prefix).await
}

/// Lists every object under a catalog kind prefix, including cluster-scoped Nodes.
pub async fn list_kind_prefix<T: DeserializeOwned>(
    ctx: &ReconcileContext,
    kind: &str,
) -> Result<Vec<T>> {
    let prefix = ctx.keyspace.catalog_kind_prefix(kind)?;
    list_prefix(ctx, &prefix).await
}

async fn list_prefix<T: DeserializeOwned>(ctx: &ReconcileContext, prefix: &str) -> Result<Vec<T>> {
    let snapshot = list_snapshot(ctx.store.as_ref(), prefix).await?;
    let mut items = Vec::with_capacity(snapshot.objects.len());
    for object in snapshot.objects {
        items.push(decode_stamped(&object.payload, object.resource_version)?);
    }
    Ok(items)
}

/// Returns the namespaced catalog key for `kind`.
pub fn namespaced_key(
    keyspace: &Keyspace,
    kind: &str,
    namespace: &str,
    name: &str,
) -> Result<rustora_state::ResourceKey> {
    keyspace.catalog_resource_key(kind, Some(namespace), name)
}
