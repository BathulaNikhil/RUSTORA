//! `ReplicaSet` controller. Reconciles owned Workload objects on etcd.

use std::collections::BTreeSet;

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    ObjectMeta, REPLICASET_FINALIZER, REPLICASET_KIND, ReplicaSet, ReplicaSetStatus, Result,
    RustoraError, WORKLOAD_KIND, Workload, catalog_by_kind, controller_owner, owned_by_replicaset,
    replica_name, replicaset_owner_reference, selector_matches, validate_replicaset_stored,
    validate_workload_stored, workload_type_meta,
};
use rustora_state::{CompareAndSwap, Keyspace};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};
use crate::informer::list_snapshot;

/// Reconciles native `ReplicaSet` desired replica counts against Workload objects.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReplicaSetController;

impl ReplicaSetController {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for ReplicaSetController {
    fn name(&self) -> &'static str {
        "replicaset"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![
            keyspace.catalog_kind_prefix(REPLICASET_KIND)?,
            keyspace.catalog_kind_prefix(WORKLOAD_KIND)?,
        ])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        match parsed.plural.as_str() {
            "replicasets" => reconcile_replicaset(ctx, &parsed.namespace, &parsed.name).await,
            "workloads" => reconcile_from_workload(ctx, &parsed.namespace, &parsed.name).await,
            _ => Ok(ReconcileOutcome::Ok),
        }
    }
}

struct CatalogKey {
    plural: String,
    namespace: String,
    name: String,
}

fn parse_catalog_key(key: &str) -> Option<CatalogKey> {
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

async fn reconcile_from_workload(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = ctx
        .keyspace
        .catalog_resource_key(WORKLOAD_KIND, Some(namespace), name)?;
    if let Some(stored) = ctx.store.get(&key).await? {
        let workload: Workload = decode(&stored.payload)?;
        if let Some(owner) = controller_owner(&workload.metadata)
            && owner.kind == REPLICASET_KIND
        {
            return reconcile_replicaset(ctx, namespace, &owner.name).await;
        }
        let replicasets = list_replicasets(ctx, namespace).await?;
        for replicaset in replicasets {
            if selector_matches(&replicaset.spec.selector, &workload.metadata.labels) {
                reconcile_replicaset(ctx, namespace, &replicaset.metadata.name).await?;
            }
        }
        Ok(ReconcileOutcome::Ok)
    } else {
        let replicasets = list_replicasets(ctx, namespace).await?;
        for replicaset in replicasets {
            reconcile_replicaset(ctx, namespace, &replicaset.metadata.name).await?;
        }
        Ok(ReconcileOutcome::Ok)
    }
}

#[allow(clippy::too_many_lines)]
async fn reconcile_replicaset(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = ctx
        .keyspace
        .catalog_resource_key(REPLICASET_KIND, Some(namespace), name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let mut replicaset: ReplicaSet = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_replicaset_stored(&replicaset)?;

    if !replicaset
        .metadata
        .finalizers
        .iter()
        .any(|finalizer| finalizer == REPLICASET_FINALIZER)
        && replicaset.metadata.deletion_timestamp.is_none()
    {
        replicaset
            .metadata
            .finalizers
            .push(REPLICASET_FINALIZER.to_owned());
        persist_replicaset(ctx, &key, &mut replicaset, stored.resource_version).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let mut workloads = list_workloads(ctx, namespace).await?;
    adopt_matching_workloads(ctx, &replicaset, &mut workloads).await?;
    release_unmatched_workloads(ctx, &replicaset, &mut workloads).await?;
    sync_owned_templates(ctx, &replicaset, &workloads).await?;

    let deleting = replicaset.metadata.deletion_timestamp.is_some();
    let desired = if deleting {
        0
    } else {
        replicaset.spec.replicas
    };
    let mut owned = owned_workloads(&replicaset, &workloads);
    owned.sort_by(|left, right| left.metadata.name.cmp(&right.metadata.name));

    if owned.len() < desired as usize {
        create_missing_replicas(ctx, &replicaset, &owned, desired).await?;
        return Ok(ReconcileOutcome::Requeue);
    }
    if owned.len() > desired as usize {
        scale_down(ctx, &owned, desired).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    if deleting {
        let remaining = owned_workloads(&replicaset, &list_workloads(ctx, namespace).await?);
        if remaining.is_empty() {
            finish_replicaset_deletion(ctx, &key, replicaset).await?;
        } else {
            return Ok(ReconcileOutcome::Requeue);
        }
        return Ok(ReconcileOutcome::Ok);
    }

    write_status_if_needed(ctx, &key, &replicaset, owned.len()).await?;
    Ok(ReconcileOutcome::Ok)
}

async fn adopt_matching_workloads(
    ctx: &ReconcileContext,
    replicaset: &ReplicaSet,
    workloads: &mut [Workload],
) -> Result<()> {
    if replicaset.metadata.deletion_timestamp.is_some() {
        return Ok(());
    }
    for workload in workloads.iter_mut() {
        if controller_owner(&workload.metadata).is_some() {
            continue;
        }
        if !selector_matches(&replicaset.spec.selector, &workload.metadata.labels) {
            continue;
        }
        workload
            .metadata
            .owner_references
            .push(replicaset_owner_reference(replicaset));
        persist_workload(ctx, workload).await?;
    }
    Ok(())
}

async fn release_unmatched_workloads(
    ctx: &ReconcileContext,
    replicaset: &ReplicaSet,
    workloads: &mut [Workload],
) -> Result<()> {
    for workload in workloads.iter_mut() {
        if !owned_by_replicaset(&workload.metadata, replicaset.metadata.uid) {
            continue;
        }
        if selector_matches(&replicaset.spec.selector, &workload.metadata.labels)
            && replicaset.metadata.deletion_timestamp.is_none()
        {
            continue;
        }
        if replicaset.metadata.deletion_timestamp.is_some() {
            continue;
        }
        workload
            .metadata
            .owner_references
            .retain(|owner| !(owner.controller && owner.uid == replicaset.metadata.uid));
        persist_workload(ctx, workload).await?;
    }
    Ok(())
}

async fn sync_owned_templates(
    ctx: &ReconcileContext,
    replicaset: &ReplicaSet,
    workloads: &[Workload],
) -> Result<()> {
    if replicaset.metadata.deletion_timestamp.is_some() {
        return Ok(());
    }
    for workload in workloads {
        if !owned_by_replicaset(&workload.metadata, replicaset.metadata.uid) {
            continue;
        }
        if workload.metadata.deletion_timestamp.is_some() {
            continue;
        }
        let spec_changed = workload.spec != replicaset.spec.template.spec;
        let labels_changed = workload.metadata.labels != replicaset.spec.template.metadata.labels;
        let annotations_changed =
            workload.metadata.annotations != replicaset.spec.template.metadata.annotations;
        if !spec_changed && !labels_changed && !annotations_changed {
            continue;
        }
        let mut next = workload.clone();
        next.spec = replicaset.spec.template.spec.clone();
        next.metadata.labels = replicaset.spec.template.metadata.labels.clone();
        next.metadata.annotations = replicaset.spec.template.metadata.annotations.clone();
        if spec_changed {
            next.metadata.generation =
                rustora_core::resource::next_generation(workload.metadata.generation, true)?;
        }
        persist_workload(ctx, &mut next).await?;
    }
    Ok(())
}

async fn create_missing_replicas(
    ctx: &ReconcileContext,
    replicaset: &ReplicaSet,
    owned: &[Workload],
    desired: u32,
) -> Result<()> {
    let namespace = replicaset
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("ReplicaSet namespace is required"))?;
    let mut existing: BTreeSet<String> = owned
        .iter()
        .map(|workload| workload.metadata.name.clone())
        .collect();
    let mut ordinal = 0_u32;
    while existing.len() < desired as usize {
        let name = replica_name(&replicaset.metadata.name, replicaset.metadata.uid, ordinal)?;
        ordinal = ordinal.saturating_add(1);
        if existing.contains(&name) {
            continue;
        }
        let key = ctx
            .keyspace
            .catalog_resource_key(WORKLOAD_KIND, Some(namespace), &name)?;
        if ctx.store.get(&key).await?.is_some() {
            continue;
        }
        let mut metadata = ObjectMeta::new(name.clone(), Some(namespace.to_owned()))?;
        metadata.labels = replicaset.spec.template.metadata.labels.clone();
        metadata.annotations = replicaset.spec.template.metadata.annotations.clone();
        metadata.owner_references = vec![replicaset_owner_reference(replicaset)];
        let workload = Workload {
            type_meta: workload_type_meta(),
            metadata,
            spec: replicaset.spec.template.spec.clone(),
            status: None,
        };
        validate_workload_stored(&workload)?;
        let payload = encode(&workload)?;
        match ctx
            .fenced
            .put(&key, payload, CompareAndSwap::MustNotExist)
            .await
        {
            Ok(_) => {
                existing.insert(name);
            }
            Err(err)
                if matches!(
                    err.code(),
                    rustora_core::ErrorCode::AlreadyExists
                        | rustora_core::ErrorCode::Conflict
                        | rustora_core::ErrorCode::FailedPrecondition
                ) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        }
        if ordinal > desired.saturating_add(32) {
            return Err(RustoraError::new(
                rustora_core::ErrorCode::ResourceExhausted,
                "unable to allocate unique ReplicaSet child names",
            ));
        }
    }
    Ok(())
}

async fn scale_down(ctx: &ReconcileContext, owned: &[Workload], desired: u32) -> Result<()> {
    let extra = owned.len().saturating_sub(desired as usize);
    for workload in owned.iter().rev().take(extra) {
        delete_owned_workload(ctx, workload).await?;
    }
    Ok(())
}

async fn delete_owned_workload(ctx: &ReconcileContext, workload: &Workload) -> Result<()> {
    let namespace = workload
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("Workload namespace is required"))?;
    let key = ctx.keyspace.catalog_resource_key(
        WORKLOAD_KIND,
        Some(namespace),
        &workload.metadata.name,
    )?;
    if workload.metadata.finalizers.is_empty() {
        ctx.fenced
            .delete(&key, workload.metadata.resource_version)
            .await?;
        return Ok(());
    }
    if workload.metadata.deletion_timestamp.is_some() {
        return Ok(());
    }
    let mut next = workload.clone();
    next.metadata.deletion_timestamp = Some(Timestamp::now());
    persist_workload(ctx, &mut next).await
}

async fn finish_replicaset_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    mut replicaset: ReplicaSet,
) -> Result<()> {
    replicaset
        .metadata
        .finalizers
        .retain(|finalizer| finalizer != REPLICASET_FINALIZER);
    if replicaset.metadata.finalizers.is_empty() && replicaset.metadata.deletion_timestamp.is_some()
    {
        ctx.fenced
            .delete(key, replicaset.metadata.resource_version)
            .await?;
        return Ok(());
    }
    let expected = replicaset.metadata.resource_version;
    persist_replicaset(ctx, key, &mut replicaset, expected).await
}

async fn write_status_if_needed(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    replicaset: &ReplicaSet,
    observed: usize,
) -> Result<()> {
    let observed = u32::try_from(observed).unwrap_or(u32::MAX);
    let status = ReplicaSetStatus {
        observed_generation: replicaset.metadata.generation,
        replicas: observed,
        ready_replicas: observed,
        available_replicas: observed,
        conditions: Vec::new(),
    };
    if replicaset.status.as_ref() == Some(&status) {
        return Ok(());
    }
    let mut next = replicaset.clone();
    next.status = Some(status);
    persist_replicaset(ctx, key, &mut next, replicaset.metadata.resource_version).await
}

async fn persist_replicaset(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    replicaset: &mut ReplicaSet,
    expected: rustora_core::ResourceVersion,
) -> Result<()> {
    let payload = encode(replicaset)?;
    let rv = ctx
        .fenced
        .put(key, payload, CompareAndSwap::ExpectedVersion(expected))
        .await?;
    replicaset.metadata.resource_version = rv;
    Ok(())
}

async fn persist_workload(ctx: &ReconcileContext, workload: &mut Workload) -> Result<()> {
    let namespace = workload
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("Workload namespace is required"))?
        .to_owned();
    let key = ctx.keyspace.catalog_resource_key(
        WORKLOAD_KIND,
        Some(&namespace),
        &workload.metadata.name,
    )?;
    let payload = encode(workload)?;
    let rv = ctx
        .fenced
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(workload.metadata.resource_version),
        )
        .await?;
    workload.metadata.resource_version = rv;
    Ok(())
}

async fn list_replicasets(ctx: &ReconcileContext, namespace: &str) -> Result<Vec<ReplicaSet>> {
    list_kind(ctx, REPLICASET_KIND, namespace).await
}

async fn list_workloads(ctx: &ReconcileContext, namespace: &str) -> Result<Vec<Workload>> {
    list_kind(ctx, WORKLOAD_KIND, namespace).await
}

async fn list_kind<T: DeserializeOwned>(
    ctx: &ReconcileContext,
    kind: &str,
    namespace: &str,
) -> Result<Vec<T>> {
    let entry = catalog_by_kind(kind)
        .copied()
        .ok_or_else(|| RustoraError::internal("catalog kind is not registered"))?;
    let prefix = ctx.keyspace.catalog_collection_prefix(entry, namespace)?;
    let snapshot = list_snapshot(ctx.store.as_ref(), &prefix).await?;
    let mut items = Vec::with_capacity(snapshot.objects.len());
    for object in snapshot.objects {
        items.push(decode_stamped(&object.payload, object.resource_version)?);
    }
    Ok(items)
}

fn owned_workloads(replicaset: &ReplicaSet, workloads: &[Workload]) -> Vec<Workload> {
    workloads
        .iter()
        .filter(|workload| owned_by_replicaset(&workload.metadata, replicaset.metadata.uid))
        .cloned()
        .collect()
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|_| RustoraError::internal("failed to serialize controller object"))
}

fn decode<T: DeserializeOwned>(payload: &[u8]) -> Result<T> {
    serde_json::from_slice(payload)
        .map_err(|_| RustoraError::internal("failed to decode stored catalog resource"))
}

fn decode_stamped<T: DeserializeOwned>(
    payload: &[u8],
    rv: rustora_core::ResourceVersion,
) -> Result<T> {
    let mut value: serde_json::Value = decode(payload)?;
    if let Some(metadata) = value.get_mut("metadata") {
        metadata["resourceVersion"] = serde_json::json!(rv.as_u64());
    }
    serde_json::from_value(value)
        .map_err(|_| RustoraError::internal("failed to decode stored catalog resource"))
}
