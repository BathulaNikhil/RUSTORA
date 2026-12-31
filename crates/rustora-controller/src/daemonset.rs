//! `DaemonSet` controller. One Workload per eligible node.

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    DAEMONSET_FINALIZER, DAEMONSET_KIND, DaemonSet, DaemonSetStatus, NODE_KIND, NodeRecord,
    ObjectMeta, Result, RustoraError, WORKLOAD_KIND, Workload, daemonset_child_name,
    daemonset_owner_reference, node_is_eligible, owned_by_daemonset, validate_daemonset_stored,
    validate_workload_stored, workload_type_meta,
};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::catalog_io::{
    decode_stamped, encode, list_kind_prefix, list_namespaced, namespaced_key, parse_catalog_key,
};
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

/// Reconciles native `DaemonSet` objects onto one Workload per eligible node.
#[derive(Debug, Default, Clone, Copy)]
pub struct DaemonSetController;

impl DaemonSetController {
    /// Creates a `DaemonSet` controller.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for DaemonSetController {
    fn name(&self) -> &'static str {
        "daemonset"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![
            keyspace.catalog_kind_prefix(DAEMONSET_KIND)?,
            keyspace.catalog_kind_prefix(WORKLOAD_KIND)?,
            keyspace.catalog_kind_prefix(NODE_KIND)?,
        ])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        if key.contains("/nodes.rustora.io/nodes/") {
            return reconcile_all_daemonsets(ctx).await;
        }
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        match parsed.plural.as_str() {
            "daemonsets" => reconcile_daemonset(ctx, &parsed.namespace, &parsed.name).await,
            "workloads" => reconcile_from_workload(ctx, &parsed.namespace, &parsed.name).await,
            _ => Ok(ReconcileOutcome::Ok),
        }
    }
}

async fn reconcile_all_daemonsets(ctx: &ReconcileContext) -> Result<ReconcileOutcome> {
    let prefix = ctx.keyspace.catalog_kind_prefix(DAEMONSET_KIND)?;
    let daemonsets = crate::catalog_io::list_kind_prefix::<DaemonSet>(ctx, DAEMONSET_KIND).await?;
    let _ = prefix;
    for daemonset in daemonsets {
        if let Some(namespace) = daemonset.metadata.namespace.as_deref() {
            reconcile_daemonset(ctx, namespace, &daemonset.metadata.name).await?;
        }
    }
    Ok(ReconcileOutcome::Ok)
}

async fn reconcile_from_workload(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = namespaced_key(&ctx.keyspace, WORKLOAD_KIND, namespace, name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let workload: Workload = decode_stamped(&stored.payload, stored.resource_version)?;
    if let Some(owner) = rustora_core::controller_owner(&workload.metadata)
        && owner.kind == DAEMONSET_KIND
    {
        return reconcile_daemonset(ctx, namespace, &owner.name).await;
    }
    Ok(ReconcileOutcome::Ok)
}

async fn reconcile_daemonset(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = namespaced_key(&ctx.keyspace, DAEMONSET_KIND, namespace, name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let mut daemonset: DaemonSet = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_daemonset_stored(&daemonset)?;
    if !daemonset
        .metadata
        .finalizers
        .iter()
        .any(|finalizer| finalizer == DAEMONSET_FINALIZER)
        && daemonset.metadata.deletion_timestamp.is_none()
    {
        daemonset
            .metadata
            .finalizers
            .push(DAEMONSET_FINALIZER.to_owned());
        persist_daemonset(ctx, &key, &mut daemonset, stored.resource_version).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let children = owned_workloads(ctx, &daemonset, namespace).await?;
    if daemonset.metadata.deletion_timestamp.is_some() {
        return finish_or_continue_deletion(ctx, &key, daemonset, &children).await;
    }

    let nodes = list_kind_prefix::<NodeRecord>(ctx, NODE_KIND).await?;
    let eligible: Vec<&NodeRecord> = nodes
        .iter()
        .filter(|node| node_is_eligible(node, &daemonset.spec.node_selector))
        .collect();
    let mut desired_names = Vec::new();
    for node in &eligible {
        desired_names.push(daemonset_child_name(
            &daemonset.metadata.name,
            &node.metadata.name,
        )?);
    }

    for child in &children {
        if !desired_names
            .iter()
            .any(|name| name == &child.metadata.name)
        {
            delete_owned_workload(ctx, child).await?;
        }
    }
    for node in &eligible {
        let child_name = daemonset_child_name(&daemonset.metadata.name, &node.metadata.name)?;
        if children.iter().any(|child| {
            child.metadata.name == child_name && child.metadata.deletion_timestamp.is_none()
        }) {
            continue;
        }
        create_child(ctx, &daemonset, namespace, &child_name, &node.metadata.name).await?;
    }
    let refreshed = owned_workloads(ctx, &daemonset, namespace).await?;
    write_status(ctx, &key, &daemonset, eligible.len(), refreshed.len()).await?;
    if refreshed.len() != eligible.len() {
        return Ok(ReconcileOutcome::Requeue);
    }
    Ok(ReconcileOutcome::Ok)
}

async fn create_child(
    ctx: &ReconcileContext,
    daemonset: &DaemonSet,
    namespace: &str,
    child_name: &str,
    node_name: &str,
) -> Result<()> {
    let key = namespaced_key(&ctx.keyspace, WORKLOAD_KIND, namespace, child_name)?;
    if ctx.store.get(&key).await?.is_some() {
        return Ok(());
    }
    let mut metadata = ObjectMeta::new(child_name.to_owned(), Some(namespace.to_owned()))?;
    metadata.labels = daemonset.spec.template.metadata.labels.clone();
    metadata.owner_references = vec![daemonset_owner_reference(daemonset)];
    let mut spec = daemonset.spec.template.spec.clone();
    spec.node_name = Some(node_name.to_owned());
    let workload = Workload {
        type_meta: workload_type_meta(),
        metadata,
        spec,
        status: None,
    };
    validate_workload_stored(&workload)?;
    match ctx
        .fenced
        .put(&key, encode(&workload)?, CompareAndSwap::MustNotExist)
        .await
    {
        Ok(_) => Ok(()),
        Err(err)
            if matches!(
                err.code(),
                rustora_core::ErrorCode::AlreadyExists
                    | rustora_core::ErrorCode::Conflict
                    | rustora_core::ErrorCode::FailedPrecondition
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

async fn finish_or_continue_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    daemonset: DaemonSet,
    children: &[Workload],
) -> Result<ReconcileOutcome> {
    if children.is_empty() {
        finish_daemonset_deletion(ctx, key, daemonset).await?;
        return Ok(ReconcileOutcome::Ok);
    }
    for child in children {
        delete_owned_workload(ctx, child).await?;
    }
    Ok(ReconcileOutcome::Requeue)
}

async fn finish_daemonset_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    mut daemonset: DaemonSet,
) -> Result<()> {
    daemonset
        .metadata
        .finalizers
        .retain(|finalizer| finalizer != DAEMONSET_FINALIZER);
    if daemonset.metadata.finalizers.is_empty() && daemonset.metadata.deletion_timestamp.is_some() {
        ctx.fenced
            .delete(key, daemonset.metadata.resource_version)
            .await?;
        return Ok(());
    }
    let expected = daemonset.metadata.resource_version;
    persist_daemonset(ctx, key, &mut daemonset, expected).await
}

async fn write_status(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    daemonset: &DaemonSet,
    desired: usize,
    current: usize,
) -> Result<()> {
    let status = DaemonSetStatus {
        observed_generation: daemonset.metadata.generation,
        desired_number_scheduled: u32::try_from(desired).unwrap_or(u32::MAX),
        current_number_scheduled: u32::try_from(current).unwrap_or(u32::MAX),
        number_available: u32::try_from(current).unwrap_or(u32::MAX),
        conditions: Vec::new(),
    };
    if daemonset.status.as_ref() == Some(&status) {
        return Ok(());
    }
    let mut next = daemonset.clone();
    next.status = Some(status);
    persist_daemonset(ctx, key, &mut next, daemonset.metadata.resource_version).await
}

async fn persist_daemonset(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    daemonset: &mut DaemonSet,
    expected: rustora_core::ResourceVersion,
) -> Result<()> {
    let rv = ctx
        .fenced
        .put(
            key,
            encode(daemonset)?,
            CompareAndSwap::ExpectedVersion(expected),
        )
        .await?;
    daemonset.metadata.resource_version = rv;
    Ok(())
}

async fn owned_workloads(
    ctx: &ReconcileContext,
    daemonset: &DaemonSet,
    namespace: &str,
) -> Result<Vec<Workload>> {
    let workloads = list_namespaced::<Workload>(ctx, WORKLOAD_KIND, namespace).await?;
    Ok(workloads
        .into_iter()
        .filter(|workload| owned_by_daemonset(&workload.metadata, daemonset.metadata.uid))
        .collect())
}

async fn delete_owned_workload(ctx: &ReconcileContext, workload: &Workload) -> Result<()> {
    let namespace = workload
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("Workload namespace is required"))?;
    let key = namespaced_key(
        &ctx.keyspace,
        WORKLOAD_KIND,
        namespace,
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
    ctx.fenced
        .put(
            &key,
            encode(&next)?,
            CompareAndSwap::ExpectedVersion(workload.metadata.resource_version),
        )
        .await?;
    Ok(())
}
