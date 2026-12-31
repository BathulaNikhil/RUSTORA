//! `StatefulSet` identity controller. Stable ordinals and ordered create/delete.

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    ObjectMeta, Result, RustoraError, STATEFULSET_FINALIZER, STATEFULSET_KIND,
    STATEFULSET_ORDINAL_ANNOTATION, StatefulSet, StatefulSetStatus, WORKLOAD_KIND, Workload,
    owned_by_statefulset, statefulset_ordinal_name, statefulset_owner_reference,
    validate_statefulset_stored, validate_workload_stored, workload_type_meta,
};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::catalog_io::{
    decode_stamped, encode, list_namespaced, namespaced_key, parse_catalog_key,
};
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

/// Reconciles native `StatefulSet` identity ordinals.
#[derive(Debug, Default, Clone, Copy)]
pub struct StatefulSetController;

impl StatefulSetController {
    /// Creates a `StatefulSet` controller.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for StatefulSetController {
    fn name(&self) -> &'static str {
        "statefulset"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![
            keyspace.catalog_kind_prefix(STATEFULSET_KIND)?,
            keyspace.catalog_kind_prefix(WORKLOAD_KIND)?,
        ])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        match parsed.plural.as_str() {
            "statefulsets" => reconcile_statefulset(ctx, &parsed.namespace, &parsed.name).await,
            "workloads" => reconcile_from_workload(ctx, &parsed.namespace, &parsed.name).await,
            _ => Ok(ReconcileOutcome::Ok),
        }
    }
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
        && owner.kind == STATEFULSET_KIND
    {
        return reconcile_statefulset(ctx, namespace, &owner.name).await;
    }
    Ok(ReconcileOutcome::Ok)
}

async fn reconcile_statefulset(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = namespaced_key(&ctx.keyspace, STATEFULSET_KIND, namespace, name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let mut statefulset: StatefulSet = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_statefulset_stored(&statefulset)?;
    if !statefulset
        .metadata
        .finalizers
        .iter()
        .any(|finalizer| finalizer == STATEFULSET_FINALIZER)
        && statefulset.metadata.deletion_timestamp.is_none()
    {
        statefulset
            .metadata
            .finalizers
            .push(STATEFULSET_FINALIZER.to_owned());
        persist_statefulset(ctx, &key, &mut statefulset, stored.resource_version).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let children = owned_workloads(ctx, &statefulset, namespace).await?;
    if statefulset.metadata.deletion_timestamp.is_some() {
        return ordered_delete(ctx, &key, statefulset, &children, 0).await;
    }

    let desired = statefulset.spec.replicas;
    if let Some(missing) = next_missing_ordinal(&statefulset, &children, desired)? {
        if missing > 0 {
            let previous = statefulset_ordinal_name(&statefulset.metadata.name, missing - 1)?;
            if !children.iter().any(|child| {
                child.metadata.name == previous && child.metadata.deletion_timestamp.is_none()
            }) {
                return Ok(ReconcileOutcome::Requeue);
            }
        }
        create_ordinal(ctx, &statefulset, namespace, missing).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    if let Some(extra) = highest_extra_ordinal(&statefulset, &children, desired) {
        let extra_name = statefulset_ordinal_name(&statefulset.metadata.name, extra)?;
        if extra + 1 < highest_present(&statefulset, &children) {
            return Ok(ReconcileOutcome::Requeue);
        }
        if let Some(child) = children
            .iter()
            .find(|child| child.metadata.name == extra_name)
        {
            delete_owned_workload(ctx, child).await?;
        }
        return Ok(ReconcileOutcome::Requeue);
    }

    write_status(ctx, &key, &statefulset, children.len()).await?;
    Ok(ReconcileOutcome::Ok)
}

async fn ordered_delete(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    statefulset: StatefulSet,
    children: &[Workload],
    _keep: u32,
) -> Result<ReconcileOutcome> {
    if children.is_empty() {
        finish_statefulset_deletion(ctx, key, statefulset).await?;
        return Ok(ReconcileOutcome::Ok);
    }
    let highest = highest_present(&statefulset, children);
    let name = statefulset_ordinal_name(&statefulset.metadata.name, highest)?;
    if let Some(child) = children.iter().find(|child| child.metadata.name == name) {
        delete_owned_workload(ctx, child).await?;
    }
    Ok(ReconcileOutcome::Requeue)
}

fn next_missing_ordinal(
    statefulset: &StatefulSet,
    children: &[Workload],
    desired: u32,
) -> Result<Option<u32>> {
    for ordinal in 0..desired {
        let name = statefulset_ordinal_name(&statefulset.metadata.name, ordinal)?;
        if !children
            .iter()
            .any(|child| child.metadata.name == name && child.metadata.deletion_timestamp.is_none())
        {
            return Ok(Some(ordinal));
        }
    }
    Ok(None)
}

fn highest_present(statefulset: &StatefulSet, children: &[Workload]) -> u32 {
    let mut highest = 0_u32;
    let mut found = false;
    for child in children {
        if let Some(ordinal) = ordinal_of(statefulset, child) {
            highest = highest.max(ordinal);
            found = true;
        }
    }
    if found { highest } else { 0 }
}

fn highest_extra_ordinal(
    statefulset: &StatefulSet,
    children: &[Workload],
    desired: u32,
) -> Option<u32> {
    let mut extra = None;
    for child in children {
        if let Some(ordinal) = ordinal_of(statefulset, child)
            && ordinal >= desired
        {
            extra = Some(extra.map_or(ordinal, |current: u32| current.max(ordinal)));
        }
    }
    extra
}

fn ordinal_of(statefulset: &StatefulSet, child: &Workload) -> Option<u32> {
    let prefix = format!("{}-", statefulset.metadata.name);
    let suffix = child.metadata.name.strip_prefix(&prefix)?;
    suffix.parse::<u32>().ok()
}

async fn create_ordinal(
    ctx: &ReconcileContext,
    statefulset: &StatefulSet,
    namespace: &str,
    ordinal: u32,
) -> Result<()> {
    let name = statefulset_ordinal_name(&statefulset.metadata.name, ordinal)?;
    let key = namespaced_key(&ctx.keyspace, WORKLOAD_KIND, namespace, &name)?;
    if ctx.store.get(&key).await?.is_some() {
        return Ok(());
    }
    let mut metadata = ObjectMeta::new(name, Some(namespace.to_owned()))?;
    metadata.labels = statefulset.spec.template.metadata.labels.clone();
    metadata.annotations.insert(
        STATEFULSET_ORDINAL_ANNOTATION.to_owned(),
        ordinal.to_string(),
    );
    metadata.owner_references = vec![statefulset_owner_reference(statefulset)];
    let workload = Workload {
        type_meta: workload_type_meta(),
        metadata,
        spec: statefulset.spec.template.spec.clone(),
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

async fn finish_statefulset_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    mut statefulset: StatefulSet,
) -> Result<()> {
    statefulset
        .metadata
        .finalizers
        .retain(|finalizer| finalizer != STATEFULSET_FINALIZER);
    if statefulset.metadata.finalizers.is_empty()
        && statefulset.metadata.deletion_timestamp.is_some()
    {
        ctx.fenced
            .delete(key, statefulset.metadata.resource_version)
            .await?;
        return Ok(());
    }
    let expected = statefulset.metadata.resource_version;
    persist_statefulset(ctx, key, &mut statefulset, expected).await
}

async fn write_status(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    statefulset: &StatefulSet,
    replicas: usize,
) -> Result<()> {
    let count = u32::try_from(replicas).unwrap_or(u32::MAX);
    let status = StatefulSetStatus {
        observed_generation: statefulset.metadata.generation,
        replicas: count,
        ready_replicas: count,
        current_replicas: count,
        conditions: Vec::new(),
    };
    if statefulset.status.as_ref().is_some_and(|current| {
        current.observed_generation >= status.observed_generation
            && current.replicas == status.replicas
            && current.ready_replicas == status.ready_replicas
            && current.current_replicas == status.current_replicas
    }) {
        return Ok(());
    }
    if statefulset
        .status
        .as_ref()
        .is_some_and(|current| status.observed_generation < current.observed_generation)
    {
        return Ok(());
    }
    let mut next = statefulset.clone();
    next.status = Some(status);
    persist_statefulset(ctx, key, &mut next, statefulset.metadata.resource_version).await
}

async fn persist_statefulset(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    statefulset: &mut StatefulSet,
    expected: rustora_core::ResourceVersion,
) -> Result<()> {
    let rv = ctx
        .fenced
        .put(
            key,
            encode(statefulset)?,
            CompareAndSwap::ExpectedVersion(expected),
        )
        .await?;
    statefulset.metadata.resource_version = rv;
    Ok(())
}

async fn owned_workloads(
    ctx: &ReconcileContext,
    statefulset: &StatefulSet,
    namespace: &str,
) -> Result<Vec<Workload>> {
    let workloads = list_namespaced::<Workload>(ctx, WORKLOAD_KIND, namespace).await?;
    Ok(workloads
        .into_iter()
        .filter(|workload| owned_by_statefulset(&workload.metadata, statefulset.metadata.uid))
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
