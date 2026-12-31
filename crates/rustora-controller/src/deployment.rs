//! `Deployment` controller. Owns `ReplicaSet` objects and performs basic native rolling update.

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    DEPLOYMENT_FINALIZER, DEPLOYMENT_KIND, DEPLOYMENT_REVISION_ANNOTATION, Deployment,
    DeploymentStatus, ObjectMeta, REPLICASET_KIND, ReplicaSet, ReplicaSetSpec, Result,
    RustoraError, WORKLOAD_KIND, Workload, catalog_by_kind, controller_owner,
    deployment_child_selector, deployment_child_template_labels, deployment_owner_reference,
    deployment_replicaset_name, deployment_template_hash, owned_by_deployment,
    replicaset_type_meta, validate_deployment_stored, validate_replicaset_stored,
};
use rustora_state::{CompareAndSwap, Keyspace};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};
use crate::informer::list_snapshot;

/// Reconciles native `Deployment` objects onto owned `ReplicaSet` objects.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeploymentController;

impl DeploymentController {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for DeploymentController {
    fn name(&self) -> &'static str {
        "deployment"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![
            keyspace.catalog_kind_prefix(DEPLOYMENT_KIND)?,
            keyspace.catalog_kind_prefix(REPLICASET_KIND)?,
            keyspace.catalog_kind_prefix(WORKLOAD_KIND)?,
        ])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        match parsed.plural.as_str() {
            "deployments" => reconcile_deployment(ctx, &parsed.namespace, &parsed.name).await,
            "replicasets" => reconcile_from_replicaset(ctx, &parsed.namespace, &parsed.name).await,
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

async fn reconcile_from_replicaset(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = ctx
        .keyspace
        .catalog_resource_key(REPLICASET_KIND, Some(namespace), name)?;
    if let Some(stored) = ctx.store.get(&key).await? {
        let replicaset: ReplicaSet = decode(&stored.payload)?;
        if let Some(owner) = controller_owner(&replicaset.metadata)
            && owner.kind == DEPLOYMENT_KIND
        {
            return reconcile_deployment(ctx, namespace, &owner.name).await;
        }
    }
    Ok(ReconcileOutcome::Ok)
}

async fn reconcile_from_workload(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = ctx
        .keyspace
        .catalog_resource_key(WORKLOAD_KIND, Some(namespace), name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let workload: Workload = decode(&stored.payload)?;
    let Some(owner) = controller_owner(&workload.metadata) else {
        return Ok(ReconcileOutcome::Ok);
    };
    if owner.kind != REPLICASET_KIND {
        return Ok(ReconcileOutcome::Ok);
    }
    reconcile_from_replicaset(ctx, namespace, &owner.name).await
}

#[allow(clippy::too_many_lines)]
async fn reconcile_deployment(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = ctx
        .keyspace
        .catalog_resource_key(DEPLOYMENT_KIND, Some(namespace), name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let mut deployment: Deployment = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_deployment_stored(&deployment)?;

    if !deployment
        .metadata
        .finalizers
        .iter()
        .any(|finalizer| finalizer == DEPLOYMENT_FINALIZER)
        && deployment.metadata.deletion_timestamp.is_none()
    {
        deployment
            .metadata
            .finalizers
            .push(DEPLOYMENT_FINALIZER.to_owned());
        persist_deployment(ctx, &key, &mut deployment, stored.resource_version).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let hash = deployment_template_hash(&deployment.spec.template)?;
    let rs_name = deployment_replicaset_name(&deployment.metadata.name, &hash)?;
    let mut replicasets = owned_replicasets(ctx, &deployment, namespace).await?;

    if deployment.metadata.deletion_timestamp.is_some() {
        return finish_or_continue_deletion(ctx, &key, deployment, &replicasets).await;
    }

    if replicasets
        .iter()
        .all(|replicaset| replicaset.metadata.name != rs_name)
    {
        create_child_replicaset(ctx, &deployment, namespace, &rs_name, &hash, &replicasets).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let workloads = list_kind::<Workload>(ctx, WORKLOAD_KIND, namespace).await?;
    let progressed = apply_rolling_targets(ctx, &deployment, &mut replicasets, &workloads).await?;
    if progressed {
        return Ok(ReconcileOutcome::Requeue);
    }

    prune_revision_history(ctx, &deployment, &replicasets, &rs_name).await?;
    write_status_if_needed(ctx, &key, &deployment, &replicasets, &workloads, &hash).await?;
    Ok(ReconcileOutcome::Ok)
}

async fn finish_or_continue_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    deployment: Deployment,
    replicasets: &[ReplicaSet],
) -> Result<ReconcileOutcome> {
    if replicasets.is_empty() {
        finish_deployment_deletion(ctx, key, deployment).await?;
        return Ok(ReconcileOutcome::Ok);
    }
    for replicaset in replicasets {
        if replicaset.metadata.deletion_timestamp.is_some() {
            continue;
        }
        if replicaset.spec.replicas != 0 {
            let mut next = replicaset.clone();
            next.spec.replicas = 0;
            next.metadata.generation =
                rustora_core::resource::next_generation(replicaset.metadata.generation, true)?;
            persist_replicaset(ctx, &mut next).await?;
            continue;
        }
        delete_owned_replicaset(ctx, replicaset).await?;
    }
    Ok(ReconcileOutcome::Requeue)
}

async fn create_child_replicaset(
    ctx: &ReconcileContext,
    deployment: &Deployment,
    namespace: &str,
    rs_name: &str,
    hash: &str,
    existing: &[ReplicaSet],
) -> Result<()> {
    let key = ctx
        .keyspace
        .catalog_resource_key(REPLICASET_KIND, Some(namespace), rs_name)?;
    if ctx.store.get(&key).await?.is_some() {
        return Ok(());
    }
    let revision = next_revision(existing);
    let initial_replicas = if existing.is_empty() {
        deployment.spec.replicas
    } else {
        0
    };
    let mut metadata = ObjectMeta::new(rs_name.to_owned(), Some(namespace.to_owned()))?;
    metadata.labels = deployment_child_template_labels(deployment, hash);
    metadata.annotations.insert(
        DEPLOYMENT_REVISION_ANNOTATION.to_owned(),
        revision.to_string(),
    );
    metadata.owner_references = vec![deployment_owner_reference(deployment)];
    metadata
        .finalizers
        .push(rustora_core::REPLICASET_FINALIZER.to_owned());
    let mut template = deployment.spec.template.clone();
    template.metadata.labels = deployment_child_template_labels(deployment, hash);
    let replicaset = ReplicaSet {
        type_meta: replicaset_type_meta(),
        metadata,
        spec: ReplicaSetSpec {
            replicas: initial_replicas,
            selector: deployment_child_selector(deployment, hash),
            template,
        },
        status: None,
    };
    validate_replicaset_stored(&replicaset)?;
    let payload = encode(&replicaset)?;
    match ctx
        .fenced
        .put(&key, payload, CompareAndSwap::MustNotExist)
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

async fn apply_rolling_targets(
    ctx: &ReconcileContext,
    deployment: &Deployment,
    replicasets: &mut [ReplicaSet],
    workloads: &[Workload],
) -> Result<bool> {
    let hash = deployment_template_hash(&deployment.spec.template)?;
    let current_name = deployment_replicaset_name(&deployment.metadata.name, &hash)?;
    let desired = deployment.spec.replicas;
    let surge = deployment.spec.strategy.rolling_update.max_surge;
    let unavailable = deployment.spec.strategy.rolling_update.max_unavailable;
    let max_total = desired.saturating_add(surge);

    let Some(current_index) = replicasets
        .iter()
        .position(|replicaset| replicaset.metadata.name == current_name)
    else {
        return Ok(true);
    };

    let old_replicas: u32 = replicasets
        .iter()
        .filter(|replicaset| replicaset.metadata.name != current_name)
        .map(|replicaset| replicaset.spec.replicas)
        .sum();
    let current_available = child_count(&replicasets[current_index], workloads);
    let old_available: u32 = replicasets
        .iter()
        .filter(|replicaset| replicaset.metadata.name != current_name)
        .map(|replicaset| child_count(replicaset, workloads))
        .sum();

    let mut changed = false;
    let current_target = desired.min(max_total.saturating_sub(old_replicas));
    if replicasets[current_index].spec.replicas != current_target {
        scale_replicaset(ctx, &mut replicasets[current_index], current_target).await?;
        changed = true;
    }

    if changed {
        return Ok(true);
    }

    if old_replicas == 0 {
        if replicasets[current_index].spec.replicas != desired {
            scale_replicaset(ctx, &mut replicasets[current_index], desired).await?;
            return Ok(true);
        }
        return Ok(false);
    }

    let available = current_available.saturating_add(old_available);
    let min_available = desired.saturating_sub(unavailable);
    if current_available >= replicasets[current_index].spec.replicas
        && available > min_available
        && let Some(old) = replicasets.iter_mut().find(|replicaset| {
            replicaset.metadata.name != current_name && replicaset.spec.replicas > 0
        })
    {
        let next = old.spec.replicas.saturating_sub(1);
        scale_replicaset(ctx, old, next).await?;
        return Ok(true);
    }

    Ok(current_available < replicasets[current_index].spec.replicas
        || old_available > 0
        || replicasets[current_index].spec.replicas < desired)
}

async fn prune_revision_history(
    ctx: &ReconcileContext,
    deployment: &Deployment,
    replicasets: &[ReplicaSet],
    current_name: &str,
) -> Result<()> {
    let mut historical: Vec<&ReplicaSet> = replicasets
        .iter()
        .filter(|replicaset| {
            replicaset.metadata.name != current_name
                && replicaset.spec.replicas == 0
                && replicaset.metadata.deletion_timestamp.is_none()
        })
        .collect();
    historical.sort_by_key(|replicaset| revision_of(replicaset));
    let limit = deployment.spec.revision_history_limit as usize;
    if historical.len() <= limit {
        return Ok(());
    }
    let extra = historical.len().saturating_sub(limit);
    for replicaset in historical.into_iter().take(extra) {
        delete_owned_replicaset(ctx, replicaset).await?;
    }
    Ok(())
}

async fn write_status_if_needed(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    deployment: &Deployment,
    replicasets: &[ReplicaSet],
    workloads: &[Workload],
    hash: &str,
) -> Result<()> {
    let current_name = deployment_replicaset_name(&deployment.metadata.name, hash)?;
    let replicas = replicasets
        .iter()
        .map(|replicaset| child_count(replicaset, workloads))
        .sum();
    let updated = replicasets
        .iter()
        .find(|replicaset| replicaset.metadata.name == current_name)
        .map_or(0, |replicaset| child_count(replicaset, workloads));
    let progressing = updated != deployment.spec.replicas
        || replicasets.iter().any(|replicaset| {
            replicaset.metadata.name != current_name && replicaset.spec.replicas > 0
        });
    let available = updated >= deployment.spec.replicas && !progressing;
    let now = Timestamp::now();
    let status = DeploymentStatus {
        observed_generation: deployment.metadata.generation,
        replicas,
        updated_replicas: updated,
        ready_replicas: replicas,
        available_replicas: if available { updated } else { 0 },
        conditions: vec![
            rustora_core::Condition {
                r#type: "Progressing".to_owned(),
                status: if progressing {
                    rustora_core::ConditionStatus::True
                } else {
                    rustora_core::ConditionStatus::False
                },
                observed_generation: deployment.metadata.generation,
                last_transition_time: now,
                reason: if progressing {
                    "RollingUpdate".to_owned()
                } else {
                    "NewReplicaSetAvailable".to_owned()
                },
                message: "child-object lifecycle counts; not CRI readiness".to_owned(),
            },
            rustora_core::Condition {
                r#type: "Available".to_owned(),
                status: if available {
                    rustora_core::ConditionStatus::True
                } else {
                    rustora_core::ConditionStatus::False
                },
                observed_generation: deployment.metadata.generation,
                last_transition_time: now,
                reason: if available {
                    "MinimumReplicasAvailable".to_owned()
                } else {
                    "MinimumReplicasUnavailable".to_owned()
                },
                message: "child-object lifecycle counts; not CRI readiness".to_owned(),
            },
        ],
    };
    let mut status = status;
    if let Some(current) = &deployment.status {
        for condition in &mut status.conditions {
            if let Some(previous) = current
                .conditions
                .iter()
                .find(|item| item.r#type == condition.r#type)
                && previous.status == condition.status
                && previous.reason == condition.reason
                && previous.observed_generation == condition.observed_generation
            {
                condition.last_transition_time = previous.last_transition_time;
            }
        }
        if current.observed_generation == status.observed_generation
            && current.replicas == status.replicas
            && current.updated_replicas == status.updated_replicas
            && current.ready_replicas == status.ready_replicas
            && current.available_replicas == status.available_replicas
            && current.conditions.len() == status.conditions.len()
            && current
                .conditions
                .iter()
                .zip(status.conditions.iter())
                .all(|(left, right)| {
                    left.r#type == right.r#type
                        && left.status == right.status
                        && left.reason == right.reason
                        && left.observed_generation == right.observed_generation
                })
        {
            return Ok(());
        }
        if status.observed_generation < current.observed_generation {
            return Ok(());
        }
    }
    let mut next = deployment.clone();
    next.status = Some(status);
    persist_deployment(ctx, key, &mut next, deployment.metadata.resource_version).await
}

async fn scale_replicaset(
    ctx: &ReconcileContext,
    replicaset: &mut ReplicaSet,
    replicas: u32,
) -> Result<()> {
    if replicaset.spec.replicas == replicas {
        return Ok(());
    }
    replicaset.spec.replicas = replicas;
    replicaset.metadata.generation =
        rustora_core::resource::next_generation(replicaset.metadata.generation, true)?;
    persist_replicaset(ctx, replicaset).await
}

async fn delete_owned_replicaset(ctx: &ReconcileContext, replicaset: &ReplicaSet) -> Result<()> {
    let namespace = replicaset
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("ReplicaSet namespace is required"))?;
    let key = ctx.keyspace.catalog_resource_key(
        REPLICASET_KIND,
        Some(namespace),
        &replicaset.metadata.name,
    )?;
    if replicaset.metadata.finalizers.is_empty() {
        ctx.fenced
            .delete(&key, replicaset.metadata.resource_version)
            .await?;
        return Ok(());
    }
    if replicaset.metadata.deletion_timestamp.is_some() {
        return Ok(());
    }
    let mut next = replicaset.clone();
    next.metadata.deletion_timestamp = Some(Timestamp::now());
    persist_replicaset(ctx, &mut next).await
}

async fn finish_deployment_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    mut deployment: Deployment,
) -> Result<()> {
    deployment
        .metadata
        .finalizers
        .retain(|finalizer| finalizer != DEPLOYMENT_FINALIZER);
    if deployment.metadata.finalizers.is_empty() && deployment.metadata.deletion_timestamp.is_some()
    {
        ctx.fenced
            .delete(key, deployment.metadata.resource_version)
            .await?;
        return Ok(());
    }
    let expected = deployment.metadata.resource_version;
    persist_deployment(ctx, key, &mut deployment, expected).await
}

async fn persist_deployment(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    deployment: &mut Deployment,
    expected: rustora_core::ResourceVersion,
) -> Result<()> {
    let payload = encode(deployment)?;
    let rv = ctx
        .fenced
        .put(key, payload, CompareAndSwap::ExpectedVersion(expected))
        .await?;
    deployment.metadata.resource_version = rv;
    Ok(())
}

async fn persist_replicaset(ctx: &ReconcileContext, replicaset: &mut ReplicaSet) -> Result<()> {
    let namespace = replicaset
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("ReplicaSet namespace is required"))?
        .to_owned();
    let key = ctx.keyspace.catalog_resource_key(
        REPLICASET_KIND,
        Some(&namespace),
        &replicaset.metadata.name,
    )?;
    let payload = encode(replicaset)?;
    let rv = ctx
        .fenced
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(replicaset.metadata.resource_version),
        )
        .await?;
    replicaset.metadata.resource_version = rv;
    Ok(())
}

async fn owned_replicasets(
    ctx: &ReconcileContext,
    deployment: &Deployment,
    namespace: &str,
) -> Result<Vec<ReplicaSet>> {
    let replicasets = list_kind::<ReplicaSet>(ctx, REPLICASET_KIND, namespace).await?;
    Ok(replicasets
        .into_iter()
        .filter(|replicaset| owned_by_deployment(&replicaset.metadata, deployment.metadata.uid))
        .collect())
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

fn child_count(replicaset: &ReplicaSet, workloads: &[Workload]) -> u32 {
    let count = workloads
        .iter()
        .filter(|workload| {
            rustora_core::owned_by_replicaset(&workload.metadata, replicaset.metadata.uid)
                && workload.metadata.deletion_timestamp.is_none()
        })
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn next_revision(existing: &[ReplicaSet]) -> u64 {
    existing
        .iter()
        .map(revision_of)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

fn revision_of(replicaset: &ReplicaSet) -> u64 {
    replicaset
        .metadata
        .annotations
        .get(DEPLOYMENT_REVISION_ANNOTATION)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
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
