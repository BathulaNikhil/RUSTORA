//! `Job` controller. Creates owned Workloads and completes from durable child status.

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    JOB_FINALIZER, JOB_KIND, Job, JobStatus, ObjectMeta, Result, RustoraError, WORKLOAD_KIND,
    Workload, WorkloadPhase, job_child_name, job_owner_reference, owned_by_job,
    validate_job_stored, validate_workload_stored, workload_failed, workload_succeeded,
    workload_type_meta,
};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::catalog_io::{
    decode_stamped, encode, list_namespaced, namespaced_key, parse_catalog_key,
};
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

/// Reconciles native `Job` objects onto owned Workloads.
#[derive(Debug, Default, Clone, Copy)]
pub struct JobController;

impl JobController {
    /// Creates a `Job` controller.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for JobController {
    fn name(&self) -> &'static str {
        "job"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![
            keyspace.catalog_kind_prefix(JOB_KIND)?,
            keyspace.catalog_kind_prefix(WORKLOAD_KIND)?,
        ])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        match parsed.plural.as_str() {
            "jobs" => reconcile_job(ctx, &parsed.namespace, &parsed.name).await,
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
        && owner.kind == JOB_KIND
    {
        return reconcile_job(ctx, namespace, &owner.name).await;
    }
    Ok(ReconcileOutcome::Ok)
}

async fn reconcile_job(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = namespaced_key(&ctx.keyspace, JOB_KIND, namespace, name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let mut job: Job = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_job_stored(&job)?;
    if !job
        .metadata
        .finalizers
        .iter()
        .any(|finalizer| finalizer == JOB_FINALIZER)
        && job.metadata.deletion_timestamp.is_none()
    {
        job.metadata.finalizers.push(JOB_FINALIZER.to_owned());
        persist_job(ctx, &key, &mut job, stored.resource_version).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let children = owned_workloads(ctx, &job, namespace).await?;
    if job.metadata.deletion_timestamp.is_some() {
        return finish_or_continue_deletion(ctx, &key, job, &children).await;
    }

    let succeeded = count_phase(&children, workload_succeeded);
    let failed = count_phase(&children, workload_failed);
    if succeeded >= job.spec.completions {
        write_status(ctx, &key, &job, &children, true, false).await?;
        return Ok(ReconcileOutcome::Ok);
    }
    if failed > job.spec.backoff_limit {
        write_status(ctx, &key, &job, &children, false, true).await?;
        return Ok(ReconcileOutcome::Ok);
    }

    let active = children
        .iter()
        .filter(|child| {
            child.metadata.deletion_timestamp.is_none()
                && child.status.as_ref().is_none_or(|status| {
                    !workload_succeeded(status.phase) && !workload_failed(status.phase)
                })
        })
        .count();
    let remaining = job.spec.completions.saturating_sub(succeeded);
    let desired_active = job.spec.parallelism.min(remaining);
    if u32::try_from(active).unwrap_or(u32::MAX) < desired_active {
        create_missing_children(ctx, &job, namespace, &children, desired_active).await?;
        return Ok(ReconcileOutcome::Requeue);
    }
    if job.spec.template.spec.restart_policy == rustora_core::RestartPolicy::OnFailure {
        retry_failed_children(ctx, &children).await?;
    }
    write_status(ctx, &key, &job, &children, false, false).await?;
    Ok(ReconcileOutcome::Ok)
}

async fn create_missing_children(
    ctx: &ReconcileContext,
    job: &Job,
    namespace: &str,
    existing: &[Workload],
    desired_active: u32,
) -> Result<()> {
    let mut next_index = 0_u32;
    let mut active = existing
        .iter()
        .filter(|child| {
            child.metadata.deletion_timestamp.is_none()
                && child.status.as_ref().is_none_or(|status| {
                    !workload_succeeded(status.phase) && !workload_failed(status.phase)
                })
        })
        .count();
    while u32::try_from(active).unwrap_or(u32::MAX) < desired_active {
        let name = job_child_name(&job.metadata.name, next_index)?;
        next_index = next_index.saturating_add(1);
        if existing.iter().any(|child| child.metadata.name == name) {
            continue;
        }
        let key = namespaced_key(&ctx.keyspace, WORKLOAD_KIND, namespace, &name)?;
        if ctx.store.get(&key).await?.is_some() {
            continue;
        }
        let mut metadata = ObjectMeta::new(name, Some(namespace.to_owned()))?;
        metadata.labels = job.spec.template.metadata.labels.clone();
        metadata.annotations = job.spec.template.metadata.annotations.clone();
        metadata.owner_references = vec![job_owner_reference(job)];
        let workload = Workload {
            type_meta: workload_type_meta(),
            metadata,
            spec: job.spec.template.spec.clone(),
            status: None,
        };
        validate_workload_stored(&workload)?;
        match ctx
            .fenced
            .put(&key, encode(&workload)?, CompareAndSwap::MustNotExist)
            .await
        {
            Ok(_) => active = active.saturating_add(1),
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
        if next_index
            > job
                .spec
                .completions
                .saturating_add(job.spec.backoff_limit)
                .saturating_add(32)
        {
            return Err(RustoraError::new(
                rustora_core::ErrorCode::ResourceExhausted,
                "unable to allocate unique Job child names",
            ));
        }
    }
    Ok(())
}

async fn retry_failed_children(ctx: &ReconcileContext, children: &[Workload]) -> Result<()> {
    for child in children {
        let failed = child
            .status
            .as_ref()
            .is_some_and(|status| workload_failed(status.phase));
        if failed && child.metadata.deletion_timestamp.is_none() {
            delete_owned_workload(ctx, child).await?;
        }
    }
    Ok(())
}

async fn finish_or_continue_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    job: Job,
    children: &[Workload],
) -> Result<ReconcileOutcome> {
    if children.is_empty() {
        finish_job_deletion(ctx, key, job).await?;
        return Ok(ReconcileOutcome::Ok);
    }
    for child in children {
        delete_owned_workload(ctx, child).await?;
    }
    Ok(ReconcileOutcome::Requeue)
}

async fn finish_job_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    mut job: Job,
) -> Result<()> {
    job.metadata
        .finalizers
        .retain(|finalizer| finalizer != JOB_FINALIZER);
    if job.metadata.finalizers.is_empty() && job.metadata.deletion_timestamp.is_some() {
        ctx.fenced
            .delete(key, job.metadata.resource_version)
            .await?;
        return Ok(());
    }
    let expected = job.metadata.resource_version;
    persist_job(ctx, key, &mut job, expected).await
}

async fn write_status(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    job: &Job,
    children: &[Workload],
    complete: bool,
    failed: bool,
) -> Result<()> {
    let succeeded = count_phase(children, workload_succeeded);
    let failed_count = count_phase(children, workload_failed);
    let active = u32::try_from(
        children
            .iter()
            .filter(|child| child.metadata.deletion_timestamp.is_none())
            .count(),
    )
    .unwrap_or(u32::MAX)
    .saturating_sub(succeeded)
    .saturating_sub(failed_count);
    let now = Timestamp::now();
    let mut conditions = Vec::new();
    if complete {
        conditions.push(condition(
            "Complete",
            true,
            job.metadata.generation,
            now,
            "JobComplete",
        ));
    }
    if failed {
        conditions.push(condition(
            "Failed",
            true,
            job.metadata.generation,
            now,
            "BackoffLimitExceeded",
        ));
    }
    let status = JobStatus {
        observed_generation: job.metadata.generation,
        active,
        succeeded,
        failed: failed_count,
        conditions,
    };
    if job.status.as_ref().is_some_and(|current| {
        current.observed_generation >= status.observed_generation
            && current.active == status.active
            && current.succeeded == status.succeeded
            && current.failed == status.failed
            && current.conditions.len() == status.conditions.len()
    }) {
        return Ok(());
    }
    if job
        .status
        .as_ref()
        .is_some_and(|current| status.observed_generation < current.observed_generation)
    {
        return Ok(());
    }
    let mut next = job.clone();
    next.status = Some(status);
    persist_job(ctx, key, &mut next, job.metadata.resource_version).await
}

fn condition(
    r#type: &str,
    status: bool,
    generation: u64,
    now: Timestamp,
    reason: &str,
) -> rustora_core::Condition {
    rustora_core::Condition {
        r#type: r#type.to_owned(),
        status: if status {
            rustora_core::ConditionStatus::True
        } else {
            rustora_core::ConditionStatus::False
        },
        observed_generation: generation,
        last_transition_time: now,
        reason: reason.to_owned(),
        message: "durable child Workload status; not CRI exit codes".to_owned(),
    }
}

async fn persist_job(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    job: &mut Job,
    expected: rustora_core::ResourceVersion,
) -> Result<()> {
    let rv = ctx
        .fenced
        .put(key, encode(job)?, CompareAndSwap::ExpectedVersion(expected))
        .await?;
    job.metadata.resource_version = rv;
    Ok(())
}

async fn owned_workloads(
    ctx: &ReconcileContext,
    job: &Job,
    namespace: &str,
) -> Result<Vec<Workload>> {
    let workloads = list_namespaced::<Workload>(ctx, WORKLOAD_KIND, namespace).await?;
    Ok(workloads
        .into_iter()
        .filter(|workload| owned_by_job(&workload.metadata, job.metadata.uid))
        .collect())
}

fn count_phase(children: &[Workload], predicate: fn(WorkloadPhase) -> bool) -> u32 {
    u32::try_from(
        children
            .iter()
            .filter(|child| {
                child
                    .status
                    .as_ref()
                    .is_some_and(|status| predicate(status.phase))
            })
            .count(),
    )
    .unwrap_or(u32::MAX)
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
    let rv = ctx
        .fenced
        .put(
            &key,
            encode(&next)?,
            CompareAndSwap::ExpectedVersion(workload.metadata.resource_version),
        )
        .await?;
    next.metadata.resource_version = rv;
    Ok(())
}
