//! `CronJob` controller. Creates at most one `Job` per UTC tick.

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    CRONJOB_FINALIZER, CRONJOB_KIND, ConcurrencyPolicy, CronJob, CronJobStatus, JOB_KIND, Job,
    ObjectMeta, Result, cron_matches, cronjob_job_name, cronjob_owner_reference, job_type_meta,
    owned_by_cronjob, parse_cron_schedule, utc_minute_tick, validate_cronjob_stored,
    validate_job_stored,
};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::catalog_io::{
    decode_stamped, encode, list_namespaced, namespaced_key, parse_catalog_key,
};
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

/// Reconciles native `CronJob` objects onto owned Jobs.
#[derive(Debug, Default, Clone, Copy)]
pub struct CronJobController;

impl CronJobController {
    /// Creates a `CronJob` controller.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for CronJobController {
    fn name(&self) -> &'static str {
        "cronjob"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![
            keyspace.catalog_kind_prefix(CRONJOB_KIND)?,
            keyspace.catalog_kind_prefix(JOB_KIND)?,
        ])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        match parsed.plural.as_str() {
            "cronjobs" => reconcile_cronjob(ctx, &parsed.namespace, &parsed.name).await,
            "jobs" => reconcile_from_job(ctx, &parsed.namespace, &parsed.name).await,
            _ => Ok(ReconcileOutcome::Ok),
        }
    }
}

async fn reconcile_from_job(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = namespaced_key(&ctx.keyspace, JOB_KIND, namespace, name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let job: Job = decode_stamped(&stored.payload, stored.resource_version)?;
    if let Some(owner) = rustora_core::controller_owner(&job.metadata)
        && owner.kind == CRONJOB_KIND
    {
        return reconcile_cronjob(ctx, namespace, &owner.name).await;
    }
    Ok(ReconcileOutcome::Ok)
}

async fn reconcile_cronjob(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = namespaced_key(&ctx.keyspace, CRONJOB_KIND, namespace, name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let mut cronjob: CronJob = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_cronjob_stored(&cronjob)?;
    if !cronjob
        .metadata
        .finalizers
        .iter()
        .any(|finalizer| finalizer == CRONJOB_FINALIZER)
        && cronjob.metadata.deletion_timestamp.is_none()
    {
        cronjob
            .metadata
            .finalizers
            .push(CRONJOB_FINALIZER.to_owned());
        persist_cronjob(ctx, &key, &mut cronjob, stored.resource_version).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let jobs = owned_jobs(ctx, &cronjob, namespace).await?;
    if cronjob.metadata.deletion_timestamp.is_some() {
        return finish_or_continue_deletion(ctx, &key, cronjob, &jobs).await;
    }
    if cronjob.spec.suspend {
        write_status(ctx, &key, &cronjob, jobs.len(), None).await?;
        return Ok(ReconcileOutcome::Requeue);
    }

    let schedule = parse_cron_schedule(&cronjob.spec.schedule)?;
    let now = Timestamp::now();
    let (tick, tick_minutes) = utc_minute_tick(now)?;
    if !cron_matches(&schedule, tick)? {
        prune_history(ctx, &cronjob, &jobs).await?;
        write_status(ctx, &key, &cronjob, active_jobs(&jobs), None).await?;
        return Ok(ReconcileOutcome::Requeue);
    }
    if cronjob
        .status
        .as_ref()
        .and_then(|status| status.last_schedule_time)
        .is_some_and(|last| last >= tick)
    {
        prune_history(ctx, &cronjob, &jobs).await?;
        write_status(ctx, &key, &cronjob, active_jobs(&jobs), None).await?;
        return Ok(ReconcileOutcome::Ok);
    }
    if let Some(deadline) = cronjob.spec.starting_deadline_seconds {
        let age = now.as_second().saturating_sub(tick.as_second());
        if u64::try_from(age).unwrap_or(u64::MAX) > deadline {
            write_status(ctx, &key, &cronjob, active_jobs(&jobs), Some(tick)).await?;
            return Ok(ReconcileOutcome::Ok);
        }
    }

    let active = jobs
        .iter()
        .filter(|job| job.metadata.deletion_timestamp.is_none() && !job_finished(job))
        .count();
    match cronjob.spec.concurrency_policy {
        ConcurrencyPolicy::Forbid if active > 0 => {
            write_status(ctx, &key, &cronjob, active, Some(tick)).await?;
            return Ok(ReconcileOutcome::Ok);
        }
        ConcurrencyPolicy::Replace if active > 0 => {
            for job in &jobs {
                if job.metadata.deletion_timestamp.is_none() && !job_finished(job) {
                    delete_owned_job(ctx, job).await?;
                }
            }
            return Ok(ReconcileOutcome::Requeue);
        }
        ConcurrencyPolicy::Allow | ConcurrencyPolicy::Forbid | ConcurrencyPolicy::Replace => {}
    }

    create_tick_job(ctx, &cronjob, namespace, tick_minutes).await?;
    write_status(ctx, &key, &cronjob, active.saturating_add(1), Some(tick)).await?;
    Ok(ReconcileOutcome::Requeue)
}

async fn create_tick_job(
    ctx: &ReconcileContext,
    cronjob: &CronJob,
    namespace: &str,
    tick_minutes: u64,
) -> Result<()> {
    let name = cronjob_job_name(&cronjob.metadata.name, tick_minutes)?;
    let key = namespaced_key(&ctx.keyspace, JOB_KIND, namespace, &name)?;
    if ctx.store.get(&key).await?.is_some() {
        return Ok(());
    }
    let mut metadata = ObjectMeta::new(name, Some(namespace.to_owned()))?;
    metadata.owner_references = vec![cronjob_owner_reference(cronjob)];
    metadata
        .finalizers
        .push(rustora_core::JOB_FINALIZER.to_owned());
    let job = Job {
        type_meta: job_type_meta(),
        metadata,
        spec: cronjob.spec.job_template.clone(),
        status: None,
    };
    validate_job_stored(&job)?;
    match ctx
        .fenced
        .put(&key, encode(&job)?, CompareAndSwap::MustNotExist)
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

async fn prune_history(ctx: &ReconcileContext, cronjob: &CronJob, jobs: &[Job]) -> Result<()> {
    let mut successful: Vec<&Job> = jobs.iter().filter(|job| job_succeeded(job)).collect();
    let mut failed: Vec<&Job> = jobs.iter().filter(|job| job_failed(job)).collect();
    successful.sort_by_key(|job| job.metadata.created_at);
    failed.sort_by_key(|job| job.metadata.created_at);
    trim_jobs(
        ctx,
        &successful,
        cronjob.spec.successful_jobs_history_limit as usize,
    )
    .await?;
    trim_jobs(
        ctx,
        &failed,
        cronjob.spec.failed_jobs_history_limit as usize,
    )
    .await
}

async fn trim_jobs(ctx: &ReconcileContext, jobs: &[&Job], limit: usize) -> Result<()> {
    if jobs.len() <= limit {
        return Ok(());
    }
    for job in jobs.iter().take(jobs.len().saturating_sub(limit)) {
        delete_owned_job(ctx, job).await?;
    }
    Ok(())
}

async fn finish_or_continue_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    cronjob: CronJob,
    jobs: &[Job],
) -> Result<ReconcileOutcome> {
    if jobs.is_empty() {
        finish_cronjob_deletion(ctx, key, cronjob).await?;
        return Ok(ReconcileOutcome::Ok);
    }
    for job in jobs {
        delete_owned_job(ctx, job).await?;
    }
    Ok(ReconcileOutcome::Requeue)
}

async fn finish_cronjob_deletion(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    mut cronjob: CronJob,
) -> Result<()> {
    cronjob
        .metadata
        .finalizers
        .retain(|finalizer| finalizer != CRONJOB_FINALIZER);
    if cronjob.metadata.finalizers.is_empty() && cronjob.metadata.deletion_timestamp.is_some() {
        ctx.fenced
            .delete(key, cronjob.metadata.resource_version)
            .await?;
        return Ok(());
    }
    let expected = cronjob.metadata.resource_version;
    persist_cronjob(ctx, key, &mut cronjob, expected).await
}

async fn write_status(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    cronjob: &CronJob,
    active: usize,
    last_schedule_time: Option<Timestamp>,
) -> Result<()> {
    let last = last_schedule_time.or_else(|| {
        cronjob
            .status
            .as_ref()
            .and_then(|status| status.last_schedule_time)
    });
    let status = CronJobStatus {
        observed_generation: cronjob.metadata.generation,
        last_schedule_time: last,
        active: u32::try_from(active).unwrap_or(u32::MAX),
        conditions: Vec::new(),
    };
    if cronjob.status.as_ref() == Some(&status) {
        return Ok(());
    }
    if cronjob
        .status
        .as_ref()
        .is_some_and(|current| status.observed_generation < current.observed_generation)
    {
        return Ok(());
    }
    let mut next = cronjob.clone();
    next.status = Some(status);
    persist_cronjob(ctx, key, &mut next, cronjob.metadata.resource_version).await
}

async fn persist_cronjob(
    ctx: &ReconcileContext,
    key: &rustora_state::ResourceKey,
    cronjob: &mut CronJob,
    expected: rustora_core::ResourceVersion,
) -> Result<()> {
    let rv = ctx
        .fenced
        .put(
            key,
            encode(cronjob)?,
            CompareAndSwap::ExpectedVersion(expected),
        )
        .await?;
    cronjob.metadata.resource_version = rv;
    Ok(())
}

async fn owned_jobs(
    ctx: &ReconcileContext,
    cronjob: &CronJob,
    namespace: &str,
) -> Result<Vec<Job>> {
    let jobs = list_namespaced::<Job>(ctx, JOB_KIND, namespace).await?;
    Ok(jobs
        .into_iter()
        .filter(|job| owned_by_cronjob(&job.metadata, cronjob.metadata.uid))
        .collect())
}

fn active_jobs(jobs: &[Job]) -> usize {
    jobs.iter()
        .filter(|job| job.metadata.deletion_timestamp.is_none() && !job_finished(job))
        .count()
}

fn job_succeeded(job: &Job) -> bool {
    job.status.as_ref().is_some_and(|status| {
        status
            .conditions
            .iter()
            .any(|condition| condition.r#type == "Complete")
    })
}

fn job_failed(job: &Job) -> bool {
    job.status.as_ref().is_some_and(|status| {
        status
            .conditions
            .iter()
            .any(|condition| condition.r#type == "Failed")
    })
}

fn job_finished(job: &Job) -> bool {
    job_succeeded(job) || job_failed(job)
}

async fn delete_owned_job(ctx: &ReconcileContext, job: &Job) -> Result<()> {
    let namespace =
        job.metadata.namespace.as_deref().ok_or_else(|| {
            rustora_core::RustoraError::invalid_argument("Job namespace is required")
        })?;
    let key = namespaced_key(&ctx.keyspace, JOB_KIND, namespace, &job.metadata.name)?;
    if job.metadata.finalizers.is_empty() {
        ctx.fenced
            .delete(&key, job.metadata.resource_version)
            .await?;
        return Ok(());
    }
    if job.metadata.deletion_timestamp.is_some() {
        return Ok(());
    }
    let mut next = job.clone();
    next.metadata.deletion_timestamp = Some(Timestamp::now());
    ctx.fenced
        .put(
            &key,
            encode(&next)?,
            CompareAndSwap::ExpectedVersion(job.metadata.resource_version),
        )
        .await?;
    Ok(())
}
