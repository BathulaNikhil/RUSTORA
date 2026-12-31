//! Injected probe condition controller. Live probe execution is not claimed.

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    Condition, ConditionStatus, ProbeResult, Result, WORKLOAD_KIND, Workload,
    validate_workload_stored,
};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::catalog_io::{decode_stamped, encode, namespaced_key, parse_catalog_key};
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

const PROBE_RESULT_ANNOTATION: &str = "probe.rustora.io/injected-result";

/// Applies injected probe results onto Workload Ready conditions.
#[derive(Debug, Default, Clone, Copy)]
pub struct WorkloadProbeController;

impl WorkloadProbeController {
    /// Creates a probe condition controller.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for WorkloadProbeController {
    fn name(&self) -> &'static str {
        "workload-probe"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![keyspace.catalog_kind_prefix(WORKLOAD_KIND)?])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        if parsed.plural != "workloads" {
            return Ok(ReconcileOutcome::Ok);
        }
        reconcile_workload(ctx, &parsed.namespace, &parsed.name).await
    }
}

async fn reconcile_workload(
    ctx: &ReconcileContext,
    namespace: &str,
    name: &str,
) -> Result<ReconcileOutcome> {
    let key = namespaced_key(&ctx.keyspace, WORKLOAD_KIND, namespace, name)?;
    let Some(stored) = ctx.store.get(&key).await? else {
        return Ok(ReconcileOutcome::Ok);
    };
    let mut workload: Workload = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_workload_stored(&workload)?;
    let has_probe = workload.spec.containers.iter().any(|container| {
        container.liveness_probe.is_some()
            || container.readiness_probe.is_some()
            || container.startup_probe.is_some()
    });
    if !has_probe {
        return Ok(ReconcileOutcome::Ok);
    }
    let injected = workload
        .metadata
        .annotations
        .get(PROBE_RESULT_ANNOTATION)
        .map(String::as_str);
    let result = match injected {
        Some("Success") => ProbeResult::Success,
        Some("Failure") => ProbeResult::Failure,
        _ => ProbeResult::Unknown,
    };
    let mut status = workload.status.clone().unwrap_or_default();
    if let Some(current) = workload.status.as_ref()
        && current.observed_generation > workload.metadata.generation
    {
        return Ok(ReconcileOutcome::Ok);
    }
    let stale_ready = workload.status.as_ref().is_some_and(|current| {
        current.observed_generation < workload.metadata.generation
            && current
                .conditions
                .iter()
                .any(|item| item.r#type == "Ready" && item.status == ConditionStatus::True)
    });
    let ready = result == ProbeResult::Success && !stale_ready;
    let condition = Condition {
        r#type: "Ready".to_owned(),
        status: if ready {
            ConditionStatus::True
        } else {
            ConditionStatus::False
        },
        observed_generation: workload.metadata.generation,
        last_transition_time: Timestamp::now(),
        reason: match result {
            ProbeResult::Success => "InjectedProbeSuccess".to_owned(),
            ProbeResult::Failure => "InjectedProbeFailure".to_owned(),
            ProbeResult::Unknown => "InjectedProbeUnknown".to_owned(),
        },
        message: "injected probe result; live probe execution is not claimed".to_owned(),
    };
    if let Some(existing) = status.conditions.iter().find(|item| item.r#type == "Ready") {
        if existing.status == condition.status
            && existing.observed_generation == condition.observed_generation
        {
            return Ok(ReconcileOutcome::Ok);
        }
        if existing.status != condition.status {
            let elapsed = Timestamp::now()
                .as_second()
                .saturating_sub(existing.last_transition_time.as_second());
            if elapsed < 1 {
                return Ok(ReconcileOutcome::Requeue);
            }
        }
        if existing.observed_generation > condition.observed_generation {
            return Ok(ReconcileOutcome::Ok);
        }
    }
    status.conditions.retain(|item| item.r#type != "Ready");
    status.conditions.push(condition);
    if status.observed_generation < workload.metadata.generation {
        status.observed_generation = workload.metadata.generation;
    }
    workload.status = Some(status);
    ctx.fenced
        .put(
            &key,
            encode(&workload)?,
            CompareAndSwap::ExpectedVersion(stored.resource_version),
        )
        .await?;
    Ok(ReconcileOutcome::Ok)
}
