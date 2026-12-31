//! `ConfigMap` reference controller. Missing refs become Workload conditions.

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    CONFIGMAP_KIND, Condition, ConditionStatus, ConfigMap, Result, WORKLOAD_KIND, Workload,
    validate_workload_stored,
};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::catalog_io::{
    decode_stamped, encode, list_namespaced, namespaced_key, parse_catalog_key,
};
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

/// Writes controlled `ConfigMap` reference conditions onto Workloads.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConfigMapRefController;

impl ConfigMapRefController {
    /// Creates a `ConfigMap` reference controller.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Controller for ConfigMapRefController {
    fn name(&self) -> &'static str {
        "configmap-ref"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![
            keyspace.catalog_kind_prefix(WORKLOAD_KIND)?,
            keyspace.catalog_kind_prefix(CONFIGMAP_KIND)?,
        ])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(parsed) = parse_catalog_key(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        match parsed.plural.as_str() {
            "workloads" => reconcile_workload(ctx, &parsed.namespace, &parsed.name).await,
            "configmaps" => reconcile_namespace_workloads(ctx, &parsed.namespace).await,
            _ => Ok(ReconcileOutcome::Ok),
        }
    }
}

async fn reconcile_namespace_workloads(
    ctx: &ReconcileContext,
    namespace: &str,
) -> Result<ReconcileOutcome> {
    let workloads = list_namespaced::<Workload>(ctx, WORKLOAD_KIND, namespace).await?;
    for workload in workloads {
        reconcile_workload(ctx, namespace, &workload.metadata.name).await?;
    }
    Ok(ReconcileOutcome::Ok)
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
    if workload.metadata.deletion_timestamp.is_some() {
        return Ok(ReconcileOutcome::Ok);
    }
    let configmaps = list_namespaced::<ConfigMap>(ctx, CONFIGMAP_KIND, namespace).await?;
    let mut missing = Vec::new();
    for container in &workload.spec.containers {
        for key_ref in container.config_map_key_refs.values() {
            let found = configmaps
                .iter()
                .find(|item| item.metadata.name == key_ref.name);
            match found {
                Some(configmap) if configmap.spec.contains_key(&key_ref.key) => {}
                Some(_) => missing.push(format!("{}/{}", key_ref.name, key_ref.key)),
                None => missing.push(key_ref.name.clone()),
            }
        }
    }
    let ready = missing.is_empty();
    let condition = Condition {
        r#type: "ConfigMapRefsResolved".to_owned(),
        status: if ready {
            ConditionStatus::True
        } else {
            ConditionStatus::False
        },
        observed_generation: workload.metadata.generation,
        last_transition_time: Timestamp::now(),
        reason: if ready {
            "ReferencesResolved".to_owned()
        } else {
            "ReferenceMissing".to_owned()
        },
        message: if ready {
            "same-namespace ConfigMap references resolved".to_owned()
        } else {
            "missing ConfigMap reference; live mount is not claimed".to_owned()
        },
    };
    let mut status = workload.status.clone().unwrap_or_default();
    if status.observed_generation > workload.metadata.generation {
        return Ok(ReconcileOutcome::Ok);
    }
    if let Some(existing) = status
        .conditions
        .iter()
        .find(|item| item.r#type == "ConfigMapRefsResolved")
        && existing.status == condition.status
        && existing.reason == condition.reason
        && existing.observed_generation == condition.observed_generation
    {
        return Ok(ReconcileOutcome::Ok);
    }
    status
        .conditions
        .retain(|item| item.r#type != "ConfigMapRefsResolved");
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
