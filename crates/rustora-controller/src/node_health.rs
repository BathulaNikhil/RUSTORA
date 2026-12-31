//! Leader-elected `NodeHealthController` (`G2D-PRE-01`, `G2D-PRE-06`, `G2D-PRE-07`).

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{
    DEFAULT_HEARTBEAT_GRACE_SECS, NODE_OBJECT_KIND, Node, Result, apply_stale_node_health,
    validate_node_stored,
};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::catalog_io::{decode_stamped, encode};
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

/// Reconciles stored Node heartbeat freshness into `Unknown` when stale.
#[derive(Debug, Clone, Copy)]
pub struct NodeHealthController {
    grace_secs: u64,
}

impl NodeHealthController {
    /// Creates a controller using the approved default grace.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grace_secs: DEFAULT_HEARTBEAT_GRACE_SECS,
        }
    }

    /// Creates a controller with a validated grace period.
    #[must_use]
    pub const fn with_grace_secs(grace_secs: u64) -> Self {
        Self { grace_secs }
    }
}

impl Default for NodeHealthController {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Controller for NodeHealthController {
    fn name(&self) -> &'static str {
        "node-health"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![keyspace.catalog_kind_prefix(NODE_OBJECT_KIND)?])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let Some(name) = parse_cluster_node_name(key) else {
            return Ok(ReconcileOutcome::Ok);
        };
        let resource_key = ctx
            .keyspace
            .catalog_resource_key(NODE_OBJECT_KIND, None, &name)?;
        let Some(stored) = ctx.store.get(&resource_key).await? else {
            return Ok(ReconcileOutcome::Ok);
        };
        let current: Node = decode_stamped(&stored.payload, stored.resource_version)?;
        validate_node_stored(&current)?;
        let Some(next) = apply_stale_node_health(&current, Timestamp::now(), self.grace_secs)?
        else {
            return Ok(ReconcileOutcome::Ok);
        };
        match ctx
            .fenced
            .put(
                &resource_key,
                encode(&next)?,
                CompareAndSwap::ExpectedVersion(stored.resource_version),
            )
            .await
        {
            Ok(_) => Ok(ReconcileOutcome::Ok),
            Err(err)
                if matches!(
                    err.code(),
                    rustora_core::ErrorCode::Conflict
                        | rustora_core::ErrorCode::AlreadyExists
                        | rustora_core::ErrorCode::FailedPrecondition
                ) =>
            {
                Ok(ReconcileOutcome::Requeue)
            }
            Err(err) => Err(err),
        }
    }
}

fn parse_cluster_node_name(key: &str) -> Option<String> {
    let mut parts = key.rsplit('/');
    let name = parts.next()?.to_owned();
    let marker = parts.next()?;
    let plural = parts.next()?;
    if marker != "cluster" || plural != "nodes" || name.is_empty() {
        return None;
    }
    Some(name)
}
