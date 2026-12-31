//! Controller trait and reconcile context.

use std::sync::Arc;

use async_trait::async_trait;
use rustora_core::Result;
use rustora_observability::PlatformMetrics;
use rustora_state::{Keyspace, StateStore};

use crate::fence::FencedStore;

/// Outcome of one level-triggered reconcile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Ok,
    Requeue,
}

/// Shared runtime dependencies for one reconcile invocation.
#[derive(Clone, Debug)]
pub struct ReconcileContext {
    pub store: Arc<dyn StateStore>,
    pub fenced: FencedStore,
    pub keyspace: Keyspace,
    pub metrics: PlatformMetrics,
}

/// A registered controller. Business logic stays out of REST handlers.
#[async_trait]
pub trait Controller: Send + Sync {
    fn name(&self) -> &'static str;

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>>;

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome>;
}
