//! Runtime probe controller used to prove leader-only fenced writes.

use async_trait::async_trait;
use rustora_core::{Result, RustoraError};
use rustora_state::{CompareAndSwap, Keyspace};

use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};

/// Watches a namespaced probe collection and writes a fenced acknowledgement key.
#[derive(Debug, Clone)]
pub struct RuntimeProbeController {
    namespace: String,
}

impl RuntimeProbeController {
    #[must_use]
    pub fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
        }
    }

    fn source_prefix(keyspace: &Keyspace, namespace: &str) -> Result<String> {
        keyspace.collection_prefix("control.rustora.io", "probes", Some(namespace))
    }

    fn ack_key(
        keyspace: &Keyspace,
        namespace: &str,
        name: &str,
    ) -> Result<rustora_state::ResourceKey> {
        keyspace.resource_key("control.rustora.io", "probeacks", Some(namespace), name)
    }
}

#[async_trait]
impl Controller for RuntimeProbeController {
    fn name(&self) -> &'static str {
        "runtime-probe"
    }

    fn watch_prefixes(&self, keyspace: &Keyspace) -> Result<Vec<String>> {
        Ok(vec![Self::source_prefix(keyspace, &self.namespace)?])
    }

    async fn reconcile(&self, ctx: &ReconcileContext, key: &str) -> Result<ReconcileOutcome> {
        let name = key
            .rsplit('/')
            .next()
            .ok_or_else(|| RustoraError::invalid_argument("probe key is missing a name"))?;
        let source = ctx.keyspace.resource_key(
            "control.rustora.io",
            "probes",
            Some(&self.namespace),
            name,
        )?;
        if ctx.store.get(&source).await?.is_none() {
            return Ok(ReconcileOutcome::Ok);
        }
        let ack = Self::ack_key(&ctx.keyspace, &self.namespace, name)?;
        match ctx.store.get(&ack).await? {
            Some(existing) => {
                ctx.fenced
                    .put(
                        &ack,
                        b"acked".to_vec(),
                        CompareAndSwap::ExpectedVersion(existing.resource_version),
                    )
                    .await?;
            }
            None => {
                ctx.fenced
                    .put(&ack, b"acked".to_vec(), CompareAndSwap::MustNotExist)
                    .await?;
            }
        }
        Ok(ReconcileOutcome::Ok)
    }
}
