//! Worker runtime integration for Gate 2E. Lifecycle reconciliation remains Gate 2F.

use std::sync::Arc;
use std::time::Instant;

use rustora_adapters::{
    ContainerRuntimeAdapter, ContainerdRuntimeAdapter, RuntimeError, RuntimeOperation,
    RuntimeProbe, RuntimeResult, RuntimeState,
};
use rustora_core::{Result, RustoraError};
use rustora_observability::PlatformMetrics;

use crate::config::AgentConfig;

/// Typed runtime handle owned by the worker daemon.
#[derive(Debug, Clone)]
pub struct WorkerRuntime {
    adapter: Arc<ContainerdRuntimeAdapter>,
}

impl WorkerRuntime {
    /// Constructs the containerd CRI adapter from validated agent configuration.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when runtime bounds are invalid.
    pub fn from_config(config: &AgentConfig) -> Result<Self> {
        let adapter =
            ContainerdRuntimeAdapter::connect(config.runtime_config()).map_err(|err| {
                RustoraError::from(err).with_detail(
                    "agent.cri_socket_path",
                    "runtime adapter rejected configuration",
                )
            })?;
        Ok(Self {
            adapter: Arc::new(adapter),
        })
    }

    #[must_use]
    pub fn adapter(&self) -> &ContainerdRuntimeAdapter {
        &self.adapter
    }

    /// Probes the runtime and records bounded metrics. Failures are reported honestly.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Cancelled`] after `shutdown`.
    pub async fn probe(&self, metrics: &PlatformMetrics) -> RuntimeResult<RuntimeProbe> {
        let started = Instant::now();
        let result = self.adapter.probe().await;
        let runtime_ready = result.as_ref().is_ok_and(|probe| probe.runtime_ready);
        let connected = result.as_ref().is_ok_and(|probe| {
            matches!(
                probe.state,
                RuntimeState::Degraded { .. } | RuntimeState::Ready
            )
        });
        metrics.set_cri_connected(connected);
        metrics.set_cri_ready(runtime_ready);
        metrics.record_cri_operation("status", runtime_ready, started.elapsed());

        // A failed `Version` call is not counted yet. Gate 2E WP9 records each call.
        let status_error = match &result {
            Ok(probe) => probe
                .calls
                .iter()
                .filter(|call| call.operation == RuntimeOperation::Status)
                .find_map(|call| call.error.as_ref()),
            Err(error) => Some(error),
        };
        if let Some(error) = status_error {
            metrics.record_cri_error(error.category());
        }

        match &result {
            Ok(probe) if probe.state == RuntimeState::Ready => {
                tracing::info!("container runtime is ready");
            }
            Ok(probe) if connected => {
                tracing::warn!(state = ?probe.state, "container runtime is connected but not ready");
            }
            Ok(probe) => {
                let error = probe.calls.iter().find_map(|call| call.error.as_ref());
                tracing::warn!(
                    state = ?probe.state,
                    error = error.map(tracing::field::display),
                    "container runtime is not usable"
                );
            }
            Err(error) => {
                tracing::warn!(error = %error, "container runtime probe was cancelled");
            }
        }
        result
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.adapter
            .shutdown()
            .await
            .map_err(|err: RuntimeError| RustoraError::from(err))
    }
}
