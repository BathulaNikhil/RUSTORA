//! Health and readiness check registry (`/healthz` and `/readyz`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Health state of an individual component or aggregate service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Reported health status for a named subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHealth {
    pub name: String,
    pub status: HealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ComponentHealth {
    pub fn healthy(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthState::Healthy,
            detail: None,
        }
    }

    pub fn degraded(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthState::Degraded,
            detail: Some(detail.into()),
        }
    }

    pub fn unhealthy(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthState::Unhealthy,
            detail: Some(detail.into()),
        }
    }
}

/// Aggregate health response matching `api/openapi/v1alpha1/platform.openapi.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub status: HealthState,
    pub components: Vec<ComponentHealth>,
}

impl HealthReport {
    pub fn is_ready(&self) -> bool {
        self.status == HealthState::Healthy
    }
}

/// Async probe interface implemented by subsystems (e.g., etcd connection, runtime socket).
pub trait HealthCheck: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &str;
    fn check(&self) -> Pin<Box<dyn Future<Output = ComponentHealth> + Send + '_>>;
}

/// Collection of registered subsystem readiness checks.
#[derive(Debug, Default, Clone)]
pub struct HealthRegistry {
    checks: Vec<Arc<dyn HealthCheck>>,
}

impl HealthRegistry {
    pub fn new() -> Self {
        Self { checks: Vec::new() }
    }

    pub fn register<C: HealthCheck + 'static>(&mut self, check: C) {
        self.checks.push(Arc::new(check));
    }

    /// Evaluates process liveness (always healthy while the async runtime is responsive).
    pub fn liveness_report(service_name: &str) -> HealthReport {
        HealthReport {
            status: HealthState::Healthy,
            components: vec![ComponentHealth::healthy(service_name)],
        }
    }

    /// Evaluates all registered readiness probes.
    pub async fn readiness_report(&self) -> HealthReport {
        let mut components = Vec::with_capacity(self.checks.len());
        let mut aggregate = HealthState::Healthy;

        for check in &self.checks {
            let result = check.check().await;
            aggregate = match (aggregate, result.status) {
                (HealthState::Unhealthy, _) | (_, HealthState::Unhealthy) => HealthState::Unhealthy,
                (HealthState::Degraded, _) | (_, HealthState::Degraded) => HealthState::Degraded,
                (HealthState::Healthy, HealthState::Healthy) => HealthState::Healthy,
            };
            components.push(result);
        }

        HealthReport {
            status: aggregate,
            components,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct StaticCheck {
        name: &'static str,
        state: HealthState,
    }

    impl HealthCheck for StaticCheck {
        fn name(&self) -> &str {
            self.name
        }

        fn check(&self) -> Pin<Box<dyn Future<Output = ComponentHealth> + Send + '_>> {
            let name = self.name;
            let state = self.state;
            Box::pin(async move {
                match state {
                    HealthState::Healthy => ComponentHealth::healthy(name),
                    HealthState::Degraded => ComponentHealth::degraded(name, "degraded"),
                    HealthState::Unhealthy => ComponentHealth::unhealthy(name, "unavailable"),
                }
            })
        }
    }

    #[tokio::test]
    async fn readiness_aggregates_worst_component_status() {
        let mut registry = HealthRegistry::new();
        registry.register(StaticCheck {
            name: "process",
            state: HealthState::Healthy,
        });
        registry.register(StaticCheck {
            name: "etcd",
            state: HealthState::Unhealthy,
        });

        let report = registry.readiness_report().await;
        assert_eq!(report.status, HealthState::Unhealthy);
        assert!(!report.is_ready());
        assert_eq!(report.components.len(), 2);
    }
}
