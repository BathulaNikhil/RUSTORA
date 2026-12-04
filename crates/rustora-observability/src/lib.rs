//! Logging, metrics, OpenTelemetry tracing hooks, and health probe foundations (`ADR-015`).

pub mod health;
pub mod logging;
pub mod metrics;

pub use health::{ComponentHealth, HealthCheck, HealthRegistry, HealthReport, HealthState};
pub use logging::{ObservabilityConfig, init_tracing};
pub use metrics::PlatformMetrics;
