//! Structured `tracing` and OpenTelemetry subscriber initialization.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::trace::SdkTracerProvider;
use rustora_core::{LogFormat, Result, RustoraError};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Configuration for initializing RUSTORA structured logging and tracing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservabilityConfig {
    pub service_name: String,
    pub log_format: LogFormat,
    pub log_filter: String,
    pub enable_opentelemetry_layer: bool,
}

impl ObservabilityConfig {
    pub fn from_service_config(cfg: &rustora_core::ServiceConfig) -> Self {
        Self {
            service_name: cfg.service_name.clone(),
            log_format: cfg.log_format,
            log_filter: cfg.log_filter.clone(),
            enable_opentelemetry_layer: false,
        }
    }
}

/// Initializes the global `tracing` subscriber.
///
/// Safe to call once per process startup. Telemetry export is intentionally non-blocking
/// and never forms a synchronous control-plane dependency (`ADR-011`).
pub fn init_tracing(config: &ObservabilityConfig) -> Result<()> {
    let env_filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&config.log_filter))
        .map_err(|err| {
            RustoraError::invalid_argument(format!("invalid log filter specification: {err}"))
                .with_detail("log_filter", "must be a valid EnvFilter directive")
        })?;

    let otel_layer = if config.enable_opentelemetry_layer {
        let provider = SdkTracerProvider::builder().build();
        let tracer = provider.tracer(config.service_name.clone());
        Some(tracing_opentelemetry::layer().with_tracer(tracer))
    } else {
        None
    };

    match config.log_format {
        LogFormat::Json => {
            let fmt_layer = tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(true)
                .with_target(true);

            tracing_subscriber::registry()
                .with(env_filter)
                .with(otel_layer)
                .with(fmt_layer)
                .try_init()
                .map_err(|err| {
                    RustoraError::internal(format!(
                        "failed to initialize tracing subscriber: {err}"
                    ))
                })?;
        }
        LogFormat::Pretty => {
            let fmt_layer = tracing_subscriber::fmt::layer().compact().with_target(true);

            tracing_subscriber::registry()
                .with(env_filter)
                .with(otel_layer)
                .with(fmt_layer)
                .try_init()
                .map_err(|err| {
                    RustoraError::internal(format!(
                        "failed to initialize tracing subscriber: {err}"
                    ))
                })?;
        }
    }

    Ok(())
}
