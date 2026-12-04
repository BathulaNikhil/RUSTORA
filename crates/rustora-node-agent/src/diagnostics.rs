//! Loopback worker agent diagnostics HTTP server (`/healthz`, `/readyz`, `/metrics`).

use std::future::{Future, IntoFuture};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rustora_core::{Result, RustoraError};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use serde_json::json;
use tokio::net::TcpListener;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

/// Hard upper bound on HTTP request body size for GET-only diagnostics routes (16 KiB).
const MAX_DIAGNOSTICS_BODY_BYTES: usize = 16 * 1024;
/// Hard per-request handler timeout for diagnostics probes.
const DIAGNOSTICS_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct DiagnosticsState {
    pub node_name: String,
    pub health: HealthRegistry,
    pub metrics: PlatformMetrics,
}

pub fn build_diagnostics_router(state: DiagnosticsState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .layer(RequestBodyLimitLayer::new(MAX_DIAGNOSTICS_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            DIAGNOSTICS_REQUEST_TIMEOUT,
        ))
        .with_state(state)
}

fn with_no_store(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

async fn handle_healthz(State(state): State<DiagnosticsState>) -> Response {
    with_no_store(
        (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "service": "rustora-agent",
                "nodeName": state.node_name
            })),
        )
            .into_response(),
    )
}

async fn handle_readyz(State(state): State<DiagnosticsState>) -> Response {
    let report = state.health.readiness_report().await;
    let ready = report.is_ready();
    state.metrics.set_ready(ready);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    with_no_store((status, Json(report)).into_response())
}

async fn handle_metrics(State(state): State<DiagnosticsState>) -> Response {
    match state.metrics.render_text() {
        Ok(body) => with_no_store(
            (
                StatusCode::OK,
                [(
                    http::header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                body,
            )
                .into_response(),
        ),
        Err(err) => {
            tracing::error!(error = %err, "failed to encode worker diagnostics metrics");
            with_no_store(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "metrics encoding unavailable" })),
                )
                    .into_response(),
            )
        }
    }
}

/// Serves the local worker diagnostics HTTP listener with a bounded graceful shutdown window.
pub async fn serve_diagnostics<F>(
    listener: TcpListener,
    state: DiagnosticsState,
    drain_timeout: Duration,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = build_diagnostics_router(state);
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
    let mut server_fut = std::pin::pin!(
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown.await;
                let _ = done_tx.send(());
            })
            .into_future()
    );

    let mut triggered = false;
    loop {
        if triggered {
            return if let Ok(res) = tokio::time::timeout(drain_timeout, &mut server_fut).await {
                res.map_err(|err| {
                    RustoraError::internal(format!("worker diagnostics server failed: {err}"))
                })
            } else {
                tracing::warn!(
                    timeout_secs = drain_timeout.as_secs(),
                    "worker diagnostics drain timeout elapsed; stopping listener"
                );
                Ok(())
            };
        }
        tokio::select! {
            res = &mut server_fut => {
                return res.map_err(|err| {
                    RustoraError::internal(format!("worker diagnostics server failed: {err}"))
                });
            }
            _ = &mut done_rx => {
                triggered = true;
            }
        }
    }
}
