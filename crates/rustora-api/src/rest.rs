//! Versioned REST (Axum) control-plane router, resource CRUD/watch, authn/authz/audit enforcement, and error envelopes.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt};
use rustora_core::{
    ErrorCode, ErrorDetail, ObjectEnvelope, ObjectMeta, PlatformInfo, ResourceVersion, Result,
    RustoraError, TypeMeta, reject_generic_catalog_plural, validate_dns_label,
    validate_dns_subdomain,
};
use rustora_events::{DomainEvent, EventEngine, EventType};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    AccessRequest, Action, AuditEvent, AuditOutcome, AuditSink, AuthCredentials, Authenticator,
    Authorizer, AuthzDecision, ClientCertAuthenticator, DenyAllAuthorizer, Principal,
    PrincipalKind, ResourceRef, TracingAuditSink,
};
use rustora_state::{CompareAndSwap, Keyspace, LeadershipState, StateStore};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{
    MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer,
};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::admin_credential_routes::admin_credential_routes;
use crate::audit_routes::audit_routes;
use crate::catalog_routes::catalog_routes;
use crate::enrollment_routes::enrollment_routes;
use crate::enrollment_store::EnrollmentService;
use crate::worker_routes::worker_routes;

/// Header used to correlate requests across API responses, logs, events, and audit records.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

const DEFAULT_API_GROUP: &str = "platform.rustora.io";
const DEFAULT_API_VERSION: &str = "platform.rustora.io/v1alpha1";

/// Shared state injected into the Phase 1 Control Plane HTTP router.
#[derive(Debug, Clone)]
pub struct ApiState {
    pub service_name: Arc<str>,
    pub platform_info: PlatformInfo,
    pub health: HealthRegistry,
    pub metrics: PlatformMetrics,
    pub authenticator: Option<Arc<dyn Authenticator>>,
    pub authorizer: Arc<dyn Authorizer>,
    pub audit_sink: Arc<dyn AuditSink>,
    pub state_store: Option<Arc<dyn StateStore>>,
    pub keyspace: Keyspace,
    pub events: EventEngine,
    pub leadership: Option<watch::Receiver<LeadershipState>>,
    pub shutdown_rx: Option<watch::Receiver<bool>>,
    /// Gate 2C.4 enrollment approval workflow service (optional until wired by control plane).
    pub enrollment_service: Option<EnrollmentService>,
    /// Gate 2C.5 WP3/WP4 worker mTLS authenticator (optional; required for worker-protected nests).
    pub client_cert_authenticator: Option<Arc<ClientCertAuthenticator>>,
    /// Optional durable audit reader (`ADR-029`); absent when tracing-only.
    pub pg_audit: Option<Arc<crate::audit_pg::PgAuditSink>>,
    /// Approved heartbeat interval returned to workers (`G2D-PRE-06`).
    pub heartbeat_interval_secs: u64,
    /// Approved heartbeat grace used by `NodeHealthController`.
    pub heartbeat_grace_secs: u64,
}

impl ApiState {
    pub fn new(
        service_name: impl Into<String>,
        health: HealthRegistry,
        metrics: PlatformMetrics,
    ) -> Self {
        let events = EventEngine::with_tracing_dlq(metrics.clone());
        Self {
            service_name: Arc::from(service_name.into()),
            platform_info: PlatformInfo::current(),
            health,
            metrics,
            authenticator: None,
            authorizer: Arc::new(DenyAllAuthorizer),
            audit_sink: Arc::new(TracingAuditSink),
            state_store: None,
            keyspace: Keyspace::default_rustora(),
            events,
            leadership: None,
            shutdown_rx: None,
            enrollment_service: None,
            client_cert_authenticator: None,
            pg_audit: None,
            heartbeat_interval_secs: rustora_core::DEFAULT_HEARTBEAT_INTERVAL_SECS,
            heartbeat_grace_secs: rustora_core::DEFAULT_HEARTBEAT_GRACE_SECS,
        }
    }

    pub fn with_pg_audit(mut self, pg: Arc<crate::audit_pg::PgAuditSink>) -> Self {
        self.pg_audit = Some(pg);
        self
    }

    pub fn with_authenticator(mut self, authenticator: Arc<dyn Authenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    pub fn with_authorizer(mut self, authorizer: Arc<dyn Authorizer>) -> Self {
        self.authorizer = authorizer;
        self
    }

    pub fn with_audit_sink(mut self, audit_sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = audit_sink;
        self
    }

    pub fn with_state_store(
        mut self,
        state_store: Arc<dyn StateStore>,
        keyspace: Keyspace,
    ) -> Self {
        self.state_store = Some(state_store);
        self.keyspace = keyspace;
        self
    }

    pub fn with_events(mut self, events: EventEngine) -> Self {
        self.events = events;
        self
    }

    pub fn with_leadership(mut self, leadership: watch::Receiver<LeadershipState>) -> Self {
        self.leadership = Some(leadership);
        self
    }

    /// Attaches a shutdown notification channel so long-lived SSE watch streams
    /// terminate immediately when graceful server shutdown begins.
    pub fn with_shutdown(mut self, shutdown_rx: watch::Receiver<bool>) -> Self {
        self.shutdown_rx = Some(shutdown_rx);
        self
    }

    /// Attaches the Gate 2C.4 [`EnrollmentService`] used by enrollment approval routes.
    pub fn with_enrollment_service(mut self, enrollment_service: EnrollmentService) -> Self {
        self.enrollment_service = Some(enrollment_service);
        self
    }

    /// Sets Gate 2D heartbeat interval/grace after validating approved bounds.
    pub fn with_heartbeat_policy(
        mut self,
        interval_secs: u64,
        grace_secs: u64,
    ) -> rustora_core::Result<Self> {
        rustora_core::validate_heartbeat_timing(interval_secs, grace_secs)?;
        self.heartbeat_interval_secs = interval_secs;
        self.heartbeat_grace_secs = grace_secs;
        Ok(self)
    }

    /// Attaches the Gate 2C.5 [`ClientCertAuthenticator`] for opt-in worker mTLS authorization.
    pub fn with_client_cert_authenticator(
        mut self,
        authenticator: Arc<ClientCertAuthenticator>,
    ) -> Self {
        self.client_cert_authenticator = Some(authenticator);
        self
    }
}

/// Canonical JSON error envelope matching `api/openapi/v1alpha1/platform.openapi.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorResponse {
    pub code: ErrorCode,
    pub message: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<ErrorDetail>,
}

impl ApiErrorResponse {
    pub fn from_error(err: &RustoraError, request_id: Option<String>) -> Self {
        Self {
            code: err.code(),
            message: err.message().to_owned(),
            status: err.code().http_status_code(),
            request_id,
            details: err.details().to_vec(),
        }
    }
}

impl IntoResponse for ApiErrorResponse {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self)).into_response()
    }
}

/// Input payload accepted by REST create and update endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceEnvelopeInput {
    #[serde(default)]
    pub api_version: Option<String>,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub resource_version: Option<u64>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    pub spec: serde_json::Value,
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

/// Paginated resource list response with authoritative etcd list revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceListResponse {
    pub resource_version: ResourceVersion,
    pub items: Vec<ObjectEnvelope<serde_json::Value, serde_json::Value>>,
}

/// Response returned after a successful etcd resource deletion.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteResourceResponse {
    pub deleted: bool,
    pub resource_version: ResourceVersion,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceVersionQuery {
    resource_version: Option<u64>,
}

#[derive(Clone, Default)]
struct UuidRequestIdGenerator;

impl MakeRequestId for UuidRequestIdGenerator {
    fn make_request_id<B>(&mut self, _request: &http::Request<B>) -> Option<RequestId> {
        let id = Uuid::new_v4().to_string();
        HeaderValue::from_str(&id).ok().map(RequestId::new)
    }
}

/// Builds the Phase 1 Control Plane Axum router:
/// - Operational endpoints: `/healthz`, `/readyz`, `/metrics`, `/api/v1alpha1/meta`
/// - Protected control-plane endpoints (OIDC + RBAC + Audit enforced):
///   - `GET /api/v1alpha1/leadership`
///   - Namespaced CRUD: `/api/v1alpha1/namespaces/{namespace}/resources/{resource}` & `/{name}`
///   - Namespaced Watch (SSE): `/api/v1alpha1/namespaces/{namespace}/watch/{resource}`
///   - Cluster-scoped CRUD: `/api/v1alpha1/resources/{resource}` & `/{name}`
/// - Gate 2C.5 WP5 worker mTLS stubs (opt-in nest; OIDC routes are **not** wrapped):
///   - `PUT  /api/v1alpha1/nodes/{name}/register`
///   - `POST /api/v1alpha1/nodes/{name}/heartbeat`
///   - `GET  /api/v1alpha1/nodes/{name}/workloads`
///   - `GET  /api/v1alpha1/nodes/{name}/workloads/watch`
///   - `PUT  /api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status`
pub fn build_router(state: ApiState, request_timeout: Duration) -> Router {
    let request_id_header = HeaderName::from_static(REQUEST_ID_HEADER);
    let worker = worker_routes(state.clone());

    let router = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .route("/api/v1alpha1/meta", get(handle_platform_meta))
        .route("/api/v1alpha1/leadership", get(handle_leadership))
        .route(
            "/api/v1alpha1/namespaces/{namespace}/resources/{resource}",
            post(handle_create_namespaced).get(handle_list_namespaced),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/resources/{resource}/{name}",
            get(handle_get_namespaced)
                .put(handle_update_namespaced)
                .delete(handle_delete_namespaced),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/watch/{resource}",
            get(handle_watch_namespaced),
        )
        .route(
            "/api/v1alpha1/resources/{resource}",
            post(handle_create_cluster).get(handle_list_cluster),
        )
        .route(
            "/api/v1alpha1/resources/{resource}/{name}",
            get(handle_get_cluster)
                .put(handle_update_cluster)
                .delete(handle_delete_cluster),
        )
        .route("/api/v1alpha1/watch/{resource}", get(handle_watch_cluster))
        .merge(catalog_routes())
        .merge(crate::node_routes::node_operator_routes());

    audit_routes(admin_credential_routes(enrollment_routes(router)))
        .merge(worker)
        .fallback(handle_not_found)
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            request_timeout,
        ))
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::new(request_id_header.clone()))
        .layer(SetRequestIdLayer::new(
            request_id_header,
            UuidRequestIdGenerator,
        ))
        .with_state(state)
}

pub(crate) fn extract_request_id(headers: &HeaderMap) -> String {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned)
}

/// Best-effort OIDC/RBAC REST audit delivery (`ADR-020` Phase 1 tracing sink).
///
/// **Not durable.** Sink failures are logged and do **not** roll back the HTTP
/// decision. Enrollment, CA, worker mTLS, and worker route audits remain fail-closed.
async fn record_rest_audit(state: &ApiState, event: &AuditEvent) {
    if let Err(err) = state.audit_sink.record(event).await {
        tracing::error!(
            audit_id = %event.audit_id,
            request_id = %event.request_id,
            error = %err,
            "failed to emit control-plane REST audit record"
        );
    }
}

fn oidc_audit_event(
    request_id: &str,
    principal: Principal,
    action: Action,
    resource: ResourceRef,
    outcome: AuditOutcome,
    reason: impl Into<String>,
) -> AuditEvent {
    AuditEvent::new(request_id, principal, action, resource, outcome)
        .with_source_component("rest_oidc")
        .with_reason(reason)
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn enforce_authn_authz(
    state: &ApiState,
    headers: &HeaderMap,
    request_id: &str,
    action: Action,
    resource: ResourceRef,
) -> Result<Principal> {
    let Some(ref authenticator) = state.authenticator else {
        state.metrics.record_authz_decision("unauthenticated");
        record_rest_audit(
            state,
            &oidc_audit_event(
                request_id,
                Principal::new("anonymous", PrincipalKind::HumanOidc),
                action,
                resource,
                AuditOutcome::Denied,
                "authenticator not configured; failing closed",
            ),
        )
        .await;
        return Err(RustoraError::unauthenticated(
            "authentication is required and no authenticator is configured",
        ));
    };

    let auth_header = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let credentials = match AuthCredentials::from_authorization_header(auth_header) {
        Ok(creds) => creds,
        Err(err) => {
            state.metrics.record_authz_decision("unauthenticated");
            record_rest_audit(
                state,
                &oidc_audit_event(
                    request_id,
                    Principal::new("anonymous", PrincipalKind::HumanOidc),
                    action,
                    resource,
                    AuditOutcome::Denied,
                    err.message(),
                ),
            )
            .await;
            return Err(err);
        }
    };

    let principal = match authenticator.authenticate(&credentials).await {
        Ok(p) => p,
        Err(err) => {
            state.metrics.record_authz_decision("unauthenticated");
            record_rest_audit(
                state,
                &oidc_audit_event(
                    request_id,
                    Principal::new("unverified", PrincipalKind::HumanOidc),
                    action,
                    resource,
                    AuditOutcome::Denied,
                    err.message(),
                ),
            )
            .await;
            return Err(err);
        }
    };

    if principal.kind == rustora_security::PrincipalKind::WorkerNode {
        state.metrics.record_authz_decision("deny");
        record_rest_audit(
            state,
            &oidc_audit_event(
                request_id,
                principal,
                action,
                resource,
                AuditOutcome::Denied,
                "worker principals cannot call operator REST APIs",
            ),
        )
        .await;
        return Err(RustoraError::permission_denied(
            "worker principals cannot call operator REST APIs",
        ));
    }

    let access_req = AccessRequest {
        principal: principal.clone(),
        action,
        resource: resource.clone(),
    };

    match state.authorizer.authorize(&access_req)? {
        AuthzDecision::Allow { matched_policy } => {
            state.metrics.record_authz_decision("allow");
            record_rest_audit(
                state,
                &oidc_audit_event(
                    request_id,
                    principal.clone(),
                    action,
                    resource,
                    AuditOutcome::Allowed,
                    matched_policy,
                ),
            )
            .await;
            Ok(principal)
        }
        AuthzDecision::Deny { reason } => {
            state.metrics.record_authz_decision("deny");
            record_rest_audit(
                state,
                &oidc_audit_event(
                    request_id,
                    principal,
                    action,
                    resource,
                    AuditOutcome::Denied,
                    reason.clone(),
                ),
            )
            .await;
            Err(RustoraError::permission_denied(reason))
        }
    }
}

pub(crate) fn require_state_store(state: &ApiState) -> Result<&Arc<dyn StateStore>> {
    state
        .state_store
        .as_ref()
        .ok_or_else(|| RustoraError::unavailable("authoritative etcd state store is not connected"))
}

pub(crate) fn require_enrollment_service(state: &ApiState) -> Result<&EnrollmentService> {
    state
        .enrollment_service
        .as_ref()
        .ok_or_else(|| RustoraError::unavailable("enrollment approval service is not configured"))
}

pub(crate) fn record_response_metrics(
    state: &ApiState,
    method: &str,
    route: &str,
    status: StatusCode,
    started: Instant,
    err: Option<&RustoraError>,
) {
    state
        .metrics
        .record_http_request(method, route, status.as_u16());
    state
        .metrics
        .record_http_latency(method, route, started.elapsed());
    if let Some(e) = err {
        state
            .metrics
            .record_api_error(route, &format!("{:?}", e.code()));
    }
}

pub(crate) fn error_response(
    state: &ApiState,
    method: &str,
    route: &str,
    started: Instant,
    request_id: String,
    err: &RustoraError,
) -> Response {
    let status = StatusCode::from_u16(err.code().http_status_code())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    record_response_metrics(state, method, route, status, started, Some(err));
    ApiErrorResponse::from_error(err, Some(request_id)).into_response()
}

async fn handle_healthz(State(state): State<ApiState>) -> impl IntoResponse {
    let started = Instant::now();
    let report = HealthRegistry::liveness_report(&state.service_name);
    record_response_metrics(&state, "GET", "/healthz", StatusCode::OK, started, None);
    (StatusCode::OK, Json(report))
}

async fn handle_readyz(State(state): State<ApiState>) -> impl IntoResponse {
    let started = Instant::now();
    let report = state.health.readiness_report().await;
    let is_ready = report.is_ready();
    state.metrics.set_ready(is_ready);
    let status = if is_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    record_response_metrics(&state, "GET", "/readyz", status, started, None);
    (status, Json(report))
}

async fn handle_metrics(State(state): State<ApiState>) -> Response {
    let started = Instant::now();
    match state.metrics.render_text() {
        Ok(body) => {
            record_response_metrics(&state, "GET", "/metrics", StatusCode::OK, started, None);
            (
                StatusCode::OK,
                [(
                    http::header::CONTENT_TYPE,
                    "application/openmetrics-text; version=1.0.0; charset=utf-8",
                )],
                body,
            )
                .into_response()
        }
        Err(err) => error_response(&state, "GET", "/metrics", started, String::new(), &err),
    }
}

async fn handle_platform_meta(State(state): State<ApiState>) -> impl IntoResponse {
    let started = Instant::now();
    record_response_metrics(
        &state,
        "GET",
        "/api/v1alpha1/meta",
        StatusCode::OK,
        started,
        None,
    );
    (StatusCode::OK, Json(state.platform_info))
}

async fn handle_leadership(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let started = Instant::now();
    let route = "/api/v1alpha1/leadership";
    let request_id = extract_request_id(&headers);

    if let Err(err) = enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::Get,
        ResourceRef {
            api_group: "coordination.rustora.io".to_owned(),
            resource: "leaders".to_owned(),
            namespace: None,
            name: None,
        },
    )
    .await
    {
        return error_response(&state, "GET", route, started, request_id, &err);
    }

    let Some(ref rx) = state.leadership else {
        let err = RustoraError::unavailable("leader election is not enabled on this instance");
        return error_response(&state, "GET", route, started, request_id, &err);
    };

    let current = rx.borrow().clone();
    record_response_metrics(&state, "GET", route, StatusCode::OK, started, None);
    (StatusCode::OK, Json(current)).into_response()
}

async fn handle_create_namespaced(
    State(state): State<ApiState>,
    Path((namespace, resource)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<ResourceEnvelopeInput>,
) -> Response {
    create_resource_impl(
        &state,
        "/api/v1alpha1/namespaces/:ns/resources/:res",
        Some(namespace),
        resource,
        headers,
        input,
    )
    .await
}

async fn handle_create_cluster(
    State(state): State<ApiState>,
    Path(resource): Path<String>,
    headers: HeaderMap,
    Json(input): Json<ResourceEnvelopeInput>,
) -> Response {
    create_resource_impl(
        &state,
        "/api/v1alpha1/resources/:res",
        None,
        resource,
        headers,
        input,
    )
    .await
}

async fn create_resource_impl(
    state: &ApiState,
    route: &str,
    namespace: Option<String>,
    resource: String,
    headers: HeaderMap,
    input: ResourceEnvelopeInput,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);

    if let Err(err) = enforce_authn_authz(
        state,
        &headers,
        &request_id,
        Action::Create,
        ResourceRef {
            api_group: DEFAULT_API_GROUP.to_owned(),
            resource: resource.clone(),
            namespace: namespace.clone(),
            name: Some(input.name.clone()),
        },
    )
    .await
    {
        return error_response(state, "POST", route, started, request_id, &err);
    }

    if let Err(err) = reject_generic_catalog_plural(&resource) {
        return error_response(state, "POST", route, started, request_id, &err);
    }

    if let Err(err) = validate_create_input(&resource, namespace.as_deref(), &input) {
        return error_response(state, "POST", route, started, request_id, &err);
    }

    let store = match require_state_store(state) {
        Ok(s) => s,
        Err(err) => return error_response(state, "POST", route, started, request_id, &err),
    };

    let key = match state.keyspace.resource_key(
        DEFAULT_API_GROUP,
        &resource,
        namespace.as_deref(),
        &input.name,
    ) {
        Ok(k) => k,
        Err(err) => return error_response(state, "POST", route, started, request_id, &err),
    };

    let mut meta = match ObjectMeta::new(&input.name, namespace.clone()) {
        Ok(m) => m,
        Err(err) => return error_response(state, "POST", route, started, request_id, &err),
    };
    meta.labels = input.labels;
    meta.annotations = input.annotations;

    let mut envelope = ObjectEnvelope {
        type_meta: TypeMeta {
            api_version: input
                .api_version
                .unwrap_or_else(|| DEFAULT_API_VERSION.to_owned()),
            kind: input.kind,
        },
        metadata: meta,
        spec: input.spec,
        status: input.status,
    };

    let payload = match serde_json::to_vec(&envelope) {
        Ok(bytes) => bytes,
        Err(err) => {
            let e = RustoraError::internal(format!("failed to serialize resource envelope: {err}"));
            return error_response(state, "POST", route, started, request_id, &e);
        }
    };

    let rv = match store.put(&key, payload, CompareAndSwap::MustNotExist).await {
        Ok(rv) => rv,
        Err(err) => return error_response(state, "POST", route, started, request_id, &err),
    };

    envelope.metadata.resource_version = rv;

    let _ = state
        .events
        .publish(DomainEvent::resource_change(
            &request_id,
            state.service_name.as_ref(),
            EventType::ResourceCreated,
            key.as_str(),
            rv,
            DEFAULT_API_GROUP,
            &resource,
            namespace,
            &envelope.metadata.name,
        ))
        .await;

    record_response_metrics(state, "POST", route, StatusCode::CREATED, started, None);
    (StatusCode::CREATED, Json(envelope)).into_response()
}

fn validate_create_input(
    resource: &str,
    namespace: Option<&str>,
    input: &ResourceEnvelopeInput,
) -> Result<()> {
    validate_dns_label(resource, "resource")?;
    if let Some(ns) = namespace {
        validate_dns_label(ns, "namespace")?;
    }
    validate_dns_subdomain(&input.name, "name")?;
    if input.kind.trim().is_empty() {
        return Err(RustoraError::invalid_argument("invalid resource payload")
            .with_detail("kind", "must not be empty"));
    }
    if !input.spec.is_object() {
        return Err(RustoraError::invalid_argument("invalid resource payload")
            .with_detail("spec", "must be a JSON object"));
    }
    Ok(())
}

async fn handle_list_namespaced(
    State(state): State<ApiState>,
    Path((namespace, resource)): Path<(String, String)>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Response {
    list_resources_impl(
        &state,
        "/api/v1alpha1/namespaces/:ns/resources/:res",
        Some(namespace),
        resource,
        query,
        headers,
    )
    .await
}

async fn handle_list_cluster(
    State(state): State<ApiState>,
    Path(resource): Path<String>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Response {
    list_resources_impl(
        &state,
        "/api/v1alpha1/resources/:res",
        None,
        resource,
        query,
        headers,
    )
    .await
}

async fn list_resources_impl(
    state: &ApiState,
    route: &str,
    namespace: Option<String>,
    resource: String,
    query: ListQuery,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);

    if let Err(err) = enforce_authn_authz(
        state,
        &headers,
        &request_id,
        Action::List,
        ResourceRef {
            api_group: DEFAULT_API_GROUP.to_owned(),
            resource: resource.clone(),
            namespace: namespace.clone(),
            name: None,
        },
    )
    .await
    {
        return error_response(state, "GET", route, started, request_id, &err);
    }

    if let Err(err) = reject_generic_catalog_plural(&resource) {
        return error_response(state, "GET", route, started, request_id, &err);
    }

    let store = match require_state_store(state) {
        Ok(s) => s,
        Err(err) => return error_response(state, "GET", route, started, request_id, &err),
    };

    let prefix =
        match state
            .keyspace
            .collection_prefix(DEFAULT_API_GROUP, &resource, namespace.as_deref())
        {
            Ok(p) => p,
            Err(err) => return error_response(state, "GET", route, started, request_id, &err),
        };

    let limit = query.limit.unwrap_or(500).min(1000);
    let (objects, list_rv) = match store.list(&prefix, limit).await {
        Ok(res) => res,
        Err(err) => return error_response(state, "GET", route, started, request_id, &err),
    };

    let mut items = Vec::with_capacity(objects.len());
    for obj in objects {
        match serde_json::from_slice::<ObjectEnvelope<serde_json::Value, serde_json::Value>>(
            &obj.payload,
        ) {
            Ok(mut env) => {
                env.metadata.resource_version = obj.resource_version;
                items.push(env);
            }
            Err(err) => {
                let e = RustoraError::internal(format!(
                    "corrupt stored object at '{}': {err}",
                    obj.key
                ));
                return error_response(state, "GET", route, started, request_id, &e);
            }
        }
    }

    record_response_metrics(state, "GET", route, StatusCode::OK, started, None);
    (
        StatusCode::OK,
        Json(ResourceListResponse {
            resource_version: list_rv,
            items,
        }),
    )
        .into_response()
}

async fn handle_get_namespaced(
    State(state): State<ApiState>,
    Path((namespace, resource, name)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    get_resource_impl(
        &state,
        "/api/v1alpha1/namespaces/:ns/resources/:res/:name",
        Some(namespace),
        resource,
        name,
        headers,
    )
    .await
}

async fn handle_get_cluster(
    State(state): State<ApiState>,
    Path((resource, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    get_resource_impl(
        &state,
        "/api/v1alpha1/resources/:res/:name",
        None,
        resource,
        name,
        headers,
    )
    .await
}

async fn get_resource_impl(
    state: &ApiState,
    route: &str,
    namespace: Option<String>,
    resource: String,
    name: String,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);

    if let Err(err) = enforce_authn_authz(
        state,
        &headers,
        &request_id,
        Action::Get,
        ResourceRef {
            api_group: DEFAULT_API_GROUP.to_owned(),
            resource: resource.clone(),
            namespace: namespace.clone(),
            name: Some(name.clone()),
        },
    )
    .await
    {
        return error_response(state, "GET", route, started, request_id, &err);
    }

    if let Err(err) = reject_generic_catalog_plural(&resource) {
        return error_response(state, "GET", route, started, request_id, &err);
    }

    let store = match require_state_store(state) {
        Ok(s) => s,
        Err(err) => return error_response(state, "GET", route, started, request_id, &err),
    };

    let key =
        match state
            .keyspace
            .resource_key(DEFAULT_API_GROUP, &resource, namespace.as_deref(), &name)
        {
            Ok(k) => k,
            Err(err) => return error_response(state, "GET", route, started, request_id, &err),
        };

    let stored = match store.get(&key).await {
        Ok(Some(obj)) => obj,
        Ok(None) => {
            let err = RustoraError::not_found(format!("resource '{name}' not found"));
            return error_response(state, "GET", route, started, request_id, &err);
        }
        Err(err) => return error_response(state, "GET", route, started, request_id, &err),
    };

    let mut env: ObjectEnvelope<serde_json::Value, serde_json::Value> =
        match serde_json::from_slice(&stored.payload) {
            Ok(env) => env,
            Err(err) => {
                let e = RustoraError::internal(format!("failed to decode stored resource: {err}"));
                return error_response(state, "GET", route, started, request_id, &e);
            }
        };
    env.metadata.resource_version = stored.resource_version;

    record_response_metrics(state, "GET", route, StatusCode::OK, started, None);
    (StatusCode::OK, Json(env)).into_response()
}

async fn handle_update_namespaced(
    State(state): State<ApiState>,
    Path((namespace, resource, name)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(input): Json<ResourceEnvelopeInput>,
) -> Response {
    update_resource_impl(
        &state,
        "/api/v1alpha1/namespaces/:ns/resources/:res/:name",
        Some(namespace),
        resource,
        name,
        headers,
        input,
    )
    .await
}

async fn handle_update_cluster(
    State(state): State<ApiState>,
    Path((resource, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<ResourceEnvelopeInput>,
) -> Response {
    update_resource_impl(
        &state,
        "/api/v1alpha1/resources/:res/:name",
        None,
        resource,
        name,
        headers,
        input,
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn update_resource_impl(
    state: &ApiState,
    route: &str,
    namespace: Option<String>,
    resource: String,
    name: String,
    headers: HeaderMap,
    input: ResourceEnvelopeInput,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);

    if let Err(err) = enforce_authn_authz(
        state,
        &headers,
        &request_id,
        Action::Update,
        ResourceRef {
            api_group: DEFAULT_API_GROUP.to_owned(),
            resource: resource.clone(),
            namespace: namespace.clone(),
            name: Some(name.clone()),
        },
    )
    .await
    {
        return error_response(state, "PUT", route, started, request_id, &err);
    }

    if let Err(err) = reject_generic_catalog_plural(&resource) {
        return error_response(state, "PUT", route, started, request_id, &err);
    }

    if input.name != name {
        let err = RustoraError::invalid_argument("payload name must match URL path name")
            .with_detail("name", format!("expected '{name}'"));
        return error_response(state, "PUT", route, started, request_id, &err);
    }

    let Some(expected_rv) = input.resource_version.filter(|&rv| rv > 0) else {
        let err = RustoraError::invalid_argument(
            "resourceVersion is required for optimistic concurrency updates",
        )
        .with_detail(
            "resourceVersion",
            "must be a positive integer matching current revision",
        );
        return error_response(state, "PUT", route, started, request_id, &err);
    };

    if let Err(err) = validate_create_input(&resource, namespace.as_deref(), &input) {
        return error_response(state, "PUT", route, started, request_id, &err);
    }

    let store = match require_state_store(state) {
        Ok(s) => s,
        Err(err) => return error_response(state, "PUT", route, started, request_id, &err),
    };

    let key =
        match state
            .keyspace
            .resource_key(DEFAULT_API_GROUP, &resource, namespace.as_deref(), &name)
        {
            Ok(k) => k,
            Err(err) => return error_response(state, "PUT", route, started, request_id, &err),
        };

    let existing = match store.get(&key).await {
        Ok(Some(obj)) => obj,
        Ok(None) => {
            let err = RustoraError::not_found(format!("resource '{name}' not found"));
            return error_response(state, "PUT", route, started, request_id, &err);
        }
        Err(err) => return error_response(state, "PUT", route, started, request_id, &err),
    };

    let mut current_env: ObjectEnvelope<serde_json::Value, serde_json::Value> =
        match serde_json::from_slice(&existing.payload) {
            Ok(env) => env,
            Err(err) => {
                let e = RustoraError::internal(format!("failed to decode stored resource: {err}"));
                return error_response(state, "PUT", route, started, request_id, &e);
            }
        };

    current_env.metadata.generation = current_env.metadata.generation.saturating_add(1);
    current_env.metadata.labels = input.labels;
    current_env.metadata.annotations = input.annotations;
    current_env.spec = input.spec;
    if input.status.is_some() {
        current_env.status = input.status;
    }

    let payload = match serde_json::to_vec(&current_env) {
        Ok(bytes) => bytes,
        Err(err) => {
            let e = RustoraError::internal(format!("failed to serialize updated resource: {err}"));
            return error_response(state, "PUT", route, started, request_id, &e);
        }
    };

    let new_rv = match store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(ResourceVersion(expected_rv)),
        )
        .await
    {
        Ok(rv) => rv,
        Err(err) => return error_response(state, "PUT", route, started, request_id, &err),
    };

    current_env.metadata.resource_version = new_rv;

    let _ = state
        .events
        .publish(DomainEvent::resource_change(
            &request_id,
            state.service_name.as_ref(),
            EventType::ResourceUpdated,
            key.as_str(),
            new_rv,
            DEFAULT_API_GROUP,
            &resource,
            namespace,
            &name,
        ))
        .await;

    record_response_metrics(state, "PUT", route, StatusCode::OK, started, None);
    (StatusCode::OK, Json(current_env)).into_response()
}

async fn handle_delete_namespaced(
    State(state): State<ApiState>,
    Path((namespace, resource, name)): Path<(String, String, String)>,
    Query(query): Query<ResourceVersionQuery>,
    headers: HeaderMap,
) -> Response {
    delete_resource_impl(
        &state,
        "/api/v1alpha1/namespaces/:ns/resources/:res/:name",
        Some(namespace),
        resource,
        name,
        query,
        headers,
    )
    .await
}

async fn handle_delete_cluster(
    State(state): State<ApiState>,
    Path((resource, name)): Path<(String, String)>,
    Query(query): Query<ResourceVersionQuery>,
    headers: HeaderMap,
) -> Response {
    delete_resource_impl(
        &state,
        "/api/v1alpha1/resources/:res/:name",
        None,
        resource,
        name,
        query,
        headers,
    )
    .await
}

async fn delete_resource_impl(
    state: &ApiState,
    route: &str,
    namespace: Option<String>,
    resource: String,
    name: String,
    query: ResourceVersionQuery,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);

    if let Err(err) = enforce_authn_authz(
        state,
        &headers,
        &request_id,
        Action::Delete,
        ResourceRef {
            api_group: DEFAULT_API_GROUP.to_owned(),
            resource: resource.clone(),
            namespace: namespace.clone(),
            name: Some(name.clone()),
        },
    )
    .await
    {
        return error_response(state, "DELETE", route, started, request_id, &err);
    }

    if let Err(err) = reject_generic_catalog_plural(&resource) {
        return error_response(state, "DELETE", route, started, request_id, &err);
    }

    let store = match require_state_store(state) {
        Ok(s) => s,
        Err(err) => return error_response(state, "DELETE", route, started, request_id, &err),
    };

    let key =
        match state
            .keyspace
            .resource_key(DEFAULT_API_GROUP, &resource, namespace.as_deref(), &name)
        {
            Ok(k) => k,
            Err(err) => return error_response(state, "DELETE", route, started, request_id, &err),
        };

    let expected_rv = query
        .resource_version
        .map_or(ResourceVersion::UNSET, ResourceVersion);

    let deleted_rv = match store.delete(&key, expected_rv).await {
        Ok(rv) => rv,
        Err(err) => return error_response(state, "DELETE", route, started, request_id, &err),
    };

    let _ = state
        .events
        .publish(DomainEvent::resource_change(
            &request_id,
            state.service_name.as_ref(),
            EventType::ResourceDeleted,
            key.as_str(),
            deleted_rv,
            DEFAULT_API_GROUP,
            &resource,
            namespace,
            &name,
        ))
        .await;

    record_response_metrics(state, "DELETE", route, StatusCode::OK, started, None);
    (
        StatusCode::OK,
        Json(DeleteResourceResponse {
            deleted: true,
            resource_version: deleted_rv,
        }),
    )
        .into_response()
}

async fn handle_not_found(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let err = RustoraError::not_found("requested API route was not found");
    error_response(&state, "UNKNOWN", "/fallback", started, request_id, &err)
}

async fn handle_watch_namespaced(
    State(state): State<ApiState>,
    Path((namespace, resource)): Path<(String, String)>,
    Query(query): Query<ResourceVersionQuery>,
    headers: HeaderMap,
) -> Response {
    watch_resources_impl(
        &state,
        "/api/v1alpha1/namespaces/:ns/watch/:res",
        Some(namespace),
        resource,
        query,
        headers,
    )
    .await
}

async fn handle_watch_cluster(
    State(state): State<ApiState>,
    Path(resource): Path<String>,
    Query(query): Query<ResourceVersionQuery>,
    headers: HeaderMap,
) -> Response {
    watch_resources_impl(
        &state,
        "/api/v1alpha1/watch/:res",
        None,
        resource,
        query,
        headers,
    )
    .await
}

async fn watch_resources_impl(
    state: &ApiState,
    route: &str,
    namespace: Option<String>,
    resource: String,
    query: ResourceVersionQuery,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);

    if let Err(err) = enforce_authn_authz(
        state,
        &headers,
        &request_id,
        Action::Watch,
        ResourceRef {
            api_group: DEFAULT_API_GROUP.to_owned(),
            resource: resource.clone(),
            namespace: namespace.clone(),
            name: None,
        },
    )
    .await
    {
        return error_response(state, "GET", route, started, request_id, &err);
    }

    if let Err(err) = reject_generic_catalog_plural(&resource) {
        return error_response(state, "GET", route, started, request_id, &err);
    }

    let store = match require_state_store(state) {
        Ok(s) => s,
        Err(err) => return error_response(state, "GET", route, started, request_id, &err),
    };

    let prefix =
        match state
            .keyspace
            .collection_prefix(DEFAULT_API_GROUP, &resource, namespace.as_deref())
        {
            Ok(p) => p,
            Err(err) => return error_response(state, "GET", route, started, request_id, &err),
        };

    let start_rv = query.resource_version.map(ResourceVersion);
    let watch_stream = match store.watch(&prefix, start_rv).await {
        Ok(stream) => stream,
        Err(err) => return error_response(state, "GET", route, started, request_id, &err),
    };

    let shutdown_rx = state.shutdown_rx.clone();
    let sse_stream = futures_util::stream::unfold(
        (watch_stream, shutdown_rx),
        |(mut stream, mut shutdown)| async move {
            let next_item = if let Some(ref mut rx) = shutdown {
                if *rx.borrow() {
                    return None;
                }
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return None;
                        }
                        stream.next().await
                    }
                    item = stream.next() => item,
                }
            } else {
                stream.next().await
            };

            let item = next_item?;
            let sse_event = match item {
                Ok(ev) => {
                    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                    Ok::<SseEvent, Infallible>(SseEvent::default().event("watch").data(data))
                }
                Err(err) => {
                    let payload = serde_json::to_string(&ApiErrorResponse::from_error(&err, None))
                        .unwrap_or_else(|_| "{}".to_owned());
                    Ok::<SseEvent, Infallible>(SseEvent::default().event("error").data(payload))
                }
            };
            Some((sse_event, (stream, shutdown)))
        },
    );

    let boxed: std::pin::Pin<
        Box<dyn Stream<Item = std::result::Result<SseEvent, Infallible>> + Send>,
    > = Box::pin(sse_stream);

    record_response_metrics(state, "GET", route, StatusCode::OK, started, None);
    Sse::new(boxed)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use http::Request;
    use tower::ServiceExt;

    use super::*;

    fn test_router() -> Router {
        let state = ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("rustora-control-plane"),
        );
        build_router(state, Duration::from_secs(10))
    }

    #[tokio::test]
    async fn healthz_returns_ok_and_request_id()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let app = test_router();
        let req = Request::builder().uri("/healthz").body(Body::empty())?;
        let resp = app.oneshot(req).await?;

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key(REQUEST_ID_HEADER));
        Ok(())
    }

    #[tokio::test]
    async fn platform_meta_returns_unverified_foundation_status()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let app = test_router();
        let req = Request::builder()
            .uri("/api/v1alpha1/meta")
            .body(Body::empty())?;
        let resp = app.oneshot(req).await?;

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 64).await?;
        let info: PlatformInfo = serde_json::from_slice(&body)?;
        assert_eq!(info.product, "RUSTORA");
        assert_eq!(info.api_version, "v1alpha1");
        assert_eq!(info.compatibility_status.as_str(), "unverified-foundation");
        Ok(())
    }

    #[tokio::test]
    async fn protected_resource_route_fails_closed_without_auth()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let app = test_router();
        let req = Request::builder()
            .uri("/api/v1alpha1/namespaces/prod/resources/workloads")
            .body(Body::empty())?;
        let resp = app.oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[derive(Debug)]
    struct WorkerJwtAuthenticator;

    #[async_trait::async_trait]
    impl Authenticator for WorkerJwtAuthenticator {
        async fn authenticate(&self, _credentials: &AuthCredentials) -> Result<Principal> {
            Ok(Principal::new(
                "system:node:worker-a",
                PrincipalKind::WorkerNode,
            ))
        }
    }

    #[derive(Debug)]
    struct AllowAllAuthorizer;

    impl Authorizer for AllowAllAuthorizer {
        fn authorize(&self, _request: &AccessRequest) -> Result<AuthzDecision> {
            Ok(AuthzDecision::Allow {
                matched_policy: "test-allow-all".to_owned(),
            })
        }
    }

    #[tokio::test]
    async fn operator_rest_denies_worker_jwt_even_if_authorizer_allows()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let state = ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("rustora-control-plane"),
        )
        .with_authenticator(std::sync::Arc::new(WorkerJwtAuthenticator))
        .with_authorizer(std::sync::Arc::new(AllowAllAuthorizer));
        let app = build_router(state, Duration::from_secs(10));
        let req = Request::builder()
            .uri("/api/v1alpha1/leadership")
            .header("authorization", "Bearer worker-token")
            .body(Body::empty())?;
        let resp = app.oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        Ok(())
    }

    #[tokio::test]
    async fn unknown_worker_path_fails_closed_instead_of_not_found()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let app = test_router();
        let req = Request::builder()
            .uri("/api/v1alpha1/nodes/worker-a/not-a-mounted-operation")
            .body(Body::empty())?;
        let resp = app.oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn admin_revoke_remains_oidc_not_worker_unknown_operation()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let app = test_router();
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1alpha1/nodes/worker-a/credentials/revoke")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"serialHex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reasonCode":"Admin"}"#,
            ))?;
        let resp = app.oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 16).await?;
        let text = String::from_utf8(body.to_vec())?;
        assert!(
            !text.contains("unknown worker operation"),
            "admin revoke must not be swallowed by worker catch-all: {text}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_openmetrics_text()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let app = test_router();
        let req = Request::builder().uri("/metrics").body(Body::empty())?;
        let resp = app.oneshot(req).await?;

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 64).await?;
        let text = String::from_utf8(body.to_vec())?;
        assert!(text.contains("rustora_build_info"));
        Ok(())
    }
}
