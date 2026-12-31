//! Gate 2C.5 WP5 — auth-gated `OpenAPI` worker route mounts (`ADR-025` / PROPOSAL-2C5-ROUTE-01).
//! Gate 2C.5 WP6 — route-level security audit for authorized not-implemented responses.
//! Gate 2C.6 WP 2C.6.2 — production `POST …/credentials/renew` handler.
//! Gate 2C.6 WP 2C.6.3 — `GET …/credentials` delivery + timer-only grace supersession.
//!
//! Exact paths (from `api/openapi/v1alpha1/platform.openapi.yaml` + ADR-025 §3.5):
//! 1. `PUT  /api/v1alpha1/nodes/{name}/register`
//! 2. `POST /api/v1alpha1/nodes/{name}/heartbeat`
//! 3. `GET  /api/v1alpha1/nodes/{name}/workloads`
//! 4. `GET  /api/v1alpha1/nodes/{name}/workloads/watch`
//! 5. `PUT  /api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status`
//! 6. `POST /api/v1alpha1/nodes/{name}/credentials/renew` (Gate 2C.6.2)
//! 7. `GET  /api/v1alpha1/nodes/{name}/credentials` (Gate 2C.6.3)
//!
//! Register/heartbeat are Gate 2D business handlers after WP3/WP4 authentication and
//! self-scope authorization. Workload list/watch/status remain HTTP 501 (Gate 2F / ADR-037).

use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use http::StatusCode;
use rustora_core::{NodeHeartbeatInput, NodeRegistrationInput, RustoraError};
use rustora_security::{
    Action, AuditEvent, AuditOutcome, AuditStage, EnrollmentRecord, EnrollmentState, ResourceRef,
    WorkerSelfOperation,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::node_store::{heartbeat_node, register_node};
use crate::rest::{
    ApiState, error_response, extract_request_id, record_response_metrics,
    require_enrollment_service, require_state_store,
};
use crate::worker_authz::{
    WorkerSession, authorize_session_for_operation, worker_protected_router,
};

const GATE_2D_DEFERRED: &str =
    "worker route is mounted and authorized; business implementation is deferred to Gate 2F";
const WORKER_ROUTE_API_GROUP: &str = "platform.rustora.io";
const WORKER_ROUTE_RESOURCE: &str = "workerroutes";
const SOURCE_COMPONENT: &str = "worker_routes";
const RENEW_ROUTE: &str = "/api/v1alpha1/nodes/{name}/credentials/renew";
const CREDENTIALS_ROUTE: &str = "/api/v1alpha1/nodes/{name}/credentials";

/// Builds the approved worker routes behind WP4 opt-in mTLS authorization middleware.
pub fn worker_routes(state: ApiState) -> Router<ApiState> {
    let inner = Router::new()
        .route(
            "/api/v1alpha1/nodes/{name}/register",
            put(handle_register),
        )
        .route(
            "/api/v1alpha1/nodes/{name}/heartbeat",
            post(handle_heartbeat),
        )
        .route(
            "/api/v1alpha1/nodes/{name}/workloads",
            get(handle_list_workloads_stub),
        )
        .route(
            "/api/v1alpha1/nodes/{name}/workloads/watch",
            get(handle_watch_workloads_stub),
        )
        .route(
            "/api/v1alpha1/nodes/{name}/workloads/{namespace}/{workload_name}/status",
            put(handle_workload_status_stub),
        )
        .route(RENEW_ROUTE, post(handle_renew_credentials))
        .route(CREDENTIALS_ROUTE, get(handle_get_credentials))
        // Deny-by-default catch-all for unclassified worker paths. Admin
        // `.../credentials/revoke` remains a more specific OIDC route and is not
        // registered on this mTLS nest.
        .route(
            "/api/v1alpha1/nodes/{name}/{*worker_path}",
            any(handle_unknown_worker_operation),
        );
    worker_protected_router(state, inner)
}

async fn handle_unknown_worker_operation() -> Response {
    let err = RustoraError::permission_denied("unknown worker operation is denied");
    crate::rest::ApiErrorResponse::from_error(&err, None).into_response()
}

/// `OpenAPI` `RenewNodeCredentialRequest`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewNodeCredentialRequest {
    pub csr_pem: String,
}

/// Renew response aligned to `OpenAPI` certificate fields.
///
/// Never includes private keys. Certificate material is withheld unless state is `Issued`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewNodeCredentialResponse {
    pub enrollment_id: Uuid,
    pub node_name: String,
    pub node_uid: Uuid,
    pub state: EnrollmentState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_certificate_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_serial_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_serial_valid_until_unix: Option<i64>,
    pub rotation_generation: u64,
}

impl From<&EnrollmentRecord> for RenewNodeCredentialResponse {
    fn from(record: &EnrollmentRecord) -> Self {
        let expose = record.state.exposes_certificate_material();
        Self {
            enrollment_id: record.enrollment_id,
            node_name: record.node_name.clone(),
            node_uid: record.node_uid,
            state: record.state,
            certificate_pem: if expose {
                record.issued_cert_chain_pem.clone()
            } else {
                None
            },
            ca_certificate_pem: if expose {
                record.issued_ca_bundle_pem.clone()
            } else {
                None
            },
            serial_hex: if expose {
                record.issued_serial_hex.clone()
            } else {
                None
            },
            expires_at_unix: if expose {
                record.issued_not_after_unix
            } else {
                None
            },
            previous_serial_hex: record.previous_serial_hex.clone(),
            previous_serial_valid_until_unix: record.previous_serial_valid_until_unix,
            rotation_generation: record.rotation_generation,
        }
    }
}

async fn handle_renew_credentials(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    session: WorkerSession,
    Json(body): Json<RenewNodeCredentialRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let trusted = session.session();

    if let Err(err) = authorize_session_for_operation(
        trusted,
        WorkerSelfOperation::RenewCredentials,
        &name,
        None,
        None,
    ) {
        return error_response(&state, "POST", RENEW_ROUTE, started, request_id, &err);
    }

    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => {
            return error_response(&state, "POST", RENEW_ROUTE, started, request_id, &err);
        }
    };

    let _ = svc
        .complete_rotation_grace_if_due(&request_id, trusted.enrollment_id())
        .await;

    match svc
        .renew_node_credentials(&request_id, trusted, &body.csr_pem)
        .await
    {
        Ok(record) => {
            let status = StatusCode::OK;
            record_response_metrics(&state, "POST", RENEW_ROUTE, status, started, None);
            (status, Json(RenewNodeCredentialResponse::from(&record))).into_response()
        }
        Err(err) => error_response(&state, "POST", RENEW_ROUTE, started, request_id, &err),
    }
}

async fn handle_get_credentials(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    session: WorkerSession,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let trusted = session.session();

    if let Err(err) = authorize_session_for_operation(
        trusted,
        WorkerSelfOperation::GetCredentials,
        &name,
        None,
        None,
    ) {
        return error_response(&state, "GET", CREDENTIALS_ROUTE, started, request_id, &err);
    }

    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => {
            return error_response(&state, "GET", CREDENTIALS_ROUTE, started, request_id, &err);
        }
    };

    match svc.deliver_current_credentials(&request_id, trusted).await {
        Ok(record) => {
            let status = StatusCode::OK;
            record_response_metrics(&state, "GET", CREDENTIALS_ROUTE, status, started, None);
            (status, Json(RenewNodeCredentialResponse::from(&record))).into_response()
        }
        Err(err) => error_response(&state, "GET", CREDENTIALS_ROUTE, started, request_id, &err),
    }
}

async fn handle_register(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    session: WorkerSession,
    body: axum::body::Bytes,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = "/api/v1alpha1/nodes/{name}/register";
    match register_after_authz(&state, &headers, &session, &name, &body, &request_id).await {
        Ok((status, node)) => {
            record_response_metrics(&state, "PUT", route, status, started, None);
            (status, Json(node)).into_response()
        }
        Err(err) => error_response(&state, "PUT", route, started, request_id, &err),
    }
}

async fn register_after_authz(
    state: &ApiState,
    _headers: &HeaderMap,
    session: &WorkerSession,
    path_node_name: &str,
    body: &[u8],
    request_id: &str,
) -> rustora_core::Result<(StatusCode, rustora_core::Node)> {
    let trusted = session.session();
    authorize_session_for_operation(
        trusted,
        WorkerSelfOperation::Register,
        path_node_name,
        None,
        None,
    )?;
    let input: NodeRegistrationInput = serde_json::from_slice(body).map_err(|_| {
        RustoraError::invalid_argument("invalid node registration JSON")
            .with_detail("body", "must be a NodeRegistrationInput object")
    })?;
    let store = require_state_store(state)?.clone();
    let enrollment = require_enrollment_service(state)?;
    let outcome = register_node(
        store,
        enrollment,
        &state.keyspace,
        path_node_name,
        trusted.node_uid(),
        Some(trusted.serial_hex().to_owned()),
        &input,
    )
    .await?;
    record_worker_business_audit(
        state,
        request_id,
        trusted.principal(),
        WorkerSelfOperation::Register,
        path_node_name,
        if outcome.created {
            "register_created"
        } else {
            "register_reconnect"
        },
    )
    .await?;
    let status = if outcome.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, outcome.node))
}

async fn handle_heartbeat(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    session: WorkerSession,
    body: axum::body::Bytes,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = "/api/v1alpha1/nodes/{name}/heartbeat";
    match heartbeat_after_authz(&state, &session, &name, &body, &request_id).await {
        Ok(response) => {
            state
                .metrics
                .record_worker_heartbeat(true, started.elapsed());
            record_response_metrics(&state, "POST", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(err) => {
            state
                .metrics
                .record_worker_heartbeat(false, started.elapsed());
            error_response(&state, "POST", route, started, request_id, &err)
        }
    }
}

async fn heartbeat_after_authz(
    state: &ApiState,
    session: &WorkerSession,
    path_node_name: &str,
    body: &[u8],
    request_id: &str,
) -> rustora_core::Result<rustora_core::NodeHeartbeatResponse> {
    let trusted = session.session();
    authorize_session_for_operation(
        trusted,
        WorkerSelfOperation::Heartbeat,
        path_node_name,
        None,
        None,
    )?;
    let input: NodeHeartbeatInput = serde_json::from_slice(body).map_err(|_| {
        RustoraError::invalid_argument("invalid node heartbeat JSON")
            .with_detail("body", "must be a NodeHeartbeatInput object")
    })?;
    let store = require_state_store(state)?.clone();
    let response = heartbeat_node(
        store,
        &state.keyspace,
        path_node_name,
        trusted.node_uid(),
        &input,
        state.heartbeat_interval_secs,
    )
    .await?;
    record_worker_business_audit(
        state,
        request_id,
        trusted.principal(),
        WorkerSelfOperation::Heartbeat,
        path_node_name,
        "heartbeat_accepted",
    )
    .await?;
    Ok(response)
}

async fn record_worker_business_audit(
    state: &ApiState,
    request_id: &str,
    principal: &rustora_security::Principal,
    operation: WorkerSelfOperation,
    path_node_name: &str,
    reason: &str,
) -> rustora_core::Result<()> {
    let event = AuditEvent::new(
        request_id,
        principal.clone(),
        operation.action(),
        ResourceRef {
            api_group: WORKER_ROUTE_API_GROUP.to_owned(),
            resource: WORKER_ROUTE_RESOURCE.to_owned(),
            namespace: None,
            name: Some(path_node_name.to_owned()),
        },
        AuditOutcome::Allowed,
    )
    .with_stage(AuditStage::ResponseComplete)
    .with_source_component(SOURCE_COMPONENT)
    .with_reason(format!("worker_route_response:{reason}"));
    state.audit_sink.record(&event).await
}

async fn handle_list_workloads_stub(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    session: WorkerSession,
) -> Response {
    not_implemented_after_authz(
        &state,
        &headers,
        "GET",
        "/api/v1alpha1/nodes/{name}/workloads",
        &session,
        &name,
        WorkerSelfOperation::ListWorkloads,
        "list_workloads",
    )
    .await
}

async fn handle_watch_workloads_stub(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    session: WorkerSession,
) -> Response {
    not_implemented_after_authz(
        &state,
        &headers,
        "GET",
        "/api/v1alpha1/nodes/{name}/workloads/watch",
        &session,
        &name,
        WorkerSelfOperation::WatchWorkloads,
        "watch_workloads",
    )
    .await
}

async fn handle_workload_status_stub(
    State(state): State<ApiState>,
    Path((name, _namespace, _workload_name)): Path<(String, String, String)>,
    headers: HeaderMap,
    session: WorkerSession,
) -> Response {
    // Namespace/workloadName never establish node ownership (ADR-025 / WP4).
    not_implemented_after_authz(
        &state,
        &headers,
        "PUT",
        "/api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status",
        &session,
        &name,
        WorkerSelfOperation::UpdateWorkloadStatus,
        "update_workload_status",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn not_implemented_after_authz(
    state: &ApiState,
    headers: &HeaderMap,
    method: &str,
    route: &str,
    session: &WorkerSession,
    path_node_name: &str,
    operation: WorkerSelfOperation,
    route_op: &str,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(headers);
    let trusted = session.session();

    // Defense in depth: middleware already scoped; re-assert path name against trusted session.
    if let Err(err) =
        authorize_session_for_operation(trusted, operation, path_node_name, None, None)
    {
        return error_response(state, method, route, started, request_id, &err);
    }

    // WP6: route-level audit for authorized access that returns explicit Unimplemented.
    // Fail closed — do not emit HTTP 501 if the mandatory audit record cannot be accepted.
    if let Err(err) = record_worker_route_unimplemented_audit(
        state,
        &request_id,
        trusted.principal(),
        operation.action(),
        path_node_name,
        route_op,
    )
    .await
    {
        return error_response(state, method, route, started, request_id, &err);
    }

    let err = RustoraError::unimplemented(GATE_2D_DEFERRED);
    error_response(state, method, route, started, request_id, &err)
}

async fn record_worker_route_unimplemented_audit(
    state: &ApiState,
    request_id: &str,
    principal: &rustora_security::Principal,
    action: Action,
    path_node_name: &str,
    route_op: &str,
) -> rustora_core::Result<()> {
    let event = AuditEvent::new(
        request_id,
        principal.clone(),
        action,
        ResourceRef {
            api_group: WORKER_ROUTE_API_GROUP.to_owned(),
            resource: WORKER_ROUTE_RESOURCE.to_owned(),
            namespace: None,
            name: Some(path_node_name.to_owned()),
        },
        // Authorized reach of a deferred handler is not a security denial; record as Failed
        // with an explicit not-implemented reason (HTTP 501), never as a business success.
        AuditOutcome::Failed,
    )
    .with_stage(AuditStage::ResponseComplete)
    .with_source_component(SOURCE_COMPONENT)
    .with_reason(format!(
        "worker_route_response:unimplemented op={route_op} http=501"
    ));
    state.audit_sink.record(&event).await
}
