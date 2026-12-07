//! Gate 2C.4 OIDC/RBAC enrollment approval workflow HTTP routes.
//!
//! Endpoints (`api/openapi/v1alpha1/platform.openapi.yaml`):
//! - `GET  /api/v1alpha1/enrollments` — OIDC + RBAC `List`
//! - `GET  /api/v1alpha1/enrollments/{enrollmentId}` — OIDC admin `Get` OR poll-token Bearer
//! - `POST /api/v1alpha1/enrollments/{enrollmentId}/approve` — OIDC + RBAC `Approve`
//! - `POST /api/v1alpha1/enrollments/{enrollmentId}/reject` — OIDC + RBAC `Reject`
//! - `POST /api/v1alpha1/enrollments/{enrollmentId}/recover-issuance` — OIDC + RBAC `Update`

use std::time::Instant;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use http::StatusCode;
use rustora_core::{Result, RustoraError};
use rustora_security::{
    Action, EnrollmentDecisionRequest, EnrollmentPollView, EnrollmentRecord, EnrollmentState,
    Redacted, ResourceRef,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::rest::{
    ApiState, enforce_authn_authz, error_response, extract_request_id, record_response_metrics,
    require_enrollment_service,
};

const NODES_API_GROUP: &str = "nodes.rustora.io";
const ENROLLMENTS_RESOURCE: &str = "enrollments";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListEnrollmentsQuery {
    #[serde(default = "default_list_limit")]
    pub limit: usize,
}

const fn default_list_limit() -> usize {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentListResponse {
    pub items: Vec<EnrollmentRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentHttpResponse {
    pub enrollment_id: Uuid,
    pub node_name: String,
    pub node_uid: Uuid,
    pub state: EnrollmentState,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
    pub expires_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_serial_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_not_before_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_not_after_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_cert_chain_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_ca_bundle_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_approve_effective: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csr_pem: Option<String>,
}

impl From<&EnrollmentRecord> for EnrollmentHttpResponse {
    fn from(record: &EnrollmentRecord) -> Self {
        Self {
            enrollment_id: record.enrollment_id,
            node_name: record.node_name.clone(),
            node_uid: record.node_uid,
            state: record.state,
            created_at_unix: record.created_at_unix,
            updated_at_unix: record.updated_at_unix,
            expires_at_unix: record.expires_at_unix,
            issued_serial_hex: record.issued_serial_hex.clone(),
            issued_not_before_unix: record.issued_not_before_unix,
            issued_not_after_unix: record.issued_not_after_unix,
            issued_cert_chain_pem: if record.state.exposes_certificate_material() {
                record.issued_cert_chain_pem.clone()
            } else {
                None
            },
            issued_ca_bundle_pem: if record.state.exposes_certificate_material() {
                record.issued_ca_bundle_pem.clone()
            } else {
                None
            },
            decision_by: record.decision_by.clone(),
            decision_reason: record.decision_reason.clone(),
            auto_approve_effective: Some(record.auto_approve_effective),
            token_id: Some(record.token_id.clone()),
            csr_pem: if record.csr_pem.is_empty() {
                None
            } else {
                Some(record.csr_pem.clone())
            },
        }
    }
}

impl From<&EnrollmentPollView> for EnrollmentHttpResponse {
    fn from(view: &EnrollmentPollView) -> Self {
        Self {
            enrollment_id: view.enrollment_id,
            node_name: view.node_name.clone(),
            node_uid: view.node_uid,
            state: view.state,
            created_at_unix: view.created_at_unix,
            updated_at_unix: view.updated_at_unix,
            expires_at_unix: view.expires_at_unix,
            issued_serial_hex: view.issued_serial_hex.clone(),
            issued_not_before_unix: view.issued_not_before_unix,
            issued_not_after_unix: view.issued_not_after_unix,
            issued_cert_chain_pem: view.issued_cert_chain_pem.clone(),
            issued_ca_bundle_pem: view.issued_ca_bundle_pem.clone(),
            decision_by: None,
            decision_reason: view.decision_reason.clone(),
            auto_approve_effective: None,
            token_id: None,
            csr_pem: None,
        }
    }
}

/// Attaches Gate 2C.4 enrollment approval workflow routes to the control-plane router.
pub fn enrollment_routes(router: Router<ApiState>) -> Router<ApiState> {
    router
        .route("/api/v1alpha1/enrollments", get(handle_list_enrollments))
        .route(
            "/api/v1alpha1/enrollments/{enrollment_id}",
            get(handle_get_enrollment),
        )
        .route(
            "/api/v1alpha1/enrollments/{enrollment_id}/approve",
            post(handle_approve_enrollment),
        )
        .route(
            "/api/v1alpha1/enrollments/{enrollment_id}/reject",
            post(handle_reject_enrollment),
        )
        .route(
            "/api/v1alpha1/enrollments/{enrollment_id}/recover-issuance",
            post(handle_recover_issuance),
        )
}

fn enrollment_resource(name: Option<String>) -> ResourceRef {
    ResourceRef {
        api_group: NODES_API_GROUP.to_owned(),
        resource: ENROLLMENTS_RESOURCE.to_owned(),
        namespace: None,
        name,
    }
}

fn parse_enrollment_id(raw: &str) -> Result<Uuid> {
    Uuid::parse_str(raw).map_err(|_| {
        RustoraError::invalid_argument("enrollmentId must be a canonical UUIDv4 string")
    })
}

fn looks_like_poll_token(auth_header: &str) -> bool {
    auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .is_some_and(|token| token.starts_with("ept_"))
}

fn empty_decision() -> EnrollmentDecisionRequest {
    EnrollmentDecisionRequest { reason: None }
}

async fn handle_list_enrollments(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<ListEnrollmentsQuery>,
) -> axum::response::Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = "/api/v1alpha1/enrollments";
    let principal = match enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::List,
        enrollment_resource(None),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return error_response(&state, "GET", route, started, request_id, &err),
    };
    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => return error_response(&state, "GET", route, started, request_id, &err),
    };
    let limit = if query.limit == 0 {
        100
    } else {
        query.limit.min(1000)
    };
    match svc
        .list_enrollments_for_admin(&request_id, principal, limit)
        .await
    {
        Ok(items) => {
            record_response_metrics(&state, "GET", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(EnrollmentListResponse { items })).into_response()
        }
        Err(err) => error_response(&state, "GET", route, started, request_id, &err),
    }
}

async fn handle_get_enrollment(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(enrollment_id_raw): Path<String>,
) -> axum::response::Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = "/api/v1alpha1/enrollments/{enrollmentId}";
    let enrollment_id = match parse_enrollment_id(&enrollment_id_raw) {
        Ok(id) => id,
        Err(err) => return error_response(&state, "GET", route, started, request_id, &err),
    };
    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => return error_response(&state, "GET", route, started, request_id, &err),
    };
    let auth_header = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    if looks_like_poll_token(auth_header) {
        let raw = auth_header
            .strip_prefix("Bearer ")
            .or_else(|| auth_header.strip_prefix("bearer "))
            .unwrap_or_default();
        let token = Redacted::new(raw.to_owned());
        return match svc
            .get_enrollment_with_poll_token(&request_id, &token, enrollment_id)
            .await
        {
            Ok(view) => {
                record_response_metrics(&state, "GET", route, StatusCode::OK, started, None);
                (StatusCode::OK, Json(EnrollmentHttpResponse::from(&view))).into_response()
            }
            Err(err) => error_response(&state, "GET", route, started, request_id, &err),
        };
    }

    let principal = match enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::Get,
        enrollment_resource(Some(enrollment_id.to_string())),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return error_response(&state, "GET", route, started, request_id, &err),
    };
    match svc
        .inspect_enrollment_for_admin(&request_id, principal, enrollment_id)
        .await
    {
        Ok(record) => {
            record_response_metrics(&state, "GET", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(EnrollmentHttpResponse::from(&record))).into_response()
        }
        Err(err) => error_response(&state, "GET", route, started, request_id, &err),
    }
}

async fn handle_approve_enrollment(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(enrollment_id_raw): Path<String>,
    body: Option<Json<EnrollmentDecisionRequest>>,
) -> axum::response::Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = "/api/v1alpha1/enrollments/{enrollmentId}/approve";
    let enrollment_id = match parse_enrollment_id(&enrollment_id_raw) {
        Ok(id) => id,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let principal = match enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::Approve,
        enrollment_resource(Some(enrollment_id.to_string())),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let decision = body.map_or_else(empty_decision, |Json(b)| b);
    match svc
        .approve_enrollment(&request_id, principal, enrollment_id, &decision)
        .await
    {
        Ok(record) => {
            record_response_metrics(&state, "POST", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(EnrollmentHttpResponse::from(&record))).into_response()
        }
        Err(err) => error_response(&state, "POST", route, started, request_id, &err),
    }
}

async fn handle_reject_enrollment(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(enrollment_id_raw): Path<String>,
    body: Option<Json<EnrollmentDecisionRequest>>,
) -> axum::response::Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = "/api/v1alpha1/enrollments/{enrollmentId}/reject";
    let enrollment_id = match parse_enrollment_id(&enrollment_id_raw) {
        Ok(id) => id,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let principal = match enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::Reject,
        enrollment_resource(Some(enrollment_id.to_string())),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let decision = body.map_or_else(empty_decision, |Json(b)| b);
    match svc
        .reject_enrollment(&request_id, principal, enrollment_id, &decision)
        .await
    {
        Ok(record) => {
            record_response_metrics(&state, "POST", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(EnrollmentHttpResponse::from(&record))).into_response()
        }
        Err(err) => error_response(&state, "POST", route, started, request_id, &err),
    }
}

async fn handle_recover_issuance(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(enrollment_id_raw): Path<String>,
    body: Option<Json<EnrollmentDecisionRequest>>,
) -> axum::response::Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = "/api/v1alpha1/enrollments/{enrollmentId}/recover-issuance";
    let enrollment_id = match parse_enrollment_id(&enrollment_id_raw) {
        Ok(id) => id,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let principal = match enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::Update,
        enrollment_resource(Some(enrollment_id.to_string())),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };
    let decision = body.map_or_else(empty_decision, |Json(b)| b);
    match svc
        .recover_issuance_audit(&request_id, principal, enrollment_id, &decision)
        .await
    {
        Ok(record) => {
            record_response_metrics(&state, "POST", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(EnrollmentHttpResponse::from(&record))).into_response()
        }
        Err(err) => error_response(&state, "POST", route, started, request_id, &err),
    }
}
