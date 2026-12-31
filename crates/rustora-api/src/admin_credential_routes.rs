//! Administrator Bearer credential revocation routes (`ADR-028` / Gate 2C.6.4).
//!
//! `POST /api/v1alpha1/nodes/{name}/credentials/revoke` — OIDC + `Action::Revoke` on
//! `security.rustora.io/nodecredentials/{name}`. Not mounted behind worker mTLS middleware.

use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::post;
use http::StatusCode;
use jiff::Timestamp;
use rustora_core::{Result, RustoraError};
use rustora_security::{
    Action, ResourceRef, RevocationReasonCode, validate_revocation_operation_id,
};
use serde::{Deserialize, Serialize};

use crate::rest::{
    ApiState, enforce_authn_authz, error_response, extract_request_id, record_response_metrics,
    require_enrollment_service,
};

const SECURITY_API_GROUP: &str = "security.rustora.io";
const NODE_CREDENTIALS_RESOURCE: &str = "nodecredentials";
const REVOKE_ROUTE: &str = "/api/v1alpha1/nodes/{name}/credentials/revoke";
const IDEMPOTENCY_HEADER: &str = "idempotency-key";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeNodeCredentialRequest {
    pub serial_hex: String,
    pub reason_code: RevocationReasonCode,
    #[serde(default)]
    pub reason_detail: Option<String>,
    #[serde(default)]
    pub revoke_previous_in_grace: Option<bool>,
    /// Ignored when `Idempotency-Key` header is present (header wins per ADR-028).
    #[serde(default)]
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeNodeCredentialResponse {
    pub node_name: String,
    pub revoked_serials: Vec<String>,
    pub revoked_at: String,
    pub operation_id: String,
    pub already_revoked: bool,
}

/// Mounts the admin revoke route onto an existing router (Bearer, not worker mTLS).
pub fn admin_credential_routes(router: Router<ApiState>) -> Router<ApiState> {
    router.route(REVOKE_ROUTE, post(handle_revoke_credentials))
}

fn nodecredentials_resource(name: &str) -> ResourceRef {
    ResourceRef {
        api_group: SECURITY_API_GROUP.to_owned(),
        resource: NODE_CREDENTIALS_RESOURCE.to_owned(),
        namespace: None,
        name: Some(name.to_owned()),
    }
}

fn extract_idempotency_key(
    headers: &HeaderMap,
    body: &RevokeNodeCredentialRequest,
) -> Result<String> {
    if let Some(raw) = headers
        .get(IDEMPOTENCY_HEADER)
        .or_else(|| headers.get("Idempotency-Key"))
        .and_then(|v| v.to_str().ok())
    {
        let key = raw.trim();
        validate_revocation_operation_id(key)?;
        return Ok(key.to_owned());
    }
    if let Some(body_id) = body
        .operation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_revocation_operation_id(body_id)?;
        return Ok(body_id.to_owned());
    }
    Err(RustoraError::invalid_argument(
        "Idempotency-Key header is required",
    ))
}

fn format_revoked_at_rfc3339(unix: i64) -> String {
    Timestamp::from_second(unix).map_or_else(|_| format!("{unix}"), |ts| ts.to_string())
}

async fn handle_revoke_credentials(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<RevokeNodeCredentialRequest>,
) -> axum::response::Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = REVOKE_ROUTE;

    let principal = match enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::Revoke,
        nodecredentials_resource(&name),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };

    // Worker principals must not use the admin Bearer revoke API (`UD-2C6-01` deferred).
    if principal.kind == rustora_security::PrincipalKind::WorkerNode {
        let err = RustoraError::permission_denied(
            "worker node principals cannot invoke administrator credential revocation",
        );
        return error_response(&state, "POST", route, started, request_id, &err);
    }

    let operation_id = match extract_idempotency_key(&headers, &body) {
        Ok(id) => id,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };

    let svc = match require_enrollment_service(&state) {
        Ok(svc) => svc,
        Err(err) => return error_response(&state, "POST", route, started, request_id, &err),
    };

    let revoke_previous = body.revoke_previous_in_grace.unwrap_or(true);
    match svc
        .revoke_node_credentials(
            &request_id,
            principal,
            &name,
            &body.serial_hex,
            body.reason_code,
            body.reason_detail.as_deref(),
            revoke_previous,
            &operation_id,
        )
        .await
    {
        Ok(result) => {
            if let Ok(store) = crate::rest::require_state_store(&state) {
                let mut outstanding = result.revoked_serials.clone();
                outstanding.push(body.serial_hex.clone());
                if let Ok(Some(issued)) = svc.get_issued_certificate_record(&body.serial_hex).await
                    && let Ok(Some(enrollment)) =
                        svc.get_enrollment_record(issued.enrollment_id).await
                {
                    outstanding.extend(enrollment.issued_serial_hex);
                    outstanding.extend(enrollment.previous_serial_hex);
                }
                if let Err(err) = crate::node_store::revoke_node_if_present(
                    store.clone(),
                    &state.keyspace,
                    &name,
                    &outstanding,
                )
                .await
                {
                    return error_response(&state, "POST", route, started, request_id, &err);
                }
            }
            let status = StatusCode::OK;
            record_response_metrics(&state, "POST", route, status, started, None);
            (
                status,
                Json(RevokeNodeCredentialResponse {
                    node_name: result.node_name,
                    revoked_serials: result.revoked_serials,
                    revoked_at: format_revoked_at_rfc3339(result.revoked_at_unix),
                    operation_id: result.operation_id,
                    already_revoked: result.already_revoked,
                }),
            )
                .into_response()
        }
        Err(err) => error_response(&state, "POST", route, started, request_id, &err),
    }
}
