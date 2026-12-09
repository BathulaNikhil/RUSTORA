//! Authorized durable audit read API (`ADR-029`).

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::get;
use rustora_core::{ErrorCode, RustoraError};
use rustora_security::{AccessRequest, Action, ResourceRef};
use uuid::Uuid;

use crate::rest::{ApiErrorResponse, ApiState, enforce_authn_authz, extract_request_id};

const AUDIT_API_GROUP: &str = "security.rustora.io";
const AUDIT_RESOURCE: &str = "auditevents";

/// Mounts `GET /api/v1alpha1/security/audit-events/{audit_id}`.
pub fn audit_routes(router: Router<ApiState>) -> Router<ApiState> {
    router.route(
        "/api/v1alpha1/security/audit-events/{audit_id}",
        get(get_audit_event),
    )
}

async fn get_audit_event(
    State(state): State<ApiState>,
    Path(audit_id): Path<Uuid>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let request_id = extract_request_id(&headers);
    let resource = ResourceRef {
        api_group: AUDIT_API_GROUP.to_owned(),
        resource: AUDIT_RESOURCE.to_owned(),
        namespace: None,
        name: Some(audit_id.to_string()),
    };

    if let Err(err) =
        enforce_authn_authz(&state, &headers, &request_id, Action::Get, resource).await
    {
        return ApiErrorResponse::from_error(&err, Some(request_id)).into_response();
    }

    let Some(pg) = state.pg_audit.as_ref() else {
        return ApiErrorResponse::from_error(
            &RustoraError::unavailable("durable audit store is not configured"),
            Some(request_id),
        )
        .into_response();
    };

    match pg.get_event(audit_id).await {
        Ok(Some(event)) => Json(event).into_response(),
        Ok(None) => ApiErrorResponse::from_error(
            &RustoraError::not_found("audit event not found"),
            Some(request_id),
        )
        .into_response(),
        Err(err) => ApiErrorResponse::from_error(&err, Some(request_id)).into_response(),
    }
}

/// Helper for tests: authorize Get on auditevents using the state's authorizer.
pub fn authorize_audit_get(
    authorizer: &dyn rustora_security::Authorizer,
    principal: &rustora_security::Principal,
    audit_id: Uuid,
) -> rustora_core::Result<bool> {
    let decision = authorizer.authorize(&AccessRequest {
        principal: principal.clone(),
        action: Action::Get,
        resource: ResourceRef {
            api_group: AUDIT_API_GROUP.to_owned(),
            resource: AUDIT_RESOURCE.to_owned(),
            namespace: None,
            name: Some(audit_id.to_string()),
        },
    })?;
    Ok(decision.is_allowed())
}

#[allow(dead_code)]
fn _error_code_used() -> ErrorCode {
    ErrorCode::PermissionDenied
}
