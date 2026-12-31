//! Gate 2C.5 WP4 — opt-in worker mTLS authorization middleware and helpers.
//!
//! Composes WP2 [`PeerClientCertificate`] + WP3 [`ClientCertAuthenticator`] with UID/name
//! self-scoping. Applied only to worker route groups (WP5); never globally on OIDC admin routes.

use axum::Router;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rustora_core::{Result, RustoraError};
use rustora_security::{
    Action, AuditEvent, AuditOutcome, AuditSink, AuditStage, AuthenticatedNodeSession,
    PeerClientCertificate, Principal, PrincipalKind, ResourceRef, WorkerIdentityAssertion,
    WorkerOwnedScope, WorkerSelfOperation, auth_now_unix, authorize_worker_self_scope,
    reject_worker_privilege_escalation, require_worker_session,
};
use uuid::Uuid;

use crate::rest::{ApiErrorResponse, ApiState, REQUEST_ID_HEADER, extract_request_id};

const WORKER_AUTHZ_API_GROUP: &str = "platform.rustora.io";
const WORKER_AUTHZ_RESOURCE: &str = "workersessions";

/// Axum extractor for the trusted worker session inserted by [`worker_mtls_authz_middleware`].
#[derive(Debug, Clone)]
pub struct WorkerSession(pub AuthenticatedNodeSession);

impl WorkerSession {
    #[must_use]
    pub fn session(&self) -> &AuthenticatedNodeSession {
        &self.0
    }

    #[must_use]
    pub fn into_session(self) -> AuthenticatedNodeSession {
        self.0
    }
}

impl FromRequestParts<ApiState> for WorkerSession {
    type Rejection = ApiErrorResponse;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &ApiState,
    ) -> impl std::future::Future<Output = std::result::Result<Self, Self::Rejection>> + Send {
        let request_id = extract_request_id(&parts.headers);
        let result = match parts.extensions.get::<AuthenticatedNodeSession>() {
            Some(session) => Ok(Self(session.clone())),
            None => Err(ApiErrorResponse::from_error(
                &RustoraError::unauthenticated(
                    "worker authorization requires an authenticated node session",
                ),
                Some(request_id),
            )),
        };
        std::future::ready(result)
    }
}

/// Parses `/api/v1alpha1/nodes/{name}/...` and returns the path node name when present.
#[must_use]
pub fn extract_path_node_name(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/api/v1alpha1/nodes/")?;
    let name = rest.split('/').next().filter(|s| !s.is_empty())?;
    Some(name)
}

/// Maps method + path to an approved worker self-operation when recognizable.
#[must_use]
pub fn classify_worker_operation(method: &str, path: &str) -> Option<WorkerSelfOperation> {
    let rest = path.strip_prefix("/api/v1alpha1/nodes/")?;
    let mut parts = rest.split('/');
    let _name = parts.next()?;
    let first = parts.next();
    let second = parts.next();
    let third = parts.next();
    let fourth = parts.next();
    if parts.next().is_some() {
        return None;
    }
    match (method, first, second, third, fourth) {
        ("PUT", Some("register"), None, None, None) => Some(WorkerSelfOperation::Register),
        ("POST", Some("heartbeat"), None, None, None) => Some(WorkerSelfOperation::Heartbeat),
        ("GET", Some("workloads"), None, None, None) => Some(WorkerSelfOperation::ListWorkloads),
        ("GET", Some("workloads"), Some("watch"), None, None) => {
            Some(WorkerSelfOperation::WatchWorkloads)
        }
        ("PUT", Some("workloads"), Some(_ns), Some(_wl), Some("status")) => {
            Some(WorkerSelfOperation::UpdateWorkloadStatus)
        }
        ("POST", Some("credentials"), Some("renew"), None, None) => {
            Some(WorkerSelfOperation::RenewCredentials)
        }
        ("GET", Some("credentials"), None, None, None) => Some(WorkerSelfOperation::GetCredentials),
        _ => None,
    }
}

/// Reads optional identity assertions from query string (never authoritative).
#[must_use]
pub fn identity_assertions_from_query(query: Option<&str>) -> WorkerIdentityAssertion {
    let mut assertion = WorkerIdentityAssertion::default();
    let Some(query) = query else {
        return assertion;
    };
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next().unwrap_or_default();
        let value = kv.next().unwrap_or_default();
        match key {
            "nodeUid" | "node_uid" => {
                if let Ok(uid) = Uuid::parse_str(value) {
                    assertion.claimed_node_uid = Some(uid);
                }
            }
            "nodeName" | "node_name" if !value.is_empty() => {
                assertion.claimed_node_name = Some(value.to_owned());
            }
            _ => {}
        }
    }
    assertion
}

/// Enforces worker mTLS authentication + self-scope for a single request context.
///
/// Does **not** consult OIDC Bearer credentials for worker authentication. Spoof headers
/// (`X-Node-ID`, `X-Client-Cert`, `X-Forwarded-Client-Cert`) are ignored for identity.
pub async fn enforce_worker_mtls_authz(
    state: &ApiState,
    _headers: &HeaderMap,
    peer: Option<&PeerClientCertificate>,
    request_id: &str,
    method: &str,
    path: &str,
    query: Option<&str>,
) -> Result<(AuthenticatedNodeSession, WorkerOwnedScope)> {
    let Some(authenticator) = state.client_cert_authenticator.as_ref() else {
        record_worker_authz_audit(
            state.audit_sink.as_ref(),
            request_id,
            &Principal::new("system:unauthenticated", PrincipalKind::ServiceAccount),
            Action::Get,
            AuditOutcome::Denied,
            "worker_authz_denied:authenticator_not_configured",
        )
        .await?;
        return Err(RustoraError::unauthenticated(
            "worker authentication is required and no client certificate authenticator is configured",
        ));
    };

    let session = authenticator
        .authenticate(request_id, peer, auth_now_unix())
        .await?;

    enforce_authenticated_worker_session(state, request_id, &session).await?;

    let mut assertion = identity_assertions_from_query(query);
    assertion.path_node_name = extract_path_node_name(path).map(str::to_owned);

    let Some(operation) = classify_worker_operation(method, path) else {
        record_worker_authz_audit(
            state.audit_sink.as_ref(),
            request_id,
            session.principal(),
            Action::Get,
            AuditOutcome::Denied,
            "worker_authz_denied:unknown_operation",
        )
        .await?;
        return Err(RustoraError::permission_denied(
            "unknown worker operation is denied",
        ));
    };

    if assertion.path_node_name.is_none() {
        record_worker_authz_audit(
            state.audit_sink.as_ref(),
            request_id,
            session.principal(),
            operation.action(),
            AuditOutcome::Denied,
            "worker_authz_denied:missing_path_node_scope",
        )
        .await?;
        return Err(RustoraError::permission_denied(
            "worker authorization requires a self-scoped node path",
        ));
    }

    let scope = match authorize_worker_self_scope(&session, operation, &assertion) {
        Ok(scope) => scope,
        Err(err) => {
            record_worker_authz_audit(
                state.audit_sink.as_ref(),
                request_id,
                session.principal(),
                operation.action(),
                AuditOutcome::Denied,
                "worker_authz_denied:scope_mismatch",
            )
            .await?;
            return Err(sanitize_worker_authz_error(&err));
        }
    };

    state.metrics.record_authz_decision("allow");
    record_worker_authz_audit(
        state.audit_sink.as_ref(),
        request_id,
        session.principal(),
        operation.action(),
        AuditOutcome::Allowed,
        format!(
            "worker_authz_allowed:{} node_uid={}",
            operation.as_str(),
            scope.node_uid()
        ),
    )
    .await?;

    Ok((session, scope))
}

/// Axum middleware: authenticate worker, enforce self-scope, insert [`AuthenticatedNodeSession`].
pub async fn worker_mtls_authz_middleware(
    State(state): State<ApiState>,
    mut req: Request,
    next: Next,
) -> Response {
    // Prevent caller/layer injection of a forged session.
    req.extensions_mut().remove::<AuthenticatedNodeSession>();

    let request_id = req
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let peer = req.extensions().get::<PeerClientCertificate>().cloned();

    match enforce_worker_mtls_authz(
        &state,
        req.headers(),
        peer.as_ref(),
        &request_id,
        &method,
        &path,
        query.as_deref(),
    )
    .await
    {
        Ok((session, _scope)) => {
            req.extensions_mut().insert(session);
            next.run(req).await
        }
        Err(err) => {
            state.metrics.record_authz_decision("deny");
            ApiErrorResponse::from_error(&err, Some(request_id)).into_response()
        }
    }
}

/// Builds an opt-in worker-protected router nest (WP5 mounts / WP4 HTTP tests).
pub fn worker_protected_router(state: ApiState, inner: Router<ApiState>) -> Router<ApiState> {
    inner.layer(axum::middleware::from_fn_with_state(
        state,
        worker_mtls_authz_middleware,
    ))
}

/// Helper for WP5 handlers: authorize using the trusted session + local assertions.
pub fn authorize_session_for_operation(
    session: &AuthenticatedNodeSession,
    operation: WorkerSelfOperation,
    path_node_name: &str,
    claimed_node_uid: Option<Uuid>,
    claimed_node_name: Option<&str>,
) -> Result<WorkerOwnedScope> {
    reject_worker_privilege_escalation(session)?;
    authorize_worker_self_scope(
        session,
        operation,
        &WorkerIdentityAssertion {
            path_node_name: Some(path_node_name.to_owned()),
            claimed_node_name: claimed_node_name.map(str::to_owned),
            claimed_node_uid,
        },
    )
}

async fn enforce_authenticated_worker_session(
    state: &ApiState,
    request_id: &str,
    session: &AuthenticatedNodeSession,
) -> Result<()> {
    if let Err(err) = require_worker_session(session) {
        record_worker_authz_audit(
            state.audit_sink.as_ref(),
            request_id,
            session.principal(),
            Action::Get,
            AuditOutcome::Denied,
            "worker_authz_denied:invalid_worker_session",
        )
        .await?;
        return Err(sanitize_worker_authz_error(&err));
    }
    if let Err(err) = reject_worker_privilege_escalation(session) {
        record_worker_authz_audit(
            state.audit_sink.as_ref(),
            request_id,
            session.principal(),
            Action::Get,
            AuditOutcome::Denied,
            "worker_authz_denied:privilege_escalation",
        )
        .await?;
        return Err(sanitize_worker_authz_error(&err));
    }
    Ok(())
}

fn sanitize_worker_authz_error(err: &RustoraError) -> RustoraError {
    match err.code() {
        rustora_core::ErrorCode::PermissionDenied => {
            RustoraError::permission_denied(err.message().to_owned())
        }
        rustora_core::ErrorCode::Unauthenticated => {
            RustoraError::unauthenticated(err.message().to_owned())
        }
        rustora_core::ErrorCode::Unavailable | rustora_core::ErrorCode::Timeout => {
            RustoraError::unavailable(err.message().to_owned())
        }
        _ => RustoraError::permission_denied("worker authorization failed"),
    }
}

async fn record_worker_authz_audit(
    sink: &dyn AuditSink,
    request_id: &str,
    principal: &Principal,
    action: Action,
    outcome: AuditOutcome,
    reason: impl Into<String>,
) -> Result<()> {
    let event = AuditEvent::new(
        request_id,
        principal.clone(),
        action,
        ResourceRef {
            api_group: WORKER_AUTHZ_API_GROUP.to_owned(),
            resource: WORKER_AUTHZ_RESOURCE.to_owned(),
            namespace: None,
            name: None,
        },
        outcome,
    )
    .with_stage(AuditStage::ResponseComplete)
    .with_source_component("worker_authz")
    .with_reason(reason.into());
    sink.record(&event).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifier_recognizes_approved_operations_and_rejects_unknown() {
        assert_eq!(
            classify_worker_operation("PUT", "/api/v1alpha1/nodes/worker-a/register"),
            Some(WorkerSelfOperation::Register)
        );
        assert_eq!(
            classify_worker_operation("GET", "/api/v1alpha1/nodes/worker-a/workloads"),
            Some(WorkerSelfOperation::ListWorkloads)
        );
        assert_eq!(
            classify_worker_operation("GET", "/api/v1alpha1/nodes/worker-a/register"),
            None
        );
        assert_eq!(
            classify_worker_operation("POST", "/api/v1alpha1/nodes/worker-a/workloads"),
            None
        );
        assert_eq!(
            classify_worker_operation("GET", "/api/v1alpha1/nodes/worker-a/unknown"),
            None
        );
        assert_eq!(
            classify_worker_operation("POST", "/api/v1alpha1/nodes/worker-a/credentials/revoke"),
            None
        );
        assert_eq!(
            classify_worker_operation("GET", "/api/v1alpha1/namespaces/prod/workloads"),
            None
        );
        assert_eq!(
            classify_worker_operation(
                "PUT",
                "/api/v1alpha1/nodes/worker-a/workloads/default/wl-1/status/extra"
            ),
            None
        );
        assert_eq!(
            classify_worker_operation("PUT", "/api/v1alpha1/nodes/worker-a/register/"),
            None
        );
        assert_eq!(
            classify_worker_operation(
                "PUT",
                "/api/v1alpha1/nodes/worker-a/workloads/default/wl-1/status"
            ),
            Some(WorkerSelfOperation::UpdateWorkloadStatus)
        );
    }
}
