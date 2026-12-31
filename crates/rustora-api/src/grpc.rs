//! Versioned gRPC (Tonic) control-plane services and deterministic error mapping (`ADR-014`, `ADR-019`, `ADR-020`).

use std::sync::Arc;

use rustora_core::{
    ErrorCode, PlatformInfo, ResourceVersion, RustoraError, reject_generic_catalog_plural,
};
use rustora_events::{DomainEvent, EventEngine, EventType};
use rustora_observability::{HealthRegistry, HealthState};
use rustora_security::{
    AccessRequest, Action, AuditEvent, AuditOutcome, AuditSink, AuthCredentials, Authenticator,
    Authorizer, AuthzDecision, DenyAllAuthorizer, Principal, PrincipalKind, ResourceRef,
    TracingAuditSink,
};
use rustora_state::{CompareAndSwap, Keyspace, LeadershipState, StateStore};
use tokio::sync::watch;
use tonic::{Code, Request, Response, Status};
use uuid::Uuid;

use crate::proto::v1alpha1::control_plane_meta_service_server::ControlPlaneMetaService;
use crate::proto::v1alpha1::control_plane_resource_service_server::ControlPlaneResourceService;
use crate::proto::v1alpha1::{
    CheckHealthRequest, CheckHealthResponse, ComponentHealthStatus, CreateResourceRequest,
    DeleteResourceRequest, DeleteResourceResponse, GetLeadershipStatusRequest,
    GetLeadershipStatusResponse, GetPlatformInfoRequest, GetPlatformInfoResponse,
    GetResourceRequest, ListResourcesRequest, ListResourcesResponse, ResourceRecordResponse,
    ServingStatus, UpdateResourceRequest,
};

/// Deterministically maps a domain [`RustoraError`] into a gRPC [`tonic::Status`].
pub fn error_to_status(err: &RustoraError) -> Status {
    let code = match err.code() {
        ErrorCode::InvalidArgument => Code::InvalidArgument,
        ErrorCode::Unauthenticated => Code::Unauthenticated,
        ErrorCode::PermissionDenied => Code::PermissionDenied,
        ErrorCode::NotFound => Code::NotFound,
        ErrorCode::AlreadyExists => Code::AlreadyExists,
        ErrorCode::Conflict => Code::Aborted,
        ErrorCode::FailedPrecondition => Code::FailedPrecondition,
        ErrorCode::ResourceExhausted => Code::ResourceExhausted,
        ErrorCode::Unimplemented => Code::Unimplemented,
        ErrorCode::Unavailable => Code::Unavailable,
        ErrorCode::Timeout => Code::DeadlineExceeded,
        ErrorCode::Internal => Code::Internal,
    };
    Status::new(code, err.message())
}

const fn map_health_state(state: HealthState) -> ServingStatus {
    match state {
        HealthState::Healthy => ServingStatus::Healthy,
        HealthState::Degraded => ServingStatus::Degraded,
        HealthState::Unhealthy => ServingStatus::Unhealthy,
    }
}

const MAX_GRPC_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Control-plane metadata, health, and leadership gRPC service (`rustora.v1alpha1.ControlPlaneMetaService`).
#[derive(Debug, Clone)]
pub struct ControlPlaneMetaGrpcService {
    platform_info: PlatformInfo,
    health: HealthRegistry,
    leadership: Option<watch::Receiver<LeadershipState>>,
    authenticator: Option<Arc<dyn Authenticator>>,
    authorizer: Arc<dyn Authorizer>,
    audit_sink: Arc<dyn AuditSink>,
}

impl ControlPlaneMetaGrpcService {
    pub fn new(health: HealthRegistry) -> Self {
        Self {
            platform_info: PlatformInfo::current(),
            health,
            leadership: None,
            authenticator: None,
            authorizer: Arc::new(DenyAllAuthorizer),
            audit_sink: Arc::new(TracingAuditSink),
        }
    }

    pub fn with_leadership(mut self, leadership: watch::Receiver<LeadershipState>) -> Self {
        self.leadership = Some(leadership);
        self
    }

    /// Configures authentication, authorization, and audit enforcement for protected metadata RPCs
    /// (such as `GetLeadershipStatus`).
    pub fn with_security(
        mut self,
        authenticator: Option<Arc<dyn Authenticator>>,
        authorizer: Arc<dyn Authorizer>,
        audit_sink: Arc<dyn AuditSink>,
    ) -> Self {
        self.authenticator = authenticator;
        self.authorizer = authorizer;
        self.audit_sink = audit_sink;
        self
    }
}

async fn reject_worker_grpc_principal(
    audit_sink: &Arc<dyn AuditSink>,
    request_id: &str,
    principal: &Principal,
    action: Action,
    resource: ResourceRef,
) -> Result<(), Status> {
    if principal.kind != PrincipalKind::WorkerNode {
        return Ok(());
    }
    let err = RustoraError::permission_denied("worker principals cannot call operator gRPC APIs");
    record_audit_checked(
        audit_sink,
        &AuditEvent::new(
            request_id,
            principal.clone(),
            action,
            resource,
            AuditOutcome::Denied,
        )
        .with_reason(err.message()),
    )
    .await;
    Err(error_to_status(&err))
}

async fn record_audit_checked(audit_sink: &Arc<dyn AuditSink>, event: &AuditEvent) {
    if let Err(err) = audit_sink.record(event).await {
        tracing::error!(
            audit_id = %event.audit_id,
            request_id = %event.request_id,
            error = %err,
            "failed to emit control-plane gRPC audit record"
        );
    }
}

fn validate_grpc_json_payload(payload: &[u8]) -> std::result::Result<(), Status> {
    if payload.is_empty() {
        return Err(error_to_status(&RustoraError::invalid_argument(
            "payload_json must not be empty",
        )));
    }
    if payload.len() > MAX_GRPC_PAYLOAD_BYTES {
        return Err(error_to_status(&RustoraError::new(
            ErrorCode::InvalidArgument,
            format!("payload_json exceeds maximum size of {MAX_GRPC_PAYLOAD_BYTES} bytes"),
        )));
    }
    let parsed: serde_json::Value = serde_json::from_slice(payload).map_err(|_| {
        error_to_status(&RustoraError::invalid_argument(
            "payload_json must be valid UTF-8 JSON",
        ))
    })?;
    if !parsed.is_object() {
        return Err(error_to_status(&RustoraError::invalid_argument(
            "payload_json must encode a JSON object",
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tonic::async_trait]
impl ControlPlaneMetaService for ControlPlaneMetaGrpcService {
    async fn get_platform_info(
        &self,
        _request: Request<GetPlatformInfoRequest>,
    ) -> Result<Response<GetPlatformInfoResponse>, Status> {
        let info = &self.platform_info;
        Ok(Response::new(GetPlatformInfoResponse {
            product: info.product.clone(),
            version: info.version.clone(),
            api_group: info.api_group.clone(),
            api_version: info.api_version.clone(),
            compatibility_status: info.compatibility_status.as_str().to_owned(),
            architecture_phase: info.architecture_phase.clone(),
        }))
    }

    async fn check_health(
        &self,
        request: Request<CheckHealthRequest>,
    ) -> Result<Response<CheckHealthResponse>, Status> {
        let filter = request.into_inner().component;
        let report = self.health.readiness_report().await;

        let components: Vec<ComponentHealthStatus> = report
            .components
            .into_iter()
            .filter(|c| filter.is_empty() || c.name == filter)
            .map(|c| ComponentHealthStatus {
                name: c.name,
                status: map_health_state(c.status).into(),
                detail: c.detail.unwrap_or_default(),
            })
            .collect();

        if !filter.is_empty() && components.is_empty() {
            return Err(error_to_status(&RustoraError::not_found(format!(
                "health component '{filter}' is not registered"
            ))));
        }

        Ok(Response::new(CheckHealthResponse {
            status: map_health_state(report.status).into(),
            components,
        }))
    }

    async fn get_leadership_status(
        &self,
        request: Request<GetLeadershipStatusRequest>,
    ) -> Result<Response<GetLeadershipStatusResponse>, Status> {
        let metadata = request.metadata();
        let request_id = metadata
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);

        let resource = ResourceRef {
            api_group: "coordination.rustora.io".to_owned(),
            resource: "leaders".to_owned(),
            namespace: None,
            name: None,
        };

        let Some(ref authenticator) = self.authenticator else {
            record_audit_checked(
                &self.audit_sink,
                &AuditEvent::new(
                    &request_id,
                    Principal::new("anonymous", PrincipalKind::HumanOidc),
                    Action::Get,
                    resource,
                    AuditOutcome::Denied,
                )
                .with_reason("authenticator not configured; failing closed"),
            )
            .await;
            return Err(error_to_status(&RustoraError::unauthenticated(
                "authentication is required and no authenticator is configured",
            )));
        };

        let auth_header = metadata
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();

        let creds = match AuthCredentials::from_authorization_header(auth_header) {
            Ok(creds) => creds,
            Err(err) => {
                record_audit_checked(
                    &self.audit_sink,
                    &AuditEvent::new(
                        &request_id,
                        Principal::new("anonymous", PrincipalKind::HumanOidc),
                        Action::Get,
                        resource.clone(),
                        AuditOutcome::Denied,
                    )
                    .with_reason(err.message()),
                )
                .await;
                return Err(error_to_status(&err));
            }
        };

        let principal = match authenticator.authenticate(&creds).await {
            Ok(principal) => principal,
            Err(err) => {
                record_audit_checked(
                    &self.audit_sink,
                    &AuditEvent::new(
                        &request_id,
                        Principal::new("unverified", PrincipalKind::HumanOidc),
                        Action::Get,
                        resource.clone(),
                        AuditOutcome::Denied,
                    )
                    .with_reason(err.message()),
                )
                .await;
                return Err(error_to_status(&err));
            }
        };

        reject_worker_grpc_principal(
            &self.audit_sink,
            &request_id,
            &principal,
            Action::Get,
            resource.clone(),
        )
        .await?;

        let decision = self
            .authorizer
            .authorize(&AccessRequest {
                principal: principal.clone(),
                action: Action::Get,
                resource: resource.clone(),
            })
            .map_err(|err| error_to_status(&err))?;

        match decision {
            AuthzDecision::Allow { matched_policy } => {
                record_audit_checked(
                    &self.audit_sink,
                    &AuditEvent::new(
                        &request_id,
                        principal,
                        Action::Get,
                        resource,
                        AuditOutcome::Allowed,
                    )
                    .with_reason(matched_policy),
                )
                .await;
            }
            AuthzDecision::Deny { reason } => {
                record_audit_checked(
                    &self.audit_sink,
                    &AuditEvent::new(
                        &request_id,
                        principal,
                        Action::Get,
                        resource,
                        AuditOutcome::Denied,
                    )
                    .with_reason(reason.clone()),
                )
                .await;
                return Err(error_to_status(&RustoraError::permission_denied(reason)));
            }
        }

        let Some(ref rx) = self.leadership else {
            return Err(error_to_status(&RustoraError::unavailable(
                "leader election is not enabled on this instance",
            )));
        };
        let state = rx.borrow().clone();
        Ok(Response::new(GetLeadershipStatusResponse {
            election_name: state.election_name,
            instance_id: state.instance_id,
            is_leader: state.is_leader,
            current_leader_id: state.current_leader_id.unwrap_or_default(),
            lease_id: state.lease_id,
            fencing_revision: state.fencing_revision,
        }))
    }
}

/// Authoritative etcd-backed gRPC resource service enforcing OIDC authentication,
/// deny-by-default RBAC authorization, audit logging, and event publication.
#[derive(Debug, Clone)]
pub struct ControlPlaneResourceGrpcService {
    service_name: Arc<str>,
    state_store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    authenticator: Arc<dyn Authenticator>,
    authorizer: Arc<dyn Authorizer>,
    audit_sink: Arc<dyn AuditSink>,
    events: EventEngine,
}

impl ControlPlaneResourceGrpcService {
    pub fn new(
        service_name: impl Into<String>,
        state_store: Arc<dyn StateStore>,
        keyspace: Keyspace,
        authenticator: Arc<dyn Authenticator>,
        authorizer: Arc<dyn Authorizer>,
        audit_sink: Arc<dyn AuditSink>,
        events: EventEngine,
    ) -> Self {
        Self {
            service_name: Arc::from(service_name.into()),
            state_store,
            keyspace,
            authenticator,
            authorizer,
            audit_sink,
            events,
        }
    }

    async fn enforce_grpc_security(
        &self,
        metadata: &tonic::metadata::MetadataMap,
        action: Action,
        resource: ResourceRef,
    ) -> Result<(String, Principal), Status> {
        let request_id = metadata
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);

        let raw_auth = metadata
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();

        let creds = match AuthCredentials::from_authorization_header(raw_auth) {
            Ok(creds) => creds,
            Err(err) => {
                let _ = self
                    .audit_sink
                    .record(
                        &AuditEvent::new(
                            &request_id,
                            Principal::new("anonymous", PrincipalKind::HumanOidc),
                            action,
                            resource.clone(),
                            AuditOutcome::Denied,
                        )
                        .with_reason(err.message()),
                    )
                    .await;
                return Err(error_to_status(&err));
            }
        };

        let principal = match self.authenticator.authenticate(&creds).await {
            Ok(principal) => principal,
            Err(err) => {
                let _ = self
                    .audit_sink
                    .record(
                        &AuditEvent::new(
                            &request_id,
                            Principal::new("unverified", PrincipalKind::HumanOidc),
                            action,
                            resource.clone(),
                            AuditOutcome::Denied,
                        )
                        .with_reason(err.message()),
                    )
                    .await;
                return Err(error_to_status(&err));
            }
        };

        reject_worker_grpc_principal(
            &self.audit_sink,
            &request_id,
            &principal,
            action,
            resource.clone(),
        )
        .await?;

        let decision = self
            .authorizer
            .authorize(&AccessRequest {
                principal: principal.clone(),
                action,
                resource: resource.clone(),
            })
            .map_err(|err| error_to_status(&err))?;

        match decision {
            AuthzDecision::Allow { matched_policy } => {
                let _ = self
                    .audit_sink
                    .record(
                        &AuditEvent::new(
                            &request_id,
                            principal.clone(),
                            action,
                            resource,
                            AuditOutcome::Allowed,
                        )
                        .with_reason(matched_policy),
                    )
                    .await;
                Ok((request_id, principal))
            }
            AuthzDecision::Deny { reason } => {
                let _ = self
                    .audit_sink
                    .record(
                        &AuditEvent::new(
                            &request_id,
                            principal,
                            action,
                            resource,
                            AuditOutcome::Denied,
                        )
                        .with_reason(reason.clone()),
                    )
                    .await;
                Err(error_to_status(&RustoraError::permission_denied(reason)))
            }
        }
    }
}

fn opt_namespace(ns: &str) -> Option<String> {
    if ns.trim().is_empty() {
        None
    } else {
        Some(ns.to_owned())
    }
}

#[tonic::async_trait]
impl ControlPlaneResourceService for ControlPlaneResourceGrpcService {
    async fn create_resource(
        &self,
        request: Request<CreateResourceRequest>,
    ) -> Result<Response<ResourceRecordResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        let ns = opt_namespace(&req.namespace);

        let (request_id, _) = self
            .enforce_grpc_security(
                &metadata,
                Action::Create,
                ResourceRef {
                    api_group: req.api_group.clone(),
                    resource: req.resource_plural.clone(),
                    namespace: ns.clone(),
                    name: Some(req.name.clone()),
                },
            )
            .await?;

        reject_generic_catalog_plural(&req.resource_plural).map_err(|e| error_to_status(&e))?;
        validate_grpc_json_payload(&req.payload_json)?;

        let key = self
            .keyspace
            .resource_key(
                &req.api_group,
                &req.resource_plural,
                ns.as_deref(),
                &req.name,
            )
            .map_err(|e| error_to_status(&e))?;

        let rv = self
            .state_store
            .put(&key, req.payload_json.clone(), CompareAndSwap::MustNotExist)
            .await
            .map_err(|e| error_to_status(&e))?;

        let _ = self
            .events
            .publish(DomainEvent::resource_change(
                &request_id,
                self.service_name.as_ref(),
                EventType::ResourceCreated,
                key.as_str(),
                rv,
                &req.api_group,
                &req.resource_plural,
                ns,
                &req.name,
            ))
            .await;

        Ok(Response::new(ResourceRecordResponse {
            key: key.as_str().to_owned(),
            resource_version: rv.as_u64(),
            payload_json: req.payload_json,
        }))
    }

    async fn get_resource(
        &self,
        request: Request<GetResourceRequest>,
    ) -> Result<Response<ResourceRecordResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        let ns = opt_namespace(&req.namespace);

        let _ = self
            .enforce_grpc_security(
                &metadata,
                Action::Get,
                ResourceRef {
                    api_group: req.api_group.clone(),
                    resource: req.resource_plural.clone(),
                    namespace: ns.clone(),
                    name: Some(req.name.clone()),
                },
            )
            .await?;

        reject_generic_catalog_plural(&req.resource_plural).map_err(|e| error_to_status(&e))?;

        let key = self
            .keyspace
            .resource_key(
                &req.api_group,
                &req.resource_plural,
                ns.as_deref(),
                &req.name,
            )
            .map_err(|e| error_to_status(&e))?;

        let stored = self
            .state_store
            .get(&key)
            .await
            .map_err(|e| error_to_status(&e))?
            .ok_or_else(|| {
                error_to_status(&RustoraError::not_found(format!(
                    "resource '{}' not found",
                    req.name
                )))
            })?;

        Ok(Response::new(ResourceRecordResponse {
            key: stored.key,
            resource_version: stored.resource_version.as_u64(),
            payload_json: stored.payload,
        }))
    }

    async fn list_resources(
        &self,
        request: Request<ListResourcesRequest>,
    ) -> Result<Response<ListResourcesResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        let ns = opt_namespace(&req.namespace);

        let _ = self
            .enforce_grpc_security(
                &metadata,
                Action::List,
                ResourceRef {
                    api_group: req.api_group.clone(),
                    resource: req.resource_plural.clone(),
                    namespace: ns.clone(),
                    name: None,
                },
            )
            .await?;

        reject_generic_catalog_plural(&req.resource_plural).map_err(|e| error_to_status(&e))?;

        let prefix = self
            .keyspace
            .collection_prefix(&req.api_group, &req.resource_plural, ns.as_deref())
            .map_err(|e| error_to_status(&e))?;

        let limit = if req.limit == 0 {
            500
        } else {
            usize::try_from(req.limit).unwrap_or(500).min(1000)
        };
        let (objects, rev) = self
            .state_store
            .list(&prefix, limit)
            .await
            .map_err(|e| error_to_status(&e))?;

        let items = objects
            .into_iter()
            .map(|o| ResourceRecordResponse {
                key: o.key,
                resource_version: o.resource_version.as_u64(),
                payload_json: o.payload,
            })
            .collect();

        Ok(Response::new(ListResourcesResponse {
            items,
            list_resource_version: rev.as_u64(),
        }))
    }

    async fn update_resource(
        &self,
        request: Request<UpdateResourceRequest>,
    ) -> Result<Response<ResourceRecordResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        let ns = opt_namespace(&req.namespace);

        let (request_id, _) = self
            .enforce_grpc_security(
                &metadata,
                Action::Update,
                ResourceRef {
                    api_group: req.api_group.clone(),
                    resource: req.resource_plural.clone(),
                    namespace: ns.clone(),
                    name: Some(req.name.clone()),
                },
            )
            .await?;

        reject_generic_catalog_plural(&req.resource_plural).map_err(|e| error_to_status(&e))?;

        if req.expected_resource_version == 0 {
            return Err(error_to_status(&RustoraError::invalid_argument(
                "expected_resource_version must be positive for optimistic concurrency updates",
            )));
        }

        validate_grpc_json_payload(&req.payload_json)?;

        let key = self
            .keyspace
            .resource_key(
                &req.api_group,
                &req.resource_plural,
                ns.as_deref(),
                &req.name,
            )
            .map_err(|e| error_to_status(&e))?;

        let rv = self
            .state_store
            .put(
                &key,
                req.payload_json.clone(),
                CompareAndSwap::ExpectedVersion(ResourceVersion(req.expected_resource_version)),
            )
            .await
            .map_err(|e| error_to_status(&e))?;

        let _ = self
            .events
            .publish(DomainEvent::resource_change(
                &request_id,
                self.service_name.as_ref(),
                EventType::ResourceUpdated,
                key.as_str(),
                rv,
                &req.api_group,
                &req.resource_plural,
                ns,
                &req.name,
            ))
            .await;

        Ok(Response::new(ResourceRecordResponse {
            key: key.as_str().to_owned(),
            resource_version: rv.as_u64(),
            payload_json: req.payload_json,
        }))
    }

    async fn delete_resource(
        &self,
        request: Request<DeleteResourceRequest>,
    ) -> Result<Response<DeleteResourceResponse>, Status> {
        let metadata = request.metadata().clone();
        let req = request.into_inner();
        let ns = opt_namespace(&req.namespace);

        let (request_id, _) = self
            .enforce_grpc_security(
                &metadata,
                Action::Delete,
                ResourceRef {
                    api_group: req.api_group.clone(),
                    resource: req.resource_plural.clone(),
                    namespace: ns.clone(),
                    name: Some(req.name.clone()),
                },
            )
            .await?;

        reject_generic_catalog_plural(&req.resource_plural).map_err(|e| error_to_status(&e))?;

        let key = self
            .keyspace
            .resource_key(
                &req.api_group,
                &req.resource_plural,
                ns.as_deref(),
                &req.name,
            )
            .map_err(|e| error_to_status(&e))?;

        let rv = self
            .state_store
            .delete(&key, ResourceVersion(req.expected_resource_version))
            .await
            .map_err(|e| error_to_status(&e))?;

        let _ = self
            .events
            .publish(DomainEvent::resource_change(
                &request_id,
                self.service_name.as_ref(),
                EventType::ResourceDeleted,
                key.as_str(),
                rv,
                &req.api_group,
                &req.resource_plural,
                ns,
                &req.name,
            ))
            .await;

        Ok(Response::new(DeleteResourceResponse {
            key: key.as_str().to_owned(),
            deleted_at_revision: rv.as_u64(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_rustora_errors_to_expected_grpc_codes() {
        assert_eq!(
            error_to_status(&RustoraError::invalid_argument("bad input")).code(),
            Code::InvalidArgument
        );
        assert_eq!(
            error_to_status(&RustoraError::permission_denied("denied")).code(),
            Code::PermissionDenied
        );
        assert_eq!(
            error_to_status(&RustoraError::conflict("version mismatch")).code(),
            Code::Aborted
        );
        assert_eq!(
            error_to_status(&RustoraError::unavailable("etcd unreachable")).code(),
            Code::Unavailable
        );
    }

    #[tokio::test]
    async fn grpc_get_platform_info_returns_honest_compatibility_status()
    -> Result<(), Box<dyn std::error::Error>> {
        let svc = ControlPlaneMetaGrpcService::new(HealthRegistry::new());
        let resp = svc
            .get_platform_info(Request::new(GetPlatformInfoRequest {}))
            .await?
            .into_inner();
        assert_eq!(resp.product, "RUSTORA");
        assert_eq!(resp.api_version, "v1alpha1");
        assert_eq!(resp.compatibility_status, "unverified-foundation");
        Ok(())
    }

    #[derive(Debug)]
    struct WorkerJwtAuthenticator;

    #[async_trait::async_trait]
    impl Authenticator for WorkerJwtAuthenticator {
        async fn authenticate(
            &self,
            _credentials: &AuthCredentials,
        ) -> rustora_core::Result<Principal> {
            Ok(Principal::new(
                "system:node:worker-a",
                PrincipalKind::WorkerNode,
            ))
        }
    }

    #[derive(Debug)]
    struct AllowAllAuthorizer;

    impl Authorizer for AllowAllAuthorizer {
        fn authorize(&self, _request: &AccessRequest) -> rustora_core::Result<AuthzDecision> {
            Ok(AuthzDecision::Allow {
                matched_policy: "test-allow-all".to_owned(),
            })
        }
    }

    #[tokio::test]
    async fn grpc_leadership_denies_worker_principal_even_if_authorizer_allows()
    -> Result<(), Box<dyn std::error::Error>> {
        let svc = ControlPlaneMetaGrpcService::new(HealthRegistry::new()).with_security(
            Some(Arc::new(WorkerJwtAuthenticator)),
            Arc::new(AllowAllAuthorizer),
            Arc::new(TracingAuditSink),
        );
        let mut request = Request::new(GetLeadershipStatusRequest {});
        request
            .metadata_mut()
            .insert("authorization", "Bearer worker-token".parse()?);
        match svc.get_leadership_status(request).await {
            Ok(_) => {
                return Err("worker principal must be denied on operator gRPC".into());
            }
            Err(err) => assert_eq!(err.code(), Code::PermissionDenied),
        }
        Ok(())
    }
}
