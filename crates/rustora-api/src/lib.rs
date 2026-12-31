//! Versioned REST (Axum) and gRPC (Tonic/Prost) control-plane API servers (`ADR-014`, `ADR-019`, `ADR-020`).

pub mod admin_credential_routes;
pub mod audit_pg;
pub mod audit_routes;
pub mod catalog_deployment;
pub mod catalog_named;
pub mod catalog_routes;
pub mod enrollment_routes;
pub mod enrollment_store;
pub mod grpc;
pub mod node_routes;
pub mod node_store;
pub mod rest;
pub mod revocation_cache;
pub mod security_wiring;
pub mod server;
pub mod worker_authz;
pub mod worker_routes;

/// Generated Rust types and gRPC traits compiled from `api/proto/rustora/v1alpha1/`.
pub mod proto {
    #[allow(
        clippy::all,
        clippy::pedantic,
        missing_debug_implementations,
        unreachable_pub
    )]
    pub mod v1alpha1 {
        tonic::include_proto!("rustora.v1alpha1");
    }
}

pub use admin_credential_routes::{
    RevokeNodeCredentialRequest, RevokeNodeCredentialResponse, admin_credential_routes,
};
pub use audit_pg::PgAuditSink;
pub use audit_routes::{audit_routes, authorize_audit_get};
pub use enrollment_routes::{EnrollmentHttpResponse, EnrollmentListResponse};
pub use enrollment_store::{
    EnrollmentService, EnrollmentSubmitRequest, EnrollmentSubmitResponse,
    NodeCredentialRevokeResult,
};
pub use grpc::{ControlPlaneMetaGrpcService, ControlPlaneResourceGrpcService, error_to_status};
pub use rest::{
    ApiErrorResponse, ApiState, DeleteResourceResponse, ResourceEnvelopeInput,
    ResourceListResponse, build_router,
};
pub use revocation_cache::{
    CachedRevocationKind, EtcdRevocationCache, RevocationCacheConfig, RevocationCacheState,
};
pub use security_wiring::{
    WorkerMtlsSecurityStack, apply_worker_mtls_security, build_worker_mtls_security,
    build_worker_mtls_security_from_ca_files, pem_certificate_to_der,
};
pub use server::serve_http;
pub use worker_authz::{
    WorkerSession, authorize_session_for_operation, classify_worker_operation,
    enforce_worker_mtls_authz, extract_path_node_name, identity_assertions_from_query,
    worker_mtls_authz_middleware, worker_protected_router,
};
pub use worker_routes::{RenewNodeCredentialRequest, RenewNodeCredentialResponse, worker_routes};
