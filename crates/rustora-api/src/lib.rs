//! Versioned REST (Axum) and gRPC (Tonic/Prost) control-plane API servers (`ADR-014`, `ADR-019`, `ADR-020`).

pub mod enrollment_store;
pub mod grpc;
pub mod rest;
pub mod server;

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

pub use enrollment_store::{EnrollmentService, EnrollmentSubmitRequest, EnrollmentSubmitResponse};
pub use grpc::{ControlPlaneMetaGrpcService, ControlPlaneResourceGrpcService, error_to_status};
pub use rest::{
    ApiErrorResponse, ApiState, DeleteResourceResponse, ResourceEnvelopeInput,
    ResourceListResponse, build_router,
};
pub use server::serve_http;
