//! Core foundational types shared across all RUSTORA crates.
//!
//! Per ADR-013, `rustora-core` has zero internal workspace dependencies and must not
//! couple to HTTP frameworks, gRPC transports, etcd, PostgreSQL, or runtime SDKs.

pub mod config;
pub mod error;
pub mod node;
pub mod platform;
pub mod resource;
pub mod retry;

pub use config::{BindConfig, ClientCertMode, LogFormat, ServiceConfig, TlsConfig};
pub use error::{ErrorCode, ErrorDetail, Result, RustoraError};
pub use node::{
    ContainerObservedState, ContainerSpec, EnrollmentState, NodeConditionType, NodeHeartbeatInput,
    NodeHeartbeatResponse, NodePhase, NodeRegistrationInput, NodeResources, NodeSpec, NodeStatus,
    NodeSystemInfo, NodeWorkloadPhase, NodeWorkloadSpec, NodeWorkloadStatus, RestartPolicy,
};
pub use platform::{CompatibilityStatus, PlatformInfo};
pub use resource::{
    ApiVersion, Condition, ConditionStatus, ObjectEnvelope, ObjectMeta, ResourceVersion, TypeMeta,
    validate_dns_label, validate_dns_subdomain,
};
pub use retry::RetryPolicy;
