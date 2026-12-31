//! Normalized container-runtime error model for Gate 2E (`ADR-024`).

use std::fmt;

use rustora_core::{ErrorCode, RustoraError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::cri::sanitize::sanitize_runtime_detail;

use crate::cri::operation::RuntimeOperation;

/// Stable runtime error categories. Messages never contain credentials or tokens.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum RuntimeError {
    #[error("container runtime is unavailable: {detail}")]
    RuntimeUnavailable { detail: String },
    #[error("CRI socket is missing: {path}")]
    SocketMissing { path: String },
    #[error("permission denied accessing the container runtime: {detail}")]
    PermissionDenied { detail: String },
    #[error("timed out connecting to the container runtime")]
    ConnectionTimeout,
    #[error("container runtime RPC deadline exceeded")]
    DeadlineExceeded,
    #[error("unsupported CRI API version: {version}")]
    UnsupportedCriVersion { version: String },
    #[error("container runtime is not ready: {detail}")]
    RuntimeNotReady { detail: String },
    #[error("image not found: {image}")]
    ImageNotFound { image: String },
    #[error("invalid image reference: {detail}")]
    InvalidImageReference { detail: String },
    #[error("image pull failed: {detail}")]
    ImagePullFailed { detail: String },
    #[error("registry authentication failed")]
    AuthenticationFailed,
    #[error("container registry is unavailable: {detail}")]
    RegistryUnavailable { detail: String },
    #[error("container runtime resource exhausted: {detail}")]
    ResourceExhausted { detail: String },
    #[error("container runtime operations are not supported on this platform")]
    UnsupportedPlatform,
    #[error("container runtime operation was cancelled")]
    Cancelled,
    #[error("container runtime internal error: {detail}")]
    Internal { detail: String },
    /// A sandbox, container or other runtime object does not exist.
    #[error("runtime object not found: {object}")]
    NotFound { object: String },
    /// The object already exists. `existing_id` is set when the adapter found it.
    #[error("runtime object already exists: {object}")]
    AlreadyExists {
        object: String,
        existing_id: Option<String>,
    },
    #[error("invalid runtime specification: {detail}")]
    InvalidSpec { detail: String },
    /// The object exists but does not carry this node's RUSTORA ownership labels.
    #[error("runtime object is not managed by this node: {object}")]
    NotManaged { object: String },
    /// A change may or may not have happened. Look the object up before trying again.
    #[error("outcome of {operation} for {subject} is unknown")]
    OutcomeUnknown {
        operation: RuntimeOperation,
        subject: String,
    },
    #[error("container runtime precondition failed: {detail}")]
    FailedPrecondition { detail: String },
    #[error("container runtime network is not ready: {detail}")]
    NetworkNotReady { detail: String },
    /// The CRI socket failed an ownership, type, mode or peer check.
    #[error("CRI socket {path} is not trusted: {reason}")]
    UntrustedSocket { path: String, reason: String },
    #[error("unsupported container runtime: {detail}")]
    UnsupportedRuntime { detail: String },
    #[error("invalid runtime configuration: {detail}")]
    InvalidConfiguration { detail: String },
    /// Removing the image would destroy or break more than the caller asked for.
    #[error("image removal refused: {reason}")]
    ImageRemovalRefused { reason: ImageRemovalRefusal },
}

/// Why an image removal was refused (`G2E-DEC-19`). Nothing was sent to the runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageRemovalRefusal {
    /// The reference names another image than the caller expected.
    IdMismatch { expected: String, actual: String },
    /// The runtime protects the image from removal.
    Pinned,
    /// A container uses the image.
    InUse { container: String },
    /// A container's image is not known, or the container list could not be read.
    UseUnknown { detail: String },
    /// The image has other names, and the caller did not accept losing them.
    OtherReferences { references: Vec<String> },
}

impl fmt::Display for ImageRemovalRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdMismatch { expected, actual } => {
                write!(f, "the reference names image {actual}, not {expected}")
            }
            Self::Pinned => f.write_str("the image is pinned"),
            Self::InUse { container } => write!(f, "container {container} uses the image"),
            Self::UseUnknown { detail } => {
                write!(
                    f,
                    "it is not known whether a container uses the image: {detail}"
                )
            }
            Self::OtherReferences { references } => {
                write!(f, "the image also has the names {}", references.join(", "))
            }
        }
    }
}

impl RuntimeError {
    #[must_use]
    pub const fn category(&self) -> &'static str {
        match self {
            Self::RuntimeUnavailable { .. } => "runtime_unavailable",
            Self::SocketMissing { .. } => "socket_missing",
            Self::PermissionDenied { .. } => "permission_denied",
            Self::ConnectionTimeout => "connection_timeout",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::UnsupportedCriVersion { .. } => "unsupported_cri_version",
            Self::RuntimeNotReady { .. } => "runtime_not_ready",
            Self::ImageNotFound { .. } => "image_not_found",
            Self::InvalidImageReference { .. } => "invalid_image_reference",
            Self::ImagePullFailed { .. } => "image_pull_failed",
            Self::AuthenticationFailed => "authentication_failed",
            Self::RegistryUnavailable { .. } => "registry_unavailable",
            Self::ResourceExhausted { .. } => "resource_exhausted",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::Cancelled => "cancelled",
            Self::Internal { .. } => "internal",
            Self::NotFound { .. } => "not_found",
            Self::AlreadyExists { .. } => "already_exists",
            Self::InvalidSpec { .. } => "invalid_spec",
            Self::NotManaged { .. } => "not_managed",
            Self::OutcomeUnknown { .. } => "outcome_unknown",
            Self::FailedPrecondition { .. } => "failed_precondition",
            Self::NetworkNotReady { .. } => "network_not_ready",
            Self::UntrustedSocket { .. } => "untrusted_socket",
            Self::UnsupportedRuntime { .. } => "unsupported_runtime",
            Self::InvalidConfiguration { .. } => "invalid_configuration",
            Self::ImageRemovalRefused { .. } => "image_removal_refused",
        }
    }

    #[must_use]
    pub fn into_rustora(self) -> RustoraError {
        let category = self.category();
        let message = self.to_string();
        let error = match &self {
            Self::InvalidImageReference { .. }
            | Self::InvalidSpec { .. }
            | Self::InvalidConfiguration { .. } => RustoraError::invalid_argument(message),
            Self::PermissionDenied { .. } => RustoraError::permission_denied(message),
            Self::AuthenticationFailed => RustoraError::unauthenticated(message),
            Self::ImageNotFound { .. } | Self::NotFound { .. } => RustoraError::not_found(message),
            Self::AlreadyExists { .. } => RustoraError::new(ErrorCode::AlreadyExists, message),
            Self::UnsupportedPlatform
            | Self::UnsupportedCriVersion { .. }
            | Self::UnsupportedRuntime { .. } => RustoraError::unimplemented(message),
            Self::RuntimeNotReady { .. }
            | Self::NetworkNotReady { .. }
            | Self::NotManaged { .. }
            | Self::UntrustedSocket { .. }
            | Self::FailedPrecondition { .. }
            | Self::ImageRemovalRefused { .. } => RustoraError::failed_precondition(message),
            Self::OutcomeUnknown { .. } => RustoraError::unavailable(message).with_detail(
                "runtime.retry",
                "not safe to retry; look up the object to learn the outcome",
            ),
            Self::ResourceExhausted { .. } => {
                RustoraError::new(ErrorCode::ResourceExhausted, message)
            }
            Self::ConnectionTimeout | Self::DeadlineExceeded => {
                RustoraError::new(ErrorCode::Timeout, message)
            }
            Self::Cancelled => RustoraError::new(ErrorCode::FailedPrecondition, message),
            Self::RuntimeUnavailable { .. }
            | Self::SocketMissing { .. }
            | Self::RegistryUnavailable { .. } => RustoraError::unavailable(message),
            Self::ImagePullFailed { .. } | Self::Internal { .. } => RustoraError::internal(message),
        };
        error.with_detail("runtime.category", category)
    }
}

impl From<RuntimeError> for RustoraError {
    fn from(value: RuntimeError) -> Self {
        value.into_rustora()
    }
}

/// Result alias for runtime adapter operations.
pub type RuntimeResult<T> = std::result::Result<T, RuntimeError>;

#[cfg(test)]
mod tests {
    use super::*;

    fn text() -> String {
        "x".to_owned()
    }

    #[test]
    fn new_variants_have_stable_categories_and_codes() {
        let cases = [
            (
                RuntimeError::NotFound { object: text() },
                "not_found",
                ErrorCode::NotFound,
            ),
            (
                RuntimeError::AlreadyExists {
                    object: text(),
                    existing_id: None,
                },
                "already_exists",
                ErrorCode::AlreadyExists,
            ),
            (
                RuntimeError::InvalidSpec { detail: text() },
                "invalid_spec",
                ErrorCode::InvalidArgument,
            ),
            (
                RuntimeError::NotManaged { object: text() },
                "not_managed",
                ErrorCode::FailedPrecondition,
            ),
            (
                RuntimeError::OutcomeUnknown {
                    operation: RuntimeOperation::CreateContainer,
                    subject: text(),
                },
                "outcome_unknown",
                ErrorCode::Unavailable,
            ),
            (
                RuntimeError::FailedPrecondition { detail: text() },
                "failed_precondition",
                ErrorCode::FailedPrecondition,
            ),
            (
                RuntimeError::NetworkNotReady { detail: text() },
                "network_not_ready",
                ErrorCode::FailedPrecondition,
            ),
            (
                RuntimeError::UntrustedSocket {
                    path: text(),
                    reason: text(),
                },
                "untrusted_socket",
                ErrorCode::FailedPrecondition,
            ),
            (
                RuntimeError::UnsupportedRuntime { detail: text() },
                "unsupported_runtime",
                ErrorCode::Unimplemented,
            ),
            (
                RuntimeError::InvalidConfiguration { detail: text() },
                "invalid_configuration",
                ErrorCode::InvalidArgument,
            ),
        ];
        for (error, category, code) in cases {
            assert_eq!(error.category(), category);
            let mapped = error.into_rustora();
            assert_eq!(mapped.code(), code, "{category}");
            assert!(
                mapped
                    .details()
                    .iter()
                    .any(|detail| detail.field == "runtime.category" && detail.reason == category)
            );
        }
    }

    #[test]
    fn unknown_outcome_says_it_is_not_safe_to_retry() {
        let error = RuntimeError::OutcomeUnknown {
            operation: RuntimeOperation::RunPodSandbox,
            subject: "default/web".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "outcome of run_pod_sandbox for default/web is unknown"
        );
        assert!(
            error
                .into_rustora()
                .details()
                .iter()
                .any(|detail| detail.reason.starts_with("not safe to retry"))
        );
    }
}
