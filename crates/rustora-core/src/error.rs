//! Typed error hierarchy for RUSTORA libraries (`ADR-015`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standard result alias using [`RustoraError`].
pub type Result<T> = std::result::Result<T, RustoraError>;

/// Machine-readable error codes mapped deterministically across REST and gRPC contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidArgument,
    Unauthenticated,
    PermissionDenied,
    NotFound,
    AlreadyExists,
    Conflict,
    FailedPrecondition,
    ResourceExhausted,
    Unimplemented,
    Unavailable,
    Timeout,
    Internal,
}

impl ErrorCode {
    /// Canonical HTTP status code corresponding to this error class.
    pub const fn http_status_code(self) -> u16 {
        match self {
            Self::InvalidArgument => 400,
            Self::Unauthenticated => 401,
            Self::PermissionDenied => 403,
            Self::NotFound => 404,
            Self::AlreadyExists | Self::Conflict => 409,
            Self::FailedPrecondition => 412,
            Self::ResourceExhausted => 429,
            Self::Unimplemented => 501,
            Self::Unavailable => 503,
            Self::Timeout => 504,
            Self::Internal => 500,
        }
    }
}

/// Structured field-level validation or contextual detail safe for external responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub field: String,
    pub reason: String,
}

impl ErrorDetail {
    pub fn new(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
        }
    }
}

/// Canonical domain error type used across RUSTORA library crates.
///
/// Messages placed in `RustoraError` must be sanitized and MUST NEVER contain
/// raw credentials, tokens, private keys, or unredacted secrets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code:?}: {message}")]
pub struct RustoraError {
    code: ErrorCode,
    message: String,
    details: Vec<ErrorDetail>,
}

impl RustoraError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Vec::new(),
        }
    }

    pub fn with_detail(mut self, field: impl Into<String>, reason: impl Into<String>) -> Self {
        self.details.push(ErrorDetail::new(field, reason));
        self
    }

    pub fn with_details(mut self, details: Vec<ErrorDetail>) -> Self {
        self.details.extend(details);
        self
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthenticated, message)
    }

    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PermissionDenied, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, message)
    }

    pub fn failed_precondition(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::FailedPrecondition, message)
    }

    pub fn unimplemented(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unimplemented, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unavailable, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn details(&self) -> &[ErrorDetail] {
        &self.details
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_map_to_expected_http_statuses() {
        assert_eq!(ErrorCode::InvalidArgument.http_status_code(), 400);
        assert_eq!(ErrorCode::Unauthenticated.http_status_code(), 401);
        assert_eq!(ErrorCode::PermissionDenied.http_status_code(), 403);
        assert_eq!(ErrorCode::NotFound.http_status_code(), 404);
        assert_eq!(ErrorCode::Conflict.http_status_code(), 409);
        assert_eq!(ErrorCode::FailedPrecondition.http_status_code(), 412);
        assert_eq!(ErrorCode::Unimplemented.http_status_code(), 501);
        assert_eq!(ErrorCode::Unavailable.http_status_code(), 503);
        assert_eq!(ErrorCode::Internal.http_status_code(), 500);
    }

    #[test]
    fn error_preserves_structured_details() {
        let err = RustoraError::invalid_argument("configuration invalid")
            .with_detail("bind.port", "must be non-zero");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.message(), "configuration invalid");
        assert_eq!(err.details().len(), 1);
        assert_eq!(err.details()[0].field, "bind.port");
    }
}
