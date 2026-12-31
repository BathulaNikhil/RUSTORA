//! Maps socket and gRPC failures to [`RuntimeError`] (`G2E-DEC-20`).
//!
//! The gRPC code decides. Message text is used only for failed pulls, where containerd gives
//! no better code, and only through [`PULL_TEXT_RULES`].

use std::error::Error;
use std::io;

use tonic::{Code, Status, TimeoutExpired};

use super::operation::RuntimeOperation;
use super::sanitize::{Redactor, sanitize_runtime_detail};
use super::transport::ConnectFailure;
use crate::error::RuntimeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PullFailure {
    Failed,
    Authentication,
    Registry,
}

struct TextRule {
    /// Lowercase text that the message must contain.
    needle: &'static str,
    failure: PullFailure,
    /// The containerd version whose real message was captured.
    source: &'static str,
}

const NOT_CAPTURED: &str = "not captured";
/// Captured on 2026-12-28 from the isolated containerd of the Gate 2E harness.
const CAPTURED: &str = "containerd 1.7.24 and 2.0.15";

const fn rule(needle: &'static str, failure: PullFailure) -> TextRule {
    TextRule {
        needle,
        failure,
        source: NOT_CAPTURED,
    }
}

const fn captured(needle: &'static str, failure: PullFailure) -> TextRule {
    TextRule {
        needle,
        failure,
        source: CAPTURED,
    }
}

/// The only place where message text decides an error. The first match wins.
const PULL_TEXT_RULES: [TextRule; 15] = [
    // Captured for a missing repository: "pull access denied, repository does not exist or may
    // require authorization". It proves nothing about credentials.
    captured("pull access denied", PullFailure::Failed),
    rule("401 unauthorized", PullFailure::Authentication),
    rule("authentication required", PullFailure::Authentication),
    rule("no basic auth credentials", PullFailure::Authentication),
    rule("invalid username/password", PullFailure::Authentication),
    rule(
        "incorrect username or password",
        PullFailure::Authentication,
    ),
    // A name that does not exist will not start to exist, so it is not worth a retry.
    // Captured for an unknown registry host: "dial tcp: lookup <host> ...: no such host".
    captured("no such host", PullFailure::Failed),
    rule(
        "temporary failure in name resolution",
        PullFailure::Registry,
    ),
    rule("connection refused", PullFailure::Registry),
    rule("connection reset by peer", PullFailure::Registry),
    rule("i/o timeout", PullFailure::Registry),
    rule("tls handshake timeout", PullFailure::Registry),
    rule("502 bad gateway", PullFailure::Registry),
    rule("503 service unavailable", PullFailure::Registry),
    rule("504 gateway", PullFailure::Registry),
];

/// Maps an error from opening the socket.
#[cfg_attr(
    not(any(unix, test)),
    expect(dead_code, reason = "sockets are opened only on Unix")
)]
pub(crate) fn map_io_error(path: &str, err: &io::Error) -> RuntimeError {
    match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => RuntimeError::SocketMissing {
            path: path.to_owned(),
        },
        io::ErrorKind::PermissionDenied => RuntimeError::PermissionDenied {
            detail: sanitize_runtime_detail(&err.to_string()),
        },
        io::ErrorKind::TimedOut => RuntimeError::ConnectionTimeout,
        _ => RuntimeError::RuntimeUnavailable {
            detail: sanitize_runtime_detail(&err.to_string()),
        },
    }
}

/// Returns the connector's own error if `err` was caused by one. It proves that no request
/// was sent.
pub(crate) fn connect_failure<'a>(err: &'a (dyn Error + 'static)) -> Option<&'a RuntimeError> {
    in_chain::<ConnectFailure>(err).map(|failure| &failure.0)
}

/// True when the client library produced this status. A status from the runtime has no source.
pub(crate) fn is_local(status: &Status) -> bool {
    status.source().is_some()
}

/// Describes the innermost cause, because the outer errors only say "transport error".
pub(crate) fn root_cause(err: &(dyn Error + 'static)) -> String {
    sanitize_runtime_detail(&innermost(err))
}

fn innermost(err: &(dyn Error + 'static)) -> String {
    let mut cause = err;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

/// Maps a failed call. `subject` names the image, sandbox or container of the call.
/// `redactor` knows the credentials that the call carried.
pub(crate) fn map_status(
    operation: RuntimeOperation,
    subject: &str,
    status: &Status,
    redactor: &Redactor,
) -> RuntimeError {
    if let Some(error) = connect_failure(status) {
        return error.clone();
    }
    // `tonic` reports its own timer as `Cancelled`.
    if in_chain::<TimeoutExpired>(status).is_some() {
        return RuntimeError::DeadlineExceeded;
    }
    let is_pull = operation == RuntimeOperation::PullImage;
    if is_local(status)
        && matches!(
            status.code(),
            Code::Cancelled | Code::Unavailable | Code::Unknown
        )
    {
        return RuntimeError::RuntimeUnavailable {
            detail: redactor.clean(&innermost(status)),
        };
    }

    let detail = redactor.clean(status.message());
    match status.code() {
        Code::DeadlineExceeded => RuntimeError::DeadlineExceeded,
        // The adapter did not cancel, so this is not `RuntimeError::Cancelled`.
        Code::Cancelled if is_pull => RuntimeError::ImagePullFailed { detail },
        Code::Cancelled | Code::Unavailable => RuntimeError::RuntimeUnavailable { detail },
        Code::Unimplemented => RuntimeError::UnsupportedRuntime { detail },
        Code::ResourceExhausted | Code::OutOfRange => RuntimeError::ResourceExhausted { detail },
        Code::Unauthenticated if is_pull => RuntimeError::AuthenticationFailed,
        Code::PermissionDenied | Code::Unauthenticated => RuntimeError::PermissionDenied { detail },
        Code::AlreadyExists => RuntimeError::AlreadyExists {
            object: subject.to_owned(),
            existing_id: None,
        },
        Code::FailedPrecondition => RuntimeError::FailedPrecondition { detail },
        // Captured: containerd 1.7.24 and 2.0.15 answer a pull of a missing tag, and of a
        // missing digest, with `NotFound`.
        Code::NotFound => match operation {
            RuntimeOperation::PullImage
            | RuntimeOperation::ImageStatus
            | RuntimeOperation::RemoveImage => RuntimeError::ImageNotFound {
                image: subject.to_owned(),
            },
            _ if names_an_object(operation) => RuntimeError::NotFound {
                object: subject.to_owned(),
            },
            _ => RuntimeError::Internal { detail },
        },
        Code::InvalidArgument => match operation {
            RuntimeOperation::PullImage
            | RuntimeOperation::ImageStatus
            | RuntimeOperation::RemoveImage => RuntimeError::InvalidImageReference { detail },
            _ if names_an_object(operation) => RuntimeError::InvalidSpec { detail },
            _ => RuntimeError::Internal { detail },
        },
        _ if is_pull => match pull_failure(status.message()) {
            PullFailure::Failed => RuntimeError::ImagePullFailed { detail },
            PullFailure::Authentication => RuntimeError::AuthenticationFailed,
            PullFailure::Registry => RuntimeError::RegistryUnavailable { detail },
        },
        _ => RuntimeError::Internal { detail },
    }
}

/// True for calls about one sandbox or container.
const fn names_an_object(operation: RuntimeOperation) -> bool {
    matches!(
        operation,
        RuntimeOperation::RunPodSandbox
            | RuntimeOperation::StopPodSandbox
            | RuntimeOperation::RemovePodSandbox
            | RuntimeOperation::PodSandboxStatus
            | RuntimeOperation::CreateContainer
            | RuntimeOperation::StartContainer
            | RuntimeOperation::StopContainer
            | RuntimeOperation::RemoveContainer
            | RuntimeOperation::ContainerStatus
    )
}

fn pull_failure(message: &str) -> PullFailure {
    let message = message.to_ascii_lowercase();
    PULL_TEXT_RULES
        .iter()
        .find(|rule| message.contains(rule.needle))
        .map_or(PullFailure::Failed, |rule| {
            tracing::debug!(
                needle = rule.needle,
                source = rule.source,
                "pull failure classified by message text"
            );
            rule.failure
        })
}

fn in_chain<'a, T: Error + 'static>(err: &'a (dyn Error + 'static)) -> Option<&'a T> {
    let mut current = Some(err);
    while let Some(err) = current {
        if let Some(found) = err.downcast_ref::<T>() {
            return Some(found);
        }
        current = err.source();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_status(operation: RuntimeOperation, subject: &str, status: &Status) -> RuntimeError {
        super::map_status(operation, subject, status, &Redactor::default())
    }

    const CODES: [Code; 16] = [
        Code::Cancelled,
        Code::Unknown,
        Code::InvalidArgument,
        Code::DeadlineExceeded,
        Code::NotFound,
        Code::AlreadyExists,
        Code::PermissionDenied,
        Code::ResourceExhausted,
        Code::FailedPrecondition,
        Code::Aborted,
        Code::OutOfRange,
        Code::Unimplemented,
        Code::Internal,
        Code::Unavailable,
        Code::DataLoss,
        Code::Unauthenticated,
    ];

    fn expected_category(operation: RuntimeOperation, code: Code) -> &'static str {
        use RuntimeOperation as Op;
        let pull = operation == Op::PullImage;
        let image = matches!(operation, Op::PullImage | Op::ImageStatus | Op::RemoveImage);
        let runtime_wide = matches!(
            operation,
            Op::Version
                | Op::Status
                | Op::ListImages
                | Op::ImageFsInfo
                | Op::ListPodSandbox
                | Op::ListContainers
        );
        match code {
            Code::Cancelled if pull => "image_pull_failed",
            Code::Cancelled | Code::Unavailable => "runtime_unavailable",
            Code::DeadlineExceeded => "deadline_exceeded",
            Code::AlreadyExists => "already_exists",
            Code::ResourceExhausted | Code::OutOfRange => "resource_exhausted",
            Code::FailedPrecondition => "failed_precondition",
            Code::Unimplemented => "unsupported_runtime",
            Code::Unauthenticated if pull => "authentication_failed",
            Code::PermissionDenied | Code::Unauthenticated => "permission_denied",
            Code::NotFound if image => "image_not_found",
            Code::NotFound if !runtime_wide => "not_found",
            Code::InvalidArgument if image => "invalid_image_reference",
            Code::InvalidArgument if !runtime_wide => "invalid_spec",
            _ if pull => "image_pull_failed",
            _ => "internal",
        }
    }

    #[test]
    fn status_mapping_table_covers_every_code_and_operation() {
        for operation in RuntimeOperation::ALL {
            for code in CODES {
                let status = Status::new(code, "some text");
                let error = map_status(operation, "subject", &status);
                assert_eq!(
                    error.category(),
                    expected_category(operation, code),
                    "{operation} {code:?}"
                );
            }
        }
    }

    #[test]
    fn not_found_names_the_subject_and_not_the_message() {
        let status = Status::not_found("rpc text");
        assert_eq!(
            map_status(RuntimeOperation::ImageStatus, "busybox:1", &status),
            RuntimeError::ImageNotFound {
                image: "busybox:1".to_owned()
            }
        );
        assert_eq!(
            map_status(RuntimeOperation::StopContainer, "abc", &status),
            RuntimeError::NotFound {
                object: "abc".to_owned()
            }
        );
    }

    #[test]
    fn pull_text_rules_apply_only_to_pulls_without_a_better_code() {
        let pull = |status: &Status| {
            map_status(RuntimeOperation::PullImage, "busybox:1", status)
                .category()
                .to_owned()
        };
        for (message, category) in [
            (
                "pull access denied, repository does not exist: 401 Unauthorized",
                "image_pull_failed",
            ),
            (
                "unexpected status: 401 Unauthorized",
                "authentication_failed",
            ),
            (
                "unauthorized: Authentication Required",
                "authentication_failed",
            ),
            (
                "dial tcp: connect: connection refused",
                "registry_unavailable",
            ),
            ("dial tcp: i/o timeout", "registry_unavailable"),
            (
                "dial tcp: lookup nope.invalid: no such host",
                "image_pull_failed",
            ),
            ("something else", "image_pull_failed"),
        ] {
            assert_eq!(pull(&Status::unknown(message)), category, "{message}");
        }
        assert_eq!(
            pull(&Status::unavailable("connection refused")),
            "runtime_unavailable"
        );
        assert_eq!(
            map_status(
                RuntimeOperation::ImageStatus,
                "busybox:1",
                &Status::unknown("401 Unauthorized")
            )
            .category(),
            "internal"
        );
    }

    #[test]
    fn every_text_rule_is_lowercase_and_names_its_source() {
        for rule in &PULL_TEXT_RULES {
            assert_eq!(rule.needle, rule.needle.to_ascii_lowercase());
            assert_ne!(rule.source, "");
        }
    }

    #[test]
    fn maps_socket_errors() {
        for (kind, category) in [
            (io::ErrorKind::NotFound, "socket_missing"),
            (io::ErrorKind::PermissionDenied, "permission_denied"),
            (io::ErrorKind::TimedOut, "connection_timeout"),
            (io::ErrorKind::ConnectionRefused, "runtime_unavailable"),
        ] {
            let error = map_io_error("/run/x.sock", &io::Error::new(kind, "text"));
            assert_eq!(error.category(), category);
        }
    }
}
