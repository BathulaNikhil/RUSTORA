//! Interprets what the runtime says about itself (`G2E-DEC-09`, `G2E-DEC-10`).
//!
//! Pure functions, so every rule is tested without a runtime. All text that leaves this module
//! is sanitized.

use super::config::CRI_API_VERSION;
use super::proto;
use super::sanitize::sanitize_runtime_detail;
use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::{
    DegradedReason, RuntimeConditionInfo, RuntimeState, RuntimeStatusInfo, RuntimeVersionInfo,
    VersionSupport,
};

const SUPPORTED_RUNTIME: &str = "containerd";
/// Release lines (major, minor) that Gate 2E is written for.
const BASELINE: [(u64, u64); 2] = [(1, 7), (2, 0)];

/// Accepts only CRI `v1` and only containerd. The comparison is exact.
pub(super) fn map_version(reply: &proto::VersionResponse) -> RuntimeResult<RuntimeVersionInfo> {
    if reply.runtime_api_version != CRI_API_VERSION {
        return Err(RuntimeError::UnsupportedCriVersion {
            version: sanitize_runtime_detail(&reply.runtime_api_version),
        });
    }
    if reply.runtime_name != SUPPORTED_RUNTIME {
        return Err(RuntimeError::UnsupportedRuntime {
            detail: format!(
                "the runtime calls itself \"{}\" and not \"{SUPPORTED_RUNTIME}\"",
                sanitize_runtime_detail(&reply.runtime_name)
            ),
        });
    }
    Ok(RuntimeVersionInfo {
        runtime_name: SUPPORTED_RUNTIME.to_owned(),
        runtime_version: sanitize_runtime_detail(&reply.runtime_version),
        runtime_api_version: CRI_API_VERSION.to_owned(),
        kubelet_api_version: sanitize_runtime_detail(&reply.version),
        support: version_support(&reply.runtime_version),
    })
}

/// Only labels the version. It never decides what the adapter may use.
fn version_support(version: &str) -> VersionSupport {
    match release_line(version) {
        Some(line) if BASELINE.contains(&line) => VersionSupport::WithinBaseline,
        _ => VersionSupport::OutsideBaseline,
    }
}

/// Major and minor number of a release such as `1.7.24`, `v2.0.1` or `1.7.24+build`. `None`
/// for a pre-release and for anything that is not a version.
fn release_line(version: &str) -> Option<(u64, u64)> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let release = match version.split_once('+') {
        Some((release, build)) => {
            let is_valid = !build.is_empty()
                && build
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
            is_valid.then_some(release)?
        }
        None => version,
    };
    let mut parts = release.split('.').map(version_number);
    let line = (parts.next()??, parts.next()??);
    parts.next()??;
    parts.next().is_none().then_some(line)
}

fn version_number(text: &str) -> Option<u64> {
    let is_number = text.bytes().all(|b| b.is_ascii_digit());
    let has_leading_zero = text.len() > 1 && text.starts_with('0');
    if is_number && !has_leading_zero {
        text.parse().ok()
    } else {
        None
    }
}

pub(super) fn map_status_response(reply: proto::StatusResponse) -> RuntimeStatusInfo {
    let conditions = reply.status.unwrap_or_default().conditions;
    RuntimeStatusInfo {
        runtime_ready: is_true(&conditions, "RuntimeReady"),
        network_ready: is_true(&conditions, "NetworkReady"),
        conditions: conditions
            .into_iter()
            .map(|condition| RuntimeConditionInfo {
                condition_type: sanitize_runtime_detail(&condition.r#type),
                status: condition.status,
                reason: sanitize_runtime_detail(&condition.reason),
                message: sanitize_runtime_detail(&condition.message),
            })
            .collect(),
        handlers: reply
            .runtime_handlers
            .iter()
            .map(|handler| sanitize_runtime_detail(&handler.name))
            .collect(),
        supplemental_groups_policy: reply
            .features
            .is_some_and(|features| features.supplemental_groups_policy),
    }
}

/// A missing condition is false. So is one that is reported twice with different values.
fn is_true(conditions: &[proto::RuntimeCondition], name: &str) -> bool {
    let mut found = conditions
        .iter()
        .filter(|condition| condition.r#type == name)
        .peekable();
    found.peek().is_some() && found.all(|condition| condition.status)
}

/// The state after one probe. `Ok` means that `Version` and `Status` both succeeded.
pub(super) fn evaluate_state(probe: Result<&RuntimeStatusInfo, &RuntimeError>) -> RuntimeState {
    match probe {
        Ok(status) => {
            let reasons: Vec<_> = [
                (status.runtime_ready, DegradedReason::RuntimeNotReady),
                (status.network_ready, DegradedReason::NetworkNotReady),
            ]
            .into_iter()
            .filter_map(|(ready, reason)| (!ready).then_some(reason))
            .collect();
            if reasons.is_empty() {
                RuntimeState::Ready
            } else {
                RuntimeState::Degraded { reasons }
            }
        }
        Err(
            error @ (RuntimeError::UnsupportedPlatform
            | RuntimeError::UnsupportedCriVersion { .. }
            | RuntimeError::UnsupportedRuntime { .. }),
        ) => RuntimeState::Unsupported {
            category: error.category(),
        },
        Err(error) => RuntimeState::Unavailable {
            category: error.category(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(api: &str, name: &str, version: &str) -> proto::VersionResponse {
        proto::VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: name.to_owned(),
            runtime_version: version.to_owned(),
            runtime_api_version: api.to_owned(),
        }
    }

    fn condition(name: &str, status: bool) -> proto::RuntimeCondition {
        proto::RuntimeCondition {
            r#type: name.to_owned(),
            status,
            ..proto::RuntimeCondition::default()
        }
    }

    fn status(conditions: Vec<proto::RuntimeCondition>) -> RuntimeStatusInfo {
        map_status_response(proto::StatusResponse {
            status: Some(proto::RuntimeStatus { conditions }),
            ..proto::StatusResponse::default()
        })
    }

    #[test]
    fn api_version_rejection_table() {
        for api in [
            "v1alpha2",
            "v2",
            "runtime.v1",
            "1.0",
            "",
            "0.1.0",
            "V1",
            " v1",
            "v1 ",
            "v1.0",
        ] {
            assert_eq!(
                map_version(&version(api, "containerd", "1.7.24")),
                Err(RuntimeError::UnsupportedCriVersion {
                    version: api.to_owned()
                }),
                "{api:?}"
            );
        }
        for kubelet_api in ["0.1.0", "", "v9"] {
            let reply = proto::VersionResponse {
                version: kubelet_api.to_owned(),
                ..version("v1", "containerd", "1.7.24")
            };
            let recorded = map_version(&reply).map(|info| info.kubelet_api_version);
            assert_eq!(recorded, Ok(kubelet_api.to_owned()));
        }
    }

    #[test]
    fn other_runtime_name_is_unsupported() {
        for name in ["cri-o", "docker", "Containerd", "containerd ", ""] {
            let result = map_version(&version("v1", name, "1.7.24"));
            assert!(
                matches!(result, Err(RuntimeError::UnsupportedRuntime { .. })),
                "{name:?}"
            );
        }
    }

    #[test]
    fn version_support_table() {
        use VersionSupport::{OutsideBaseline, WithinBaseline};

        for (text, expected) in [
            ("1.7.0", WithinBaseline),
            ("1.7.24", WithinBaseline),
            ("v1.7.24", WithinBaseline),
            ("2.0.0", WithinBaseline),
            ("v2.0.15", WithinBaseline),
            ("1.7.24+unknown", WithinBaseline),
            ("1.6.36", OutsideBaseline),
            ("1.8.0", OutsideBaseline),
            ("2.1.0", OutsideBaseline),
            ("3.0.0", OutsideBaseline),
            ("17.0.1", OutsideBaseline),
            ("2.0.0-rc.1", OutsideBaseline),
            ("v1.7.0-beta.4", OutsideBaseline),
            ("1.7.24-0ubuntu1", OutsideBaseline),
            ("1.7.24-rc.1+build", OutsideBaseline),
            ("1.7", OutsideBaseline),
            ("1.7.", OutsideBaseline),
            ("1.7.x", OutsideBaseline),
            ("1.7.24.1", OutsideBaseline),
            ("01.7.24", OutsideBaseline),
            ("1.7.+4", OutsideBaseline),
            ("1.7.24+", OutsideBaseline),
            ("1.7.24+a b", OutsideBaseline),
            ("vv1.7.24", OutsideBaseline),
            (" 1.7.24", OutsideBaseline),
            ("1.7.99999999999999999999999", OutsideBaseline),
            ("latest", OutsideBaseline),
            ("", OutsideBaseline),
        ] {
            let info = map_version(&version("v1", "containerd", text));
            // An unknown version is labelled, not refused.
            assert_eq!(info.map(|info| info.support), Ok(expected), "{text:?}");
        }
    }

    #[test]
    fn each_state_and_degraded_reason() {
        use DegradedReason::{NetworkNotReady, RuntimeNotReady};

        assert_eq!(RuntimeState::default(), RuntimeState::Pending);
        for (runtime, network, expected) in [
            (true, true, RuntimeState::Ready),
            (
                true,
                false,
                RuntimeState::Degraded {
                    reasons: vec![NetworkNotReady],
                },
            ),
            (
                false,
                true,
                RuntimeState::Degraded {
                    reasons: vec![RuntimeNotReady],
                },
            ),
            (
                false,
                false,
                RuntimeState::Degraded {
                    reasons: vec![RuntimeNotReady, NetworkNotReady],
                },
            ),
        ] {
            let info = status(vec![
                condition("RuntimeReady", runtime),
                condition("NetworkReady", network),
            ]);
            assert_eq!((info.runtime_ready, info.network_ready), (runtime, network));
            assert_eq!(evaluate_state(Ok(&info)), expected);
        }

        let text = String::new;
        for error in [
            RuntimeError::UnsupportedPlatform,
            RuntimeError::UnsupportedCriVersion { version: text() },
            RuntimeError::UnsupportedRuntime { detail: text() },
        ] {
            let category = error.category();
            assert_eq!(
                evaluate_state(Err(&error)),
                RuntimeState::Unsupported { category }
            );
        }
        for error in [
            RuntimeError::SocketMissing { path: text() },
            RuntimeError::PermissionDenied { detail: text() },
            RuntimeError::UntrustedSocket {
                path: text(),
                reason: text(),
            },
            RuntimeError::ConnectionTimeout,
            RuntimeError::DeadlineExceeded,
            RuntimeError::RuntimeUnavailable { detail: text() },
            RuntimeError::ResourceExhausted { detail: text() },
            RuntimeError::Internal { detail: text() },
        ] {
            let category = error.category();
            assert_eq!(
                evaluate_state(Err(&error)),
                RuntimeState::Unavailable { category }
            );
        }
    }

    #[test]
    fn missing_condition_is_false() {
        let no_status = map_status_response(proto::StatusResponse::default());
        let only_runtime = status(vec![condition("RuntimeReady", true)]);
        let only_network = status(vec![condition("NetworkReady", true)]);
        let other_names = status(vec![
            condition("runtimeready", true),
            condition("NetworkReady ", true),
        ]);
        let contradiction = status(vec![
            condition("RuntimeReady", false),
            condition("RuntimeReady", true),
            condition("NetworkReady", true),
            condition("NetworkReady", false),
        ]);
        for (info, runtime, network) in [
            (no_status, false, false),
            (only_runtime, true, false),
            (only_network, false, true),
            (other_names, false, false),
            (contradiction, false, false),
        ] {
            assert_eq!(
                (info.runtime_ready, info.network_ready),
                (runtime, network),
                "{info:?}"
            );
            assert_ne!(evaluate_state(Ok(&info)), RuntimeState::Ready);
        }
    }

    #[test]
    fn every_runtime_string_is_sanitized() {
        let dirty = "a\u{1b}[31m password=hunter2 \n".repeat(100);
        let is_clean = |text: &str| {
            assert!(text.len() <= 512, "{} bytes", text.len());
            assert!(!text.contains("hunter2"), "{text}");
            assert!(!text.contains(char::is_control), "{text:?}");
        };

        let info = map_status_response(proto::StatusResponse {
            status: Some(proto::RuntimeStatus {
                conditions: vec![proto::RuntimeCondition {
                    r#type: dirty.clone(),
                    status: true,
                    reason: dirty.clone(),
                    message: dirty.clone(),
                }],
            }),
            runtime_handlers: vec![proto::RuntimeHandler {
                name: dirty.clone(),
                features: None,
            }],
            ..proto::StatusResponse::default()
        });
        for condition in &info.conditions {
            is_clean(&condition.condition_type);
            is_clean(&condition.reason);
            is_clean(&condition.message);
        }
        for handler in &info.handlers {
            is_clean(handler);
        }
        assert_eq!((info.conditions.len(), info.handlers.len()), (1, 1));

        for reply in [
            version(&dirty, "containerd", "1.7.24"),
            version("v1", &dirty, "1.7.24"),
            proto::VersionResponse {
                version: dirty.clone(),
                ..version("v1", "containerd", &dirty)
            },
        ] {
            match map_version(&reply) {
                Ok(info) => {
                    is_clean(&info.runtime_version);
                    is_clean(&info.kubelet_api_version);
                }
                Err(RuntimeError::UnsupportedCriVersion { version }) => is_clean(&version),
                Err(error) => assert!(!error.to_string().contains("hunter2"), "{error}"),
            }
        }
    }
}
