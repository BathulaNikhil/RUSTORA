//! Probing the runtime: which calls are made and which state they lead to.

use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use tonic::Status;
use tracing::field::Field;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use super::{Fault, Fixture, TestResult, offline, online};
use crate::cri::proto;
use crate::cri::testing::{status, version};
use crate::error::RuntimeError;
use crate::runtime::{DegradedReason, RuntimeProbe, RuntimeState, VersionSupport};
use crate::{ProbeCall, RuntimeOperation};

const SECOND: Duration = Duration::from_secs(1);

/// The operation and the error category of each call.
fn outcomes(probe: &RuntimeProbe) -> Vec<(RuntimeOperation, Option<&'static str>)> {
    probe
        .calls
        .iter()
        .map(|call| {
            (
                call.operation,
                call.error.as_ref().map(RuntimeError::category),
            )
        })
        .collect()
}

fn requests(fixture: &Fixture) -> (usize, usize) {
    (
        fixture.mock.calls(RuntimeOperation::Version),
        fixture.mock.calls(RuntimeOperation::Status),
    )
}

#[tokio::test(start_paused = true)]
async fn probe_is_one_version_and_one_status() -> TestResult {
    let fixture = online(|_| {})?;
    fixture
        .mock
        .script(RuntimeOperation::Version, [Fault::Delay(SECOND)]);
    fixture
        .mock
        .script(RuntimeOperation::Status, [Fault::Delay(2 * SECOND)]);
    let probe = fixture.client.probe().await?;

    assert_eq!(probe.state, RuntimeState::Ready);
    assert!(probe.runtime_ready && probe.network_ready);
    let version = probe.version.ok_or("no version")?;
    assert_eq!(version.runtime_version, "1.7.24");
    assert_eq!(version.runtime_api_version, "v1");
    assert_eq!(version.kubelet_api_version, "0.1.0");
    assert_eq!(version.support, VersionSupport::WithinBaseline);
    assert_eq!(requests(&fixture), (1, 1));
    let [first, second] = probe.calls.as_slice() else {
        return Err("expected two calls".into());
    };
    for (call, operation, elapsed) in [
        (first, RuntimeOperation::Version, SECOND),
        (second, RuntimeOperation::Status, 2 * SECOND),
    ] {
        let ProbeCall {
            operation: made,
            error,
            elapsed: took,
        } = call;
        assert_eq!((*made, error), (operation, &None));
        assert!(
            *took >= elapsed && *took < elapsed + SECOND / 10,
            "{took:?}"
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn missing_network_is_degraded_and_never_ready() -> TestResult {
    let fixture = online(|_| {})?;
    for (conditions, runtime_ready, reasons) in [
        (
            vec![("RuntimeReady", true), ("NetworkReady", false)],
            true,
            vec![DegradedReason::NetworkNotReady],
        ),
        (
            vec![("RuntimeReady", true)],
            true,
            vec![DegradedReason::NetworkNotReady],
        ),
        (
            vec![],
            false,
            vec![
                DegradedReason::RuntimeNotReady,
                DegradedReason::NetworkNotReady,
            ],
        ),
    ] {
        fixture.mock.set_status(status(&conditions));
        let probe = fixture.client.probe().await?;
        assert_eq!(probe.state, RuntimeState::Degraded { reasons });
        assert_eq!(
            (probe.runtime_ready, probe.network_ready),
            (runtime_ready, false)
        );
        assert!(probe.version.is_some() && probe.status.is_some());
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn status_failure_is_unavailable_with_category() -> TestResult {
    for (fault, category) in [
        (
            Fault::Fail(Status::permission_denied("no")),
            "permission_denied",
        ),
        (Fault::Fail(Status::internal("broken")), "internal"),
        (Fault::HANG, "deadline_exceeded"),
    ] {
        let fixture = online(|_| {})?;
        assert_eq!(fixture.client.probe().await?.state, RuntimeState::Ready);
        fixture.mock.script(RuntimeOperation::Status, [fault]);
        let probe = fixture.client.probe().await?;
        // `Version` worked, but that alone does not make the runtime usable.
        assert_eq!(probe.state, RuntimeState::Unavailable { category });
        assert!(!probe.runtime_ready && !probe.network_ready);
        assert!(probe.version.is_some() && probe.status.is_none());
        assert_eq!(
            outcomes(&probe),
            [
                (RuntimeOperation::Version, None),
                (RuntimeOperation::Status, Some(category)),
            ]
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn open_socket_without_answers_is_unavailable() -> TestResult {
    let fixture = online(|config| config.probe_timeout = 3 * SECOND)?;
    fixture
        .mock
        .script(RuntimeOperation::Version, [Fault::HANG]);
    let started = Instant::now();
    let probe = fixture.client.probe().await?;
    assert!(started.elapsed() < 4 * SECOND);
    assert_eq!(fixture.client.executor().connections().established(), 1);
    let category = "deadline_exceeded";
    assert_eq!(probe.state, RuntimeState::Unavailable { category });
    // There was no time left for `Status`, and no reason to ask.
    assert_eq!(requests(&fixture), (1, 0));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn both_calls_share_one_deadline() -> TestResult {
    let fixture = online(|config| config.probe_timeout = 5 * SECOND)?;
    for operation in [RuntimeOperation::Version, RuntimeOperation::Status] {
        fixture.mock.script(operation, [Fault::Delay(3 * SECOND)]);
    }
    let started = Instant::now();
    let probe = fixture.client.probe().await?;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= 5 * SECOND && elapsed < 5 * SECOND + SECOND / 10,
        "{elapsed:?}"
    );
    let category = "deadline_exceeded";
    assert_eq!(probe.state, RuntimeState::Unavailable { category });
    assert!(probe.version.is_some());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unsupported_runtime_is_not_asked_for_its_status() -> TestResult {
    let other_api = proto::VersionResponse {
        runtime_api_version: "runtime.v1".to_owned(),
        ..version("1.7.24")
    };
    let other_runtime = proto::VersionResponse {
        runtime_name: "cri-o".to_owned(),
        ..version("1.7.24")
    };
    for (reply, category) in [
        (other_api, "unsupported_cri_version"),
        (other_runtime, "unsupported_runtime"),
    ] {
        let fixture = online(|_| {})?;
        fixture.mock.set_version(reply);
        let probe = fixture.client.probe().await?;
        assert_eq!(probe.state, RuntimeState::Unsupported { category });
        assert!(!probe.runtime_ready && !probe.network_ready);
        assert_eq!((&probe.version, &probe.status), (&None, &None));
        assert_eq!(
            outcomes(&probe),
            [(RuntimeOperation::Version, Some(category))]
        );
        assert_eq!(requests(&fixture), (1, 0));
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn missing_cri_service_is_unsupported() -> TestResult {
    let fixture = offline(|_| {})?;
    fixture.network.serve(&fixture.mock, false, true);
    let category = "unsupported_runtime";
    assert_eq!(
        fixture.client.probe().await?.state,
        RuntimeState::Unsupported { category }
    );

    let fixture = online(|_| {})?;
    fixture.mock.script(
        RuntimeOperation::Status,
        [Fault::Fail(Status::unimplemented("unknown method Status"))],
    );
    assert_eq!(
        fixture.client.probe().await?.state,
        RuntimeState::Unsupported { category }
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn state_follows_the_runtime_both_ways() -> TestResult {
    let fixture = online(|_| {})?;
    assert_eq!(fixture.client.probe().await?.state, RuntimeState::Ready);
    fixture.network.stop_server();
    let category = "runtime_unavailable";
    assert_eq!(
        fixture.client.probe().await?.state,
        RuntimeState::Unavailable { category }
    );
    fixture.network.serve(&fixture.mock, true, true);
    assert_eq!(fixture.client.probe().await?.state, RuntimeState::Ready);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn features_come_from_status_and_not_from_the_version() -> TestResult {
    let fixture = online(|_| {})?;
    let ready = || status(&[("RuntimeReady", true), ("NetworkReady", true)]);
    // A new version that reports no features has none. An old one that reports some has them.
    for (runtime_version, supported) in [("2.0.15", false), ("1.7.24", true), ("0.0.1", true)] {
        fixture.mock.set_version(version(runtime_version));
        fixture.mock.set_status(proto::StatusResponse {
            runtime_handlers: vec![proto::RuntimeHandler {
                name: "runc".to_owned(),
                features: None,
            }],
            features: Some(proto::RuntimeFeatures {
                supplemental_groups_policy: supported,
            }),
            ..ready()
        });
        let capabilities = fixture.client.capabilities().await?;
        assert_eq!(capabilities.supplemental_groups_policy, supported);
        let status = fixture.client.probe().await?.status.ok_or("no status")?;
        assert_eq!(status.supplemental_groups_policy, supported);
        assert_eq!(status.handlers, ["runc"]);
    }
    fixture.mock.set_status(ready());
    let capabilities = fixture.client.capabilities().await?;
    assert!(!capabilities.supplemental_groups_policy);
    Ok(())
}

/// Collects the text of every warning of this thread.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl Warnings {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Subscriber for Warnings {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() == Level::WARN
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut text = String::new();
        event.record(&mut |field: &Field, value: &dyn fmt::Debug| {
            // Writing to a string cannot fail.
            let _ = write!(text, "{field}={value:?} ");
        });
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(text);
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

#[tokio::test(start_paused = true)]
async fn outside_baseline_warns_once_per_connection() -> TestResult {
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());
    let fixture = online(|_| {})?;

    fixture.mock.set_version(version("2.1.0"));
    for _ in 0..3 {
        let probe = fixture.client.probe().await?;
        assert_eq!((probe.state, probe.connections), (RuntimeState::Ready, 1));
    }
    fixture.client.version().await?;
    let logged = warnings.take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(
        logged.concat().contains("runtime_version=2.1.0 "),
        "{logged:?}"
    );

    // The runtime restarts with a version whose text needs cleaning.
    fixture.network.stop_server();
    assert_ne!(fixture.client.probe().await?.state, RuntimeState::Ready);
    fixture.mock.set_version(version("3.0.0\u{1b}[31m\n"));
    fixture.network.serve(&fixture.mock, true, true);
    for _ in 0..2 {
        let probe = fixture.client.probe().await?;
        assert_eq!((probe.state, probe.connections), (RuntimeState::Ready, 2));
    }
    let logged = warnings.take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(!logged.concat().contains(char::is_control), "{logged:?}");

    // A supported version after the next restart is not worth a warning.
    fixture.network.stop_server();
    assert_ne!(fixture.client.probe().await?.state, RuntimeState::Ready);
    fixture.mock.set_version(version("1.7.24"));
    fixture.network.serve(&fixture.mock, true, true);
    assert_eq!(fixture.client.probe().await?.connections, 3);
    assert_eq!(warnings.take(), Vec::<String>::new());
    Ok(())
}
