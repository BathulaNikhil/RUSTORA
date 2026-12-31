//! Sandbox create, stop and remove, through the client and the mock runtime.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tonic::Status;

use super::{Fault, Fixture, RuntimeError, RuntimeOperation, TestResult, online};
use crate::cri::ownership::labels_for_container;
use crate::cri::proto;
use crate::cri::testing::status;
use crate::spec::{PodSandboxSpec, SandboxId, SandboxIdentity, SandboxNetwork};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

fn spec() -> PodSandboxSpec {
    PodSandboxSpec::new(
        SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            attempt: 1,
        },
        7,
        "web-0",
    )
}

fn fixture() -> Result<Fixture, RuntimeError> {
    let n = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
    let root = format!("/tmp/rustora-g2e-wp4-{}-{n}", std::process::id());
    online(|config| config.log_root = root.into())
}

fn runs(fixture: &Fixture) -> usize {
    fixture.mock.calls(RuntimeOperation::RunPodSandbox)
}

#[tokio::test(start_paused = true)]
async fn pod_network_without_cni_is_network_not_ready_before_create() -> TestResult {
    let fixture = fixture()?;
    fixture
        .mock
        .set_status(status(&[("RuntimeReady", true), ("NetworkReady", false)]));
    let error = fixture
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        matches!(error, RuntimeError::NetworkNotReady { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&fixture), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unknown_runtime_handler_is_rejected() -> TestResult {
    let fixture = fixture()?;
    let mut spec = spec();
    spec.runtime_handler = Some("kata".to_owned());
    let error = fixture
        .client
        .run_pod_sandbox(&spec)
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        matches!(error, RuntimeError::InvalidSpec { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&fixture), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn existing_identity_returns_already_exists_with_id() -> TestResult {
    let fixture = fixture()?;
    let id = fixture.client.run_pod_sandbox(&spec()).await?;
    let error = fixture
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("second create succeeded")?;
    assert_eq!(
        error,
        RuntimeError::AlreadyExists {
            object: "pod sandbox".to_owned(),
            existing_id: Some(id.to_string()),
        }
    );
    assert_eq!(runs(&fixture), 1);
    fixture.client.remove_pod_sandbox(&id).await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn concurrent_create_of_same_identity_is_refused() -> TestResult {
    let fixture = fixture()?;
    fixture.mock.script(
        RuntimeOperation::RunPodSandbox,
        [Fault::Delay(Duration::from_secs(2))],
    );
    let client = Arc::clone(&fixture.client);
    let first = tokio::spawn(async move { client.run_pod_sandbox(&spec()).await });
    fixture.received(RuntimeOperation::RunPodSandbox, 1).await?;
    let second = fixture.client.run_pod_sandbox(&spec()).await;
    assert!(
        matches!(second, Err(RuntimeError::FailedPrecondition { .. })),
        "{second:?}"
    );
    let id = first.await??;
    assert_eq!(runs(&fixture), 1);
    fixture.client.remove_pod_sandbox(&id).await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn dropped_create_releases_the_identity() -> TestResult {
    let fixture = fixture()?;
    fixture.mock.script(
        RuntimeOperation::RunPodSandbox,
        [Fault::Delay(Duration::from_secs(5))],
    );
    let client = Arc::clone(&fixture.client);
    let first = tokio::spawn(async move { client.run_pod_sandbox(&spec()).await });
    fixture.received(RuntimeOperation::RunPodSandbox, 1).await?;
    first.abort();
    let _ = first.await;
    // The identity is free again. The first request may still finish in the mock, so the
    // second call may find that sandbox. It must not be refused as a concurrent create.
    let second = fixture.client.run_pod_sandbox(&spec()).await;
    assert!(
        !matches!(second, Err(RuntimeError::FailedPrecondition { .. })),
        "{second:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn commit_then_disconnect_is_outcome_unknown() -> TestResult {
    let fixture = fixture()?;
    fixture
        .mock
        .script(RuntimeOperation::RunPodSandbox, [Fault::CommitThenDrop]);
    let error = fixture
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        matches!(error, RuntimeError::OutcomeUnknown { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&fixture), 1);
    assert_eq!(
        fixture.mock.sandbox_ids().len(),
        1,
        "unknown outcome is not cleaned"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemovePodSandbox), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn timeout_after_send_is_outcome_unknown() -> TestResult {
    let fixture = online(|config| {
        config.log_root = "/tmp/rustora-g2e-wp4-timeout".into();
    })?;
    fixture
        .mock
        .script(RuntimeOperation::RunPodSandbox, [Fault::HANG]);
    let error = fixture
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        matches!(error, RuntimeError::OutcomeUnknown { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&fixture), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn connect_failure_is_not_outcome_unknown() -> TestResult {
    let n = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
    let fixture = super::offline(|config| {
        config.log_root = format!("/tmp/rustora-g2e-wp4-off-{n}").into();
    })?;
    let error = fixture
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        !matches!(error, RuntimeError::OutcomeUnknown { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&fixture), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn create_is_sent_exactly_once() -> TestResult {
    let fixture = fixture()?;
    fixture.mock.script(
        RuntimeOperation::RunPodSandbox,
        [Fault::unavailable(), Fault::unavailable()],
    );
    let error = fixture
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        matches!(error, RuntimeError::OutcomeUnknown { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&fixture), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn partial_sandbox_is_cleaned_after_definite_error() -> TestResult {
    let fixture = fixture()?;
    fixture
        .mock
        .fail_run_after_commit(Status::invalid_argument("sandbox failed"), 1, 1);
    let error = fixture
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        !matches!(error, RuntimeError::OutcomeUnknown { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&fixture), 1);
    assert!(
        fixture.mock.sandbox_ids().is_empty(),
        "partial sandbox remains"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::StopPodSandbox), 1);
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemovePodSandbox), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn ready_or_ambiguous_sandbox_is_not_cleaned() -> TestResult {
    let ready = fixture()?;
    ready
        .mock
        .fail_run_after_commit(Status::invalid_argument("sandbox failed"), 0, 1);
    let error = ready
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        !matches!(error, RuntimeError::OutcomeUnknown { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&ready), 1);
    assert_eq!(ready.mock.sandbox_ids().len(), 1);
    assert_eq!(ready.mock.calls(RuntimeOperation::RemovePodSandbox), 0);

    let ambiguous = fixture()?;
    ambiguous
        .mock
        .fail_run_after_commit(Status::invalid_argument("sandbox failed"), 1, 2);
    let error = ambiguous
        .client
        .run_pod_sandbox(&spec())
        .await
        .err()
        .ok_or("create succeeded")?;
    assert!(
        !matches!(error, RuntimeError::OutcomeUnknown { .. }),
        "{error:?}"
    );
    assert_eq!(runs(&ambiguous), 1);
    assert_eq!(ambiguous.mock.sandbox_ids().len(), 2);
    assert_eq!(ambiguous.mock.calls(RuntimeOperation::RemovePodSandbox), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stop_refused_while_container_runs() -> TestResult {
    let fixture = fixture()?;
    let id = fixture.client.run_pod_sandbox(&spec()).await?;
    fixture.mock.add_container(
        &"c".repeat(64),
        proto::Container {
            id: "c".repeat(64),
            pod_sandbox_id: id.to_string(),
            metadata: Some(proto::ContainerMetadata {
                name: "proxy".to_owned(),
                attempt: 0,
            }),
            state: 1,
            labels: labels_for_container("worker-01", &spec(), "proxy"),
            ..proto::Container::default()
        },
    );
    let error = fixture
        .client
        .stop_pod_sandbox(&id)
        .await
        .err()
        .ok_or("stop succeeded")?;
    assert!(
        matches!(error, RuntimeError::FailedPrecondition { .. }),
        "{error:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::StopPodSandbox), 0);
    assert!(fixture.mock.has_sandbox(id.as_str()));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stop_refused_for_foreign_container() -> TestResult {
    let fixture = fixture()?;
    let id = fixture.client.run_pod_sandbox(&spec()).await?;
    fixture.mock.add_container(
        &"d".repeat(64),
        proto::Container {
            id: "d".repeat(64),
            pod_sandbox_id: id.to_string(),
            state: 2,
            labels: [("app".to_owned(), "other".to_owned())].into(),
            ..proto::Container::default()
        },
    );
    let error = fixture
        .client
        .remove_pod_sandbox(&id)
        .await
        .err()
        .ok_or("remove succeeded")?;
    assert!(
        matches!(error, RuntimeError::FailedPrecondition { .. }),
        "{error:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemovePodSandbox), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unmanaged_sandbox_is_never_touched() -> TestResult {
    let fixture = fixture()?;
    let id = "e".repeat(64);
    fixture.mock.add_sandbox(
        &id,
        proto::PodSandbox {
            id: id.clone(),
            labels: [("app".to_owned(), "other".to_owned())].into(),
            ..proto::PodSandbox::default()
        },
    );
    let sandbox = SandboxId::new(id.clone())?;
    let error = fixture
        .client
        .stop_pod_sandbox(&sandbox)
        .await
        .err()
        .ok_or("stop succeeded")?;
    assert!(
        matches!(error, RuntimeError::NotManaged { .. }),
        "{error:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::StopPodSandbox), 0);
    assert!(fixture.mock.has_sandbox(&id));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn absent_sandbox_stop_and_remove_succeed() -> TestResult {
    let fixture = fixture()?;
    let id = SandboxId::new("f".repeat(64))?;
    fixture.client.stop_pod_sandbox(&id).await?;
    fixture.client.remove_pod_sandbox(&id).await?;
    assert_eq!(fixture.mock.calls(RuntimeOperation::StopPodSandbox), 0);
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemovePodSandbox), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn host_network_sandbox_can_be_created_stopped_and_removed() -> TestResult {
    let fixture = fixture()?;
    let mut spec = spec();
    spec.network = SandboxNetwork::HostNetwork;
    let id = fixture.client.run_pod_sandbox(&spec).await?;
    let sent = fixture.mock.sandbox_runs();
    let request = sent.first().ok_or("no create request")?;
    let config = request.config.as_ref().ok_or("no config")?;
    assert_eq!(config.hostname, "");
    assert_eq!(
        config.labels.get("io.rustora.managed").map(String::as_str),
        Some("true")
    );
    assert!(
        config
            .log_directory
            .ends_with("/0f8fad5b-d9cb-469f-a165-70867728950e/1")
    );
    let status = fixture.client.pod_sandbox_status(&id).await?;
    assert_eq!(status.identity, spec.identity);
    fixture.client.stop_pod_sandbox(&id).await?;
    fixture.client.remove_pod_sandbox(&id).await?;
    fixture.client.remove_pod_sandbox(&id).await?;
    assert!(!fixture.mock.has_sandbox(id.as_str()));
    Ok(())
}
