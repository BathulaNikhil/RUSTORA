//! Status, lists and the identity lookup, through the client.

use tokio::time::Instant;

use super::{
    CONTAINER, Fault, Fixture, MIB, RuntimeError, RuntimeOperation, SANDBOX, TestResult, category,
    online,
};
use crate::cri::inspect::{ContainerIdentity, Matches};
use crate::cri::ownership::{Labels, labels_for_container, labels_for_sandbox};
use crate::cri::proto;
use crate::cri::testing::LogCapture;
use crate::error::RuntimeResult;
use crate::runtime::{ContainerState, SandboxState};
use crate::spec::{ContainerId, PodSandboxSpec, SandboxId, SandboxIdentity};

const NODE: &str = "worker-01";
/// Stands for a secret in the labels and annotations of somebody else.
const MARK: &str = "hunter2XYZ";

const INSPECTIONS: [RuntimeOperation; 4] = [
    RuntimeOperation::PodSandboxStatus,
    RuntimeOperation::ListPodSandbox,
    RuntimeOperation::ContainerStatus,
    RuntimeOperation::ListContainers,
];

fn spec() -> PodSandboxSpec {
    let identity = SandboxIdentity {
        namespace: "default".to_owned(),
        name: "web".to_owned(),
        uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
        attempt: 1,
    };
    PodSandboxSpec::new(identity, 7, "web-0")
}

fn sandbox(digit: &str, spec: &PodSandboxSpec) -> proto::PodSandbox {
    let identity = &spec.identity;
    proto::PodSandbox {
        id: digit.repeat(64),
        metadata: Some(proto::PodSandboxMetadata {
            name: identity.name.clone(),
            uid: identity.uid.clone(),
            namespace: identity.namespace.clone(),
            attempt: identity.attempt,
        }),
        labels: labels_for_sandbox(NODE, spec),
        ..proto::PodSandbox::default()
    }
}

fn container(digit: &str, name: &str) -> proto::Container {
    proto::Container {
        id: digit.repeat(64),
        pod_sandbox_id: SANDBOX.repeat(64),
        metadata: Some(proto::ContainerMetadata {
            name: name.to_owned(),
            attempt: 0,
        }),
        state: 1,
        labels: labels_for_container(NODE, &spec(), name),
        ..proto::Container::default()
    }
}

/// The labels of an object that belongs to somebody else.
fn foreign() -> Labels {
    Labels::from([
        ("app".to_owned(), MARK.to_owned()),
        (MARK.to_owned(), "x".to_owned()),
    ])
}

fn text_map<const N: usize>(pairs: [(&str, &str); N]) -> Labels {
    pairs
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .into()
}

impl Fixture {
    fn add_sandbox(&self, sandbox: proto::PodSandbox) {
        self.mock.add_sandbox(&sandbox.id.clone(), sandbox);
    }

    fn add_container(&self, container: proto::Container) {
        self.mock.add_container(&container.id.clone(), container);
    }

    /// Adds the sandbox and the container that `call` asks for.
    fn add_ours(&self) {
        self.add_sandbox(sandbox(SANDBOX, &spec()));
        self.add_container(container(CONTAINER, "proxy"));
    }

    /// Adds a sandbox and a container of somebody else.
    fn add_foreign(&self) {
        self.add_sandbox(proto::PodSandbox {
            labels: foreign(),
            annotations: foreign(),
            ..sandbox("e", &spec())
        });
        self.add_container(proto::Container {
            labels: foreign(),
            annotations: foreign(),
            ..container("f", "proxy")
        });
    }
}

#[tokio::test(start_paused = true)]
async fn our_objects_are_read_and_listed() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.add_ours();
    let client = &fixture.client;
    let sandbox_id = SandboxId::new(SANDBOX.repeat(64))?;
    let container_id = ContainerId::new(CONTAINER.repeat(64))?;

    let status = client.pod_sandbox_status(&sandbox_id).await?;
    assert_eq!(status.id, sandbox_id);
    assert_eq!(status.identity, spec().identity);
    assert_eq!(status.state, Some(SandboxState::Ready));
    assert_eq!(client.list_pod_sandboxes().await?, [status]);

    let status = client.container_status(&container_id).await?;
    assert_eq!(status.id, container_id);
    assert_eq!(
        (status.name.as_str(), status.generation, status.state),
        ("proxy", 7, ContainerState::Running)
    );
    let listed = client.list_containers(None).await?;
    assert_eq!(client.list_containers(Some(&sandbox_id)).await?, listed);
    let [listed] = listed.as_slice() else {
        return Err(format!("{listed:?}").into());
    };
    assert_eq!(
        (&listed.id, &listed.sandbox_id),
        (&container_id, &sandbox_id)
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn absent_object_is_not_found() -> TestResult {
    let fixture = online(|_| {})?;
    for (operation, digit) in [
        (RuntimeOperation::PodSandboxStatus, SANDBOX),
        (RuntimeOperation::ContainerStatus, CONTAINER),
    ] {
        let object = digit.repeat(64);
        assert_eq!(
            fixture.call(operation).await,
            Err(RuntimeError::NotFound { object })
        );
        // Asking again would not help.
        assert_eq!(fixture.mock.calls(operation), 1);
    }
    assert_eq!(fixture.client.list_pod_sandboxes().await?, []);
    assert_eq!(fixture.client.list_containers(None).await?, []);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn status_of_another_object_is_refused() -> TestResult {
    let fixture = online(|_| {})?;
    fixture
        .mock
        .add_sandbox(&SANDBOX.repeat(64), sandbox("b", &spec()));
    fixture
        .mock
        .add_container(&CONTAINER.repeat(64), container("d", "proxy"));
    for operation in [
        RuntimeOperation::PodSandboxStatus,
        RuntimeOperation::ContainerStatus,
    ] {
        let result = fixture.call(operation).await;
        assert_eq!(category(&result), "internal", "{operation}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lists_ask_only_for_our_objects() -> TestResult {
    let fixture = online(|_| {})?;
    let id = SandboxId::new(SANDBOX.repeat(64))?;
    fixture.client.list_pod_sandboxes().await?;
    fixture.client.list_containers(None).await?;
    fixture.client.list_containers(Some(&id)).await?;

    let ours = text_map([
        ("io.rustora.managed", "true"),
        ("io.rustora.node", "worker-01"),
    ]);
    assert_eq!(
        fixture.mock.take_sandbox_filters(),
        [proto::PodSandboxFilter {
            label_selector: ours.clone(),
            ..proto::PodSandboxFilter::default()
        }]
    );
    let of_containers = |pod_sandbox_id| proto::ContainerFilter {
        pod_sandbox_id,
        label_selector: ours.clone(),
        ..proto::ContainerFilter::default()
    };
    assert_eq!(
        fixture.mock.take_container_filters(),
        [of_containers(String::new()), of_containers(id.to_string())]
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lists_drop_foreign_objects_even_if_runtime_returns_them() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.add_ours();
    fixture.add_foreign();
    fixture.add_container(proto::Container {
        pod_sandbox_id: "b".repeat(64),
        ..container("9", "proxy")
    });
    fixture.mock.ignore_filters();

    let sandboxes = fixture.client.list_pod_sandboxes().await?;
    let ids: Vec<_> = sandboxes.iter().map(|entry| entry.id.to_string()).collect();
    assert_eq!(ids, [SANDBOX.repeat(64)]);

    let id = SandboxId::new(SANDBOX.repeat(64))?;
    for (sandbox, expected) in [(None, vec!["9", CONTAINER]), (Some(&id), vec![CONTAINER])] {
        let containers = fixture.client.list_containers(sandbox).await?;
        let ids: Vec<_> = containers
            .iter()
            .map(|entry| entry.id.to_string())
            .collect();
        let expected: Vec<_> = expected.iter().map(|digit| digit.repeat(64)).collect();
        assert_eq!(ids, expected);
    }
    Ok(())
}

/// Not in a log of any library, not in an error and not in a result.
#[tokio::test(start_paused = true)]
async fn foreign_labels_and_annotations_stay_secret() -> TestResult {
    crate::cri::testing::keep_tracing_enabled();
    let logs = LogCapture::default();
    let _guard = tracing::subscriber::set_default(logs.clone());
    let fixture = online(|_| {})?;
    fixture.add_foreign();
    fixture.mock.ignore_filters();
    let client = &fixture.client;
    let deadline = Instant::now() + std::time::Duration::from_mins(1);

    let sandbox = client
        .pod_sandbox_status(&SandboxId::new("e".repeat(64))?)
        .await;
    let container = client
        .container_status(&ContainerId::new("f".repeat(64))?)
        .await;
    for result in [sandbox.as_ref().err(), container.as_ref().err()] {
        assert_eq!(result.map(RuntimeError::category), Some("not_managed"));
    }
    let any = client.any_containers_by(None, deadline).await?;
    assert_eq!(any.len(), 1);
    let results = format!(
        "{sandbox:?} {container:?} {any:?} {:?} {:?}",
        client.list_pod_sandboxes().await?,
        client.list_containers(None).await?
    );
    assert!(!results.contains(MARK), "{results}");

    let logs = logs.take();
    assert!(logs.iter().any(|event| event.field("foreign") == Some("1")));
    for event in logs {
        assert!(!format!("{event:?}").contains(MARK), "{event:?}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn inspections_are_retried_when_the_runtime_is_unavailable() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.add_ours();
    for operation in INSPECTIONS {
        fixture.mock.script(operation, [Fault::unavailable()]);
        assert_eq!(fixture.call(operation).await, Ok(()), "{operation}");
        assert_eq!(fixture.mock.calls(operation), 2, "{operation}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn list_above_16_mib_is_resource_exhausted() -> TestResult {
    let fixture = online(|_| {})?;
    let huge = text_map([("note", "x".repeat(17 * MIB).as_str())]);
    fixture.add_sandbox(proto::PodSandbox {
        annotations: huge.clone(),
        ..sandbox(SANDBOX, &spec())
    });
    fixture.add_container(proto::Container {
        annotations: huge,
        ..container(CONTAINER, "proxy")
    });
    for operation in INSPECTIONS {
        let result = fixture.call(operation).await;
        assert_eq!(category(&result), "resource_exhausted", "{operation}");
        assert_eq!(fixture.mock.calls(operation), 1, "{operation}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn sandbox_is_found_by_its_identity() -> TestResult {
    let fixture = online(|_| {})?;
    let identity = spec().identity;
    let mut earlier = spec();
    earlier.identity.attempt = 0;
    // CRI cannot filter by attempt, so the runtime returns this one too.
    fixture.add_sandbox(sandbox("1", &earlier));
    let deadline = Instant::now() + std::time::Duration::from_mins(1);
    let find = || async { fixture.client.find_sandbox_by(&identity, deadline).await };

    assert_eq!(find().await?, Matches::None);
    fixture.add_sandbox(sandbox("2", &spec()));
    assert!(matches!(find().await?, Matches::One(found) if found.id.as_str() == "2".repeat(64)));
    fixture.add_sandbox(sandbox("3", &spec()));
    assert!(matches!(find().await?, Matches::Several(found) if found.len() == 2));

    let expected = text_map([
        ("io.rustora.managed", "true"),
        ("io.rustora.node", "worker-01"),
        ("io.rustora.namespace", "default"),
        ("io.rustora.workload.name", "web"),
        (
            "io.rustora.workload.uid",
            "0f8fad5b-d9cb-469f-a165-70867728950e",
        ),
    ]);
    for filter in fixture.mock.take_sandbox_filters() {
        assert_eq!(filter.label_selector, expected);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn container_is_found_by_its_identity() -> TestResult {
    let fixture = online(|_| {})?;
    let sandbox_id = SandboxId::new(SANDBOX.repeat(64))?;
    let identity = spec().identity;
    let wanted = ContainerIdentity {
        sandbox_id: &sandbox_id,
        sandbox: &identity,
        name: "proxy",
        attempt: 0,
    };
    let deadline = Instant::now() + std::time::Duration::from_mins(1);
    let find = || async { fixture.client.find_container_by(&wanted, deadline).await };

    fixture.add_container(container("1", "proxy-1"));
    assert_eq!(find().await?, Matches::None);
    fixture.add_container(container("2", "proxy"));
    assert!(matches!(find().await?, Matches::One(found) if found.id.as_str() == "2".repeat(64)));
    fixture.add_container(container("3", "proxy"));
    assert!(matches!(find().await?, Matches::Several(found) if found.len() == 2));

    for filter in fixture.mock.take_container_filters() {
        assert_eq!(filter.pod_sandbox_id, SANDBOX.repeat(64));
        assert_eq!(
            filter.label_selector.get("io.rustora.container.name"),
            Some(&"proxy".to_owned())
        );
        assert_eq!(filter.label_selector.len(), 6);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unfiltered_list_sees_foreign_containers() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.add_ours();
    fixture.add_foreign();
    let sandbox_id = SandboxId::new(SANDBOX.repeat(64))?;
    let deadline = Instant::now() + std::time::Duration::from_mins(1);
    for sandbox in [None, Some(&sandbox_id)] {
        let found = fixture.client.any_containers_by(sandbox, deadline).await?;
        let ours: Vec<_> = found.iter().map(|entry| entry.ours.is_some()).collect();
        assert_eq!(ours, [true, false]);
        assert!(found.iter().all(|e| e.state == ContainerState::Running));
    }
    let filters = fixture.mock.take_container_filters();
    assert!(
        filters
            .iter()
            .all(|filter| filter.label_selector.is_empty())
    );
    Ok(())
}

/// The lookups end with the operation that they are a part of.
#[tokio::test(start_paused = true)]
async fn lookups_keep_the_deadline_of_the_caller() -> TestResult {
    let fixture = online(|_| {})?;
    let identity = spec().identity;
    fixture
        .mock
        .script(RuntimeOperation::ListPodSandbox, [Fault::HANG]);
    let started = Instant::now();
    let limit = std::time::Duration::from_secs(3);
    let result: RuntimeResult<_> = fixture
        .client
        .find_sandbox_by(&identity, started + limit)
        .await;
    assert_eq!(result, Err(RuntimeError::DeadlineExceeded));
    assert!(started.elapsed() < limit * 2, "{:?}", started.elapsed());
    Ok(())
}
