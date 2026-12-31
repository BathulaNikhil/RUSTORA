//! Container create, start, stop and remove, through the client and the mock runtime.
//! Real containerd is covered by `tests/tests/gate2e_containerd.rs`.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use tonic::Status;

use super::{
    Fault, Fixture, RuntimeError, RuntimeOperation, TestResult, category, offline, online,
};
use crate::cri::client::CriClient;
use crate::cri::config::RuntimeConfig;
use crate::cri::ownership::{labels_for_container, labels_for_sandbox};
use crate::cri::proto;
use crate::cri::testing::{LogCapture, MOCK_EPOCH, status};
use crate::error::RuntimeResult;
use crate::runtime::ContainerState;
use crate::secret::SecretString;
use crate::spec::{
    ContainerId, ContainerSpec, ImageId, PodSandboxSpec, SandboxId, SandboxIdentity, SandboxNetwork,
};

use RuntimeOperation::{CreateContainer, RemoveContainer, StartContainer, StopContainer};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

const IMAGE: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CHANGES: [RuntimeOperation; 4] = [
    CreateContainer,
    StartContainer,
    StopContainer,
    RemoveContainer,
];
const GRACE: Duration = Duration::from_secs(3);
const SECRET: &str = "hunter2-environment";

type Built<T> = Result<T, Box<dyn Error>>;

fn sandbox_spec() -> PodSandboxSpec {
    let mut spec = PodSandboxSpec::new(
        SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            attempt: 1,
        },
        7,
        "web-0",
    );
    spec.network = SandboxNetwork::HostNetwork;
    spec
}

fn container_spec() -> RuntimeResult<ContainerSpec> {
    let mut spec = ContainerSpec::new("proxy", 0, ImageId::new(IMAGE)?);
    spec.command = vec!["/bin/proxy".to_owned()];
    spec.args = vec!["--serve".to_owned()];
    spec.env
        .insert("TOKEN_VALUE".to_owned(), SecretString::new(SECRET));
    Ok(spec)
}

fn log_root() -> std::path::PathBuf {
    let n = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
    format!("/tmp/rustora-g2e-wp5-{}-{n}", std::process::id()).into()
}

fn open_with(change: impl FnOnce(&mut RuntimeConfig)) -> RuntimeResult<Fixture> {
    let fixture = online(|config| {
        config.log_root = log_root();
        change(config);
    })?;
    fixture.mock.put_image(proto::Image {
        id: IMAGE.to_owned(),
        repo_tags: vec!["docker.io/library/proxy:1".to_owned()],
        ..proto::Image::default()
    });
    Ok(fixture)
}

fn open() -> RuntimeResult<Fixture> {
    open_with(|_| {})
}

async fn ready(fixture: &Fixture) -> RuntimeResult<SandboxId> {
    fixture.client.run_pod_sandbox(&sandbox_spec()).await
}

async fn create(fixture: &Fixture, sandbox: &SandboxId) -> RuntimeResult<ContainerId> {
    fixture
        .client
        .create_container(sandbox, &sandbox_spec(), &container_spec()?)
        .await
}

/// A mock with one sandbox and one container that suits `operation`.
struct Scene {
    fixture: Fixture,
    sandbox: SandboxId,
    container: ContainerId,
}

impl Scene {
    async fn new(operation: RuntimeOperation) -> Built<Self> {
        Self::with(operation, |_| {}).await
    }

    async fn with(
        operation: RuntimeOperation,
        change: impl FnOnce(&mut RuntimeConfig),
    ) -> Built<Self> {
        let fixture = open_with(change)?;
        let sandbox = ready(&fixture).await?;
        let container = create(&fixture, &sandbox).await?;
        if operation == StopContainer {
            fixture.client.start_container(&container).await?;
        }
        Ok(Self {
            fixture,
            sandbox,
            container,
        })
    }

    fn spawn(&self, operation: RuntimeOperation) -> tokio::task::JoinHandle<RuntimeResult<()>> {
        let client = Arc::clone(&self.fixture.client);
        let (sandbox, container) = (self.sandbox.clone(), self.container.clone());
        tokio::spawn(async move { apply(&client, operation, &sandbox, &container).await })
    }

    async fn apply(&self, operation: RuntimeOperation) -> RuntimeResult<()> {
        apply(
            &self.fixture.client,
            operation,
            &self.sandbox,
            &self.container,
        )
        .await
    }

    fn calls(&self, operation: RuntimeOperation) -> usize {
        self.fixture.mock.calls(operation)
    }

    fn script(&self, operation: RuntimeOperation, fault: Fault) {
        self.fixture.mock.script(operation, [fault]);
    }
}

/// Creates another attempt, or changes `container`.
async fn apply(
    client: &CriClient,
    operation: RuntimeOperation,
    sandbox: &SandboxId,
    container: &ContainerId,
) -> RuntimeResult<()> {
    match operation {
        CreateContainer => {
            let mut spec = container_spec()?;
            spec.attempt = 1;
            client
                .create_container(sandbox, &sandbox_spec(), &spec)
                .await
                .map(drop)
        }
        StartContainer => client.start_container(container).await,
        StopContainer => client.stop_container(container, GRACE).await,
        RemoveContainer => client.remove_container(container).await,
        other => Err(RuntimeError::Internal {
            detail: format!("{other} is not a container change"),
        }),
    }
}

fn at(seconds: u64) -> Option<SystemTime> {
    let epoch = u64::try_from(MOCK_EPOCH).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_nanos(epoch) + Duration::from_secs(seconds))
}

async fn state_of(fixture: &Fixture, id: &ContainerId) -> RuntimeResult<ContainerState> {
    Ok(fixture.client.container_status(id).await?.state)
}

#[tokio::test(start_paused = true)]
async fn create_sends_the_full_configuration() -> TestResult {
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    let id = create(&fixture, &sandbox).await?;
    assert_eq!(fixture.mock.container_ids(), [id.to_string()]);

    let creates = fixture.mock.container_creates();
    let [request] = creates.as_slice() else {
        return Err("expected one create".into());
    };
    assert_eq!(request.pod_sandbox_id, sandbox.as_str());
    let runs = fixture.mock.sandbox_runs();
    let run = runs.first().ok_or("no sandbox was created")?;
    // CRI wants the same sandbox configuration again.
    assert_eq!(request.sandbox_config, run.config);
    let config = request.config.as_ref().ok_or("no configuration")?;
    assert_eq!(config.command, ["/bin/proxy"]);
    assert_eq!(config.args, ["--serve"]);
    assert_eq!(config.log_path, "proxy_0.log");
    assert_eq!(
        config.labels,
        labels_for_container("worker-01", &sandbox_spec(), "proxy")
    );
    let image = config.image.as_ref().ok_or("no image")?;
    assert_eq!(image.image, IMAGE);
    let env = config.envs.first().ok_or("no environment")?;
    assert_eq!(
        (env.key.as_str(), env.value.as_str()),
        ("TOKEN_VALUE", SECRET)
    );
    let security = config
        .linux
        .as_ref()
        .and_then(|linux| linux.security_context.as_ref())
        .ok_or("no security context")?;
    let options = security.namespace_options.as_ref().ok_or("no namespaces")?;
    assert_eq!(options.network, i32::from(proto::NamespaceMode::Node));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn invalid_sandbox_id_or_spec_sends_nothing() -> TestResult {
    for bad in ["", "abc", &"A".repeat(64), &"a".repeat(63)] {
        assert!(SandboxId::new(bad).is_err(), "{bad}");
        assert!(ContainerId::new(bad).is_err(), "{bad}");
    }
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    let mut bad = container_spec()?;
    bad.name = "../escape".to_owned();
    let mut no_program = container_spec()?;
    no_program.command = vec![String::new()];
    let mut bad_env = container_spec()?;
    bad_env.env.insert("A=B".to_owned(), SecretString::new("x"));
    let mut bad_dir = container_spec()?;
    bad_dir.working_dir = Some("relative".to_owned());
    let mut bad_cpu = container_spec()?;
    bad_cpu.resources.cpu_millicores = Some(1);
    for spec in [bad, no_program, bad_env, bad_dir, bad_cpu] {
        let result = fixture
            .client
            .create_container(&sandbox, &sandbox_spec(), &spec)
            .await;
        assert_eq!(category(&result.map(drop)), "invalid_spec");
    }
    let mut bad_sandbox = sandbox_spec();
    bad_sandbox.identity.uid = "not-a-uuid".to_owned();
    let result = fixture
        .client
        .create_container(&sandbox, &bad_sandbox, &container_spec()?)
        .await;
    assert_eq!(category(&result.map(drop)), "invalid_spec");
    assert_eq!(fixture.mock.calls(RuntimeOperation::PodSandboxStatus), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn missing_or_foreign_sandbox_is_refused() -> TestResult {
    let fixture = open()?;
    let missing = SandboxId::new("f".repeat(64))?;
    let result = create(&fixture, &missing).await.map(drop);
    assert_eq!(category(&result), "not_found", "{result:?}");

    let foreign = "e".repeat(64);
    fixture.mock.add_sandbox(
        &foreign,
        proto::PodSandbox {
            id: foreign.clone(),
            metadata: Some(proto::PodSandboxMetadata {
                name: "web".to_owned(),
                uid: sandbox_spec().identity.uid,
                namespace: "default".to_owned(),
                attempt: 1,
            }),
            labels: labels_for_sandbox("worker-02", &sandbox_spec()),
            ..proto::PodSandbox::default()
        },
    );
    let result = create(&fixture, &SandboxId::new(foreign)?).await.map(drop);
    assert_eq!(category(&result), "not_managed", "{result:?}");
    assert_eq!(fixture.mock.calls(CreateContainer), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unconfirmed_image_is_refused() -> TestResult {
    assert!(ImageId::new("proxy:latest").is_err());
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    let mut spec = container_spec()?;
    spec.image = ImageId::new(format!("sha256:{}", "b".repeat(64)))?;
    let result = fixture
        .client
        .create_container(&sandbox, &sandbox_spec(), &spec)
        .await
        .map(drop);
    assert_eq!(category(&result), "image_not_found", "{result:?}");

    // The runtime answers with another image than the one asked for.
    fixture.mock.script_status(Some(proto::Image {
        id: spec.image.to_string(),
        ..proto::Image::default()
    }));
    let result = create(&fixture, &sandbox).await;
    assert!(result.is_err(), "{result:?}");
    assert_eq!(fixture.mock.calls(CreateContainer), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn sandbox_must_be_ready_and_match() -> TestResult {
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    let refuse = async |spec: PodSandboxSpec| {
        let result = fixture
            .client
            .create_container(&sandbox, &spec, &container_spec()?)
            .await;
        RuntimeResult::Ok(category(&result.map(drop)))
    };

    let mut other_attempt = sandbox_spec();
    other_attempt.identity.attempt = 9;
    let mut other_generation = sandbox_spec();
    other_generation.generation = 8;
    let mut other_network = sandbox_spec();
    other_network.network = SandboxNetwork::PodNetwork {
        hostname: "web-0".to_owned(),
    };
    let mut other_handler = sandbox_spec();
    other_handler.runtime_handler = Some("runc".to_owned());
    for spec in [
        other_attempt,
        other_generation,
        other_network,
        other_handler,
    ] {
        assert_eq!(refuse(spec).await?, "failed_precondition");
    }

    fixture.mock.set_sandbox_handler(sandbox.as_str(), "runc");
    assert_eq!(refuse(sandbox_spec()).await?, "failed_precondition");
    fixture.mock.set_sandbox_handler(sandbox.as_str(), "");
    fixture
        .mock
        .set_sandbox_network(sandbox.as_str(), i32::from(proto::NamespaceMode::Container));
    assert_eq!(refuse(sandbox_spec()).await?, "failed_precondition");
    fixture
        .mock
        .set_sandbox_network(sandbox.as_str(), i32::from(proto::NamespaceMode::Node));

    fixture.client.stop_pod_sandbox(&sandbox).await?;
    assert_eq!(refuse(sandbox_spec()).await?, "failed_precondition");
    assert_eq!(fixture.mock.calls(CreateContainer), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn named_runtime_handler_and_pod_network_are_kept() -> TestResult {
    let fixture = open()?;
    fixture.mock.set_status(proto::StatusResponse {
        runtime_handlers: vec![proto::RuntimeHandler {
            name: "runc".to_owned(),
            features: None,
        }],
        ..status(&[("RuntimeReady", true), ("NetworkReady", true)])
    });
    let mut spec = sandbox_spec();
    spec.runtime_handler = Some("runc".to_owned());
    spec.network = SandboxNetwork::PodNetwork {
        hostname: "web-0".to_owned(),
    };
    let sandbox = fixture.client.run_pod_sandbox(&spec).await?;
    fixture
        .client
        .create_container(&sandbox, &spec, &container_spec()?)
        .await?;
    let options = fixture
        .mock
        .container_creates()
        .pop()
        .and_then(|request| request.config?.linux?.security_context?.namespace_options)
        .ok_or("no namespaces")?;
    assert_eq!(options.network, i32::from(proto::NamespaceMode::Pod));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn runtime_that_is_not_ready_creates_nothing() -> TestResult {
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    fixture
        .mock
        .set_status(status(&[("RuntimeReady", false), ("NetworkReady", true)]));
    let result = create(&fixture, &sandbox).await.map(drop);
    assert_eq!(category(&result), "runtime_not_ready", "{result:?}");
    assert_eq!(fixture.mock.calls(CreateContainer), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn duplicate_create_returns_the_existing_id() -> TestResult {
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    let id = create(&fixture, &sandbox).await?;
    match create(&fixture, &sandbox).await {
        Err(RuntimeError::AlreadyExists { existing_id, .. }) => {
            assert_eq!(existing_id.as_deref(), Some(id.as_str()));
        }
        other => return Err(format!("expected AlreadyExists, got {other:?}").into()),
    }
    assert_eq!(fixture.mock.calls(CreateContainer), 1);

    let mut next = container_spec()?;
    next.attempt = 1;
    let second = fixture
        .client
        .create_container(&sandbox, &sandbox_spec(), &next)
        .await?;
    assert_ne!(second, id);

    // The runtime reserves the name too.
    fixture.mock.script(
        CreateContainer,
        [Fault::Fail(Status::already_exists("reserved"))],
    );
    next.attempt = 2;
    let result = fixture
        .client
        .create_container(&sandbox, &sandbox_spec(), &next)
        .await
        .map(drop);
    assert_eq!(category(&result), "already_exists");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn container_lifecycle_on_the_mock() -> TestResult {
    let fixture = open()?;
    let client = &fixture.client;
    let sandbox = ready(&fixture).await?;
    let id = create(&fixture, &sandbox).await?;

    let created = client.container_status(&id).await?;
    assert_eq!(created.id, id);
    assert_eq!(created.state, ContainerState::Created);
    assert_eq!((created.name.as_str(), created.attempt), ("proxy", 0));
    assert_eq!(created.workload.uid, sandbox_spec().identity.uid);
    assert_eq!(created.generation, 7);
    assert_eq!(created.created_at, at(0));
    assert_eq!((created.started_at, created.finished_at), (None, None));
    assert_eq!(created.exit_code, None);
    assert_eq!(created.image_ref, IMAGE);
    assert_eq!(created.image_id, Some(ImageId::new(IMAGE)?));

    client.start_container(&id).await?;
    let running = client.container_status(&id).await?;
    assert_eq!(running.state, ContainerState::Running);
    assert_eq!(running.started_at, at(1));
    assert_eq!(
        category(&client.start_container(&id).await),
        "failed_precondition"
    );
    assert_eq!(fixture.mock.calls(StartContainer), 1);

    client.stop_container(&id, GRACE).await?;
    let stopped = client.container_status(&id).await?;
    assert_eq!(stopped.state, ContainerState::Exited);
    assert_eq!(stopped.finished_at, at(2));
    assert_eq!(stopped.exit_code, Some(143));
    client.stop_container(&id, GRACE).await?;
    assert_eq!(client.container_status(&id).await?, stopped);
    assert_eq!(fixture.mock.stop_timeouts(), [3, 3]);

    client.remove_container(&id).await?;
    assert!(!fixture.mock.has_container(id.as_str()));
    let gone = client.container_status(&id).await.map(drop);
    assert_eq!(category(&gone), "not_found");
    client.remove_container(&id).await?;
    assert_eq!(fixture.mock.calls(RemoveContainer), 1);
    client.stop_pod_sandbox(&sandbox).await?;
    client.remove_pod_sandbox(&sandbox).await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn list_is_filtered_by_sandbox_and_owner() -> TestResult {
    let fixture = open()?;
    let client = &fixture.client;
    let first = ready(&fixture).await?;
    let mut other_spec = sandbox_spec();
    other_spec.identity.name = "other".to_owned();
    other_spec.identity.uid = "1f8fad5b-d9cb-469f-a165-70867728950e".to_owned();
    let second = client.run_pod_sandbox(&other_spec).await?;
    let one = create(&fixture, &first).await?;
    let two = client
        .create_container(&second, &other_spec, &container_spec()?)
        .await?;
    let foreign = "e".repeat(64);
    fixture.mock.add_container(
        &foreign,
        proto::Container {
            id: foreign.clone(),
            pod_sandbox_id: first.to_string(),
            ..proto::Container::default()
        },
    );
    fixture.mock.take_container_filters();

    let listed = client.list_containers(Some(&first)).await?;
    let [entry] = listed.as_slice() else {
        return Err(format!("expected one container: {listed:?}").into());
    };
    assert_eq!((&entry.id, &entry.sandbox_id), (&one, &first));
    assert_eq!(entry.image_id, Some(ImageId::new(IMAGE)?));
    let filters = fixture.mock.take_container_filters();
    let filter = filters.first().ok_or("no filter")?;
    assert_eq!(filter.pod_sandbox_id, first.as_str());
    assert_eq!(
        filter
            .label_selector
            .get("io.rustora.node")
            .map(String::as_str),
        Some("worker-01")
    );

    // Even a runtime that ignores the filter does not widen the result.
    fixture.mock.ignore_filters();
    assert_eq!(client.list_containers(Some(&first)).await?, listed);
    let all: Vec<_> = client
        .list_containers(None)
        .await?
        .into_iter()
        .map(|entry| (entry.id, entry.sandbox_id))
        .collect();
    assert_eq!(all, [(one, first), (two, second)]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn exited_container_is_never_started_again() -> TestResult {
    let scene = Scene::new(StartContainer).await?;
    for number in [1, 3, 99, 2] {
        scene
            .fixture
            .mock
            .change_container(scene.container.as_str(), |c| c.state = number);
        let result = scene.apply(StartContainer).await;
        assert_eq!(category(&result), "failed_precondition", "{number}");
    }
    assert_eq!(scene.calls(StartContainer), 0);
    scene.apply(RemoveContainer).await?;
    let gone = scene.apply(StartContainer).await;
    assert_eq!(category(&gone), "not_found");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn remove_refused_while_running() -> TestResult {
    let scene = Scene::new(StopContainer).await?;
    for number in [1, 3] {
        scene
            .fixture
            .mock
            .change_container(scene.container.as_str(), |c| c.state = number);
        let result = scene.apply(RemoveContainer).await;
        assert_eq!(category(&result), "failed_precondition", "{number}");
    }
    assert_eq!(scene.calls(RemoveContainer), 0);
    assert!(scene.fixture.mock.has_container(scene.container.as_str()));
    scene.apply(StopContainer).await?;
    scene.apply(RemoveContainer).await?;

    // A container that never ran may be removed.
    let unused = Scene::new(RemoveContainer).await?;
    unused.apply(RemoveContainer).await?;
    assert_eq!(unused.fixture.mock.container_ids(), Vec::<String>::new());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn absent_container_stop_and_remove_succeed() -> TestResult {
    for operation in [StopContainer, RemoveContainer] {
        let scene = Scene::new(operation).await?;
        // Gone between the check and the change.
        scene.script(operation, Fault::Fail(Status::not_found("gone")));
        assert_eq!(scene.apply(operation).await, Ok(()));

        let absent = ContainerId::new("f".repeat(64))?;
        let client = &scene.fixture.client;
        apply(client, operation, &scene.sandbox, &absent).await?;
        assert_eq!(scene.calls(operation), 1);
    }
    let scene = Scene::new(StartContainer).await?;
    scene.script(StartContainer, Fault::Fail(Status::not_found("gone")));
    assert_eq!(category(&scene.apply(StartContainer).await), "not_found");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unmanaged_container_is_never_touched() -> TestResult {
    for labels in [
        [("app".to_owned(), "other".to_owned())].into(),
        labels_for_container("worker-02", &sandbox_spec(), "proxy"),
    ] {
        let scene = Scene::new(StartContainer).await?;
        scene
            .fixture
            .mock
            .change_container(scene.container.as_str(), |c| c.labels = labels);
        for operation in [StartContainer, StopContainer, RemoveContainer] {
            let result = scene.apply(operation).await;
            assert_eq!(category(&result), "not_managed", "{operation}");
            assert_eq!(scene.calls(operation), 0);
        }
        assert!(scene.fixture.mock.has_container(scene.container.as_str()));
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn grace_above_maximum_is_rejected() -> TestResult {
    let scene = Scene::new(StopContainer).await?;
    let client = &scene.fixture.client;
    for grace in [Duration::from_mins(3), Duration::from_millis(500)] {
        let result = client.stop_container(&scene.container, grace).await;
        assert_eq!(category(&result), "invalid_spec");
    }
    assert_eq!(scene.calls(StopContainer), 0);
    client
        .stop_container(&scene.container, Duration::ZERO)
        .await?;
    assert_eq!(scene.fixture.mock.stop_timeouts(), [0]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stop_deadline_is_grace_plus_operation_timeout() -> TestResult {
    let scene = Scene::new(StopContainer).await?;
    scene.script(StopContainer, Fault::HANG);
    let started = Instant::now();
    let result = scene.apply(StopContainer).await;
    assert_eq!(
        result,
        Err(RuntimeError::OutcomeUnknown {
            operation: StopContainer,
            subject: scene.container.to_string(),
        })
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(33) && elapsed < Duration::from_millis(33_100),
        "{elapsed:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn create_is_sent_exactly_once() -> TestResult {
    for code in [Status::invalid_argument("bad"), Status::internal("broken")] {
        let fixture = open()?;
        let sandbox = ready(&fixture).await?;
        fixture.mock.fail_create_after_commit(code, 0);
        let result = create(&fixture, &sandbox).await.map(drop);
        assert!(
            matches!(category(&result), "invalid_spec" | "internal"),
            "{result:?}"
        );
        assert_eq!(fixture.mock.calls(CreateContainer), 1);
        // The adapter leaves what remains to the caller.
        assert_eq!(fixture.mock.container_ids().len(), 1);
        assert_eq!(fixture.mock.calls(RemoveContainer), 0);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn commit_then_disconnect_is_outcome_unknown() -> TestResult {
    for operation in CHANGES {
        for fault in [Fault::CommitThenDrop, Fault::unavailable()] {
            let scene = Scene::new(operation).await?;
            let before = scene.calls(operation);
            scene.script(operation, fault);
            let result = scene.apply(operation).await;
            match result {
                Err(RuntimeError::OutcomeUnknown {
                    operation: named,
                    subject,
                }) => {
                    assert_eq!(named, operation);
                    assert_ne!(subject, "");
                }
                other => return Err(format!("{operation}: {other:?}").into()),
            }
            assert_eq!(scene.calls(operation) - before, 1, "{operation}");
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn timeout_after_send_is_outcome_unknown() -> TestResult {
    for operation in CHANGES {
        let scene = Scene::new(operation).await?;
        let before = scene.calls(operation);
        scene.script(operation, Fault::HANG);
        let started = Instant::now();
        let result = scene.apply(operation).await;
        assert_eq!(category(&result), "outcome_unknown", "{operation}");
        let limit = Duration::from_secs(30)
            + if operation == StopContainer {
                GRACE
            } else {
                Duration::ZERO
            };
        assert!(started.elapsed() >= limit && started.elapsed() < limit + Duration::from_secs(1));
        assert_eq!(scene.calls(operation) - before, 1, "{operation}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn timeout_before_send_is_deadline_exceeded() -> TestResult {
    for operation in CHANGES {
        let scene = Scene::new(operation).await?;
        let before = scene.calls(operation);
        let read = if operation == CreateContainer {
            RuntimeOperation::PodSandboxStatus
        } else {
            RuntimeOperation::ContainerStatus
        };
        scene.script(read, Fault::HANG);
        assert_eq!(
            scene.apply(operation).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(scene.calls(operation), before, "{operation}");
        // The container is free again.
        scene.apply(operation).await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn connect_failure_is_not_outcome_unknown() -> TestResult {
    let fixture = offline(|config| config.log_root = log_root())?;
    let sandbox = SandboxId::new("a".repeat(64))?;
    let container = ContainerId::new("b".repeat(64))?;
    for operation in CHANGES {
        let result = apply(&fixture.client, operation, &sandbox, &container).await;
        assert_eq!(category(&result), "runtime_unavailable", "{operation}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn runtime_that_goes_away_is_unavailable() -> TestResult {
    for operation in CHANGES {
        let scene = Scene::new(operation).await?;
        let before = scene.calls(operation);
        scene.fixture.network.stop_server();
        let result = scene.apply(operation).await;
        assert_eq!(category(&result), "runtime_unavailable", "{operation}");
        assert_eq!(scene.calls(operation), before);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn dropped_call_frees_the_container() -> TestResult {
    for operation in CHANGES {
        let scene = Scene::new(operation).await?;
        scene.script(operation, Fault::HANG);
        let cancelled = tokio::time::timeout(Duration::from_secs(1), scene.apply(operation)).await;
        assert!(cancelled.is_err(), "{operation}");
        assert_ne!(
            category(&scene.apply(operation).await),
            "failed_precondition"
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn shutdown_ends_changes_and_keeps_containers() -> TestResult {
    for operation in CHANGES {
        let scene = Scene::new(operation).await?;
        let before = scene.calls(operation);
        scene.script(operation, Fault::HANG);
        let call = scene.spawn(operation);
        scene.fixture.received(operation, before + 1).await?;
        let started = Instant::now();
        scene.fixture.client.shutdown();
        assert_eq!(category(&call.await?), "outcome_unknown", "{operation}");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(scene.apply(operation).await, Err(RuntimeError::Cancelled));
        assert!(scene.fixture.mock.has_container(scene.container.as_str()));
        assert_eq!(
            scene.fixture.mock.calls(RuntimeOperation::StopPodSandbox),
            0
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn concurrent_container_create_is_refused() -> TestResult {
    let scene = Scene::new(CreateContainer).await?;
    scene.script(CreateContainer, Fault::Delay(Duration::from_secs(2)));
    let first = scene.spawn(CreateContainer);
    scene.fixture.received(CreateContainer, 2).await?;
    let second = scene.apply(CreateContainer).await;
    assert_eq!(category(&second), "failed_precondition");
    first.await??;
    assert_eq!(scene.calls(CreateContainer), 2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn concurrent_lookup_cannot_create_twice() -> TestResult {
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    fixture.mock.script(
        RuntimeOperation::ListContainers,
        [Fault::Delay(Duration::from_secs(2))],
    );
    let client = Arc::clone(&fixture.client);
    let target = sandbox.clone();
    let first = tokio::spawn(async move {
        client
            .create_container(&target, &sandbox_spec(), &container_spec()?)
            .await
    });
    fixture
        .received(RuntimeOperation::ListContainers, 1)
        .await?;
    let second = create(&fixture, &sandbox).await.map(drop);
    assert_eq!(category(&second), "failed_precondition");
    first.await??;
    assert_eq!(fixture.mock.calls(CreateContainer), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn changes_of_one_container_do_not_overlap() -> TestResult {
    let scene = Scene::new(StartContainer).await?;
    scene.script(StartContainer, Fault::Delay(Duration::from_secs(2)));
    let start = scene.spawn(StartContainer);
    scene.fixture.received(StartContainer, 1).await?;
    let removal = scene.apply(RemoveContainer).await;
    assert_eq!(category(&removal), "failed_precondition");
    assert_eq!(scene.calls(RemoveContainer), 0);
    start.await??;
    assert_eq!(
        state_of(&scene.fixture, &scene.container).await?,
        ContainerState::Running
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn changes_respect_the_concurrency_limit() -> TestResult {
    let scene = Scene::with(StartContainer, |config| {
        config.max_concurrent_operations = 1;
    })
    .await?;
    scene.script(RuntimeOperation::ListImages, Fault::HANG);
    let holder = scene.fixture.spawn(RuntimeOperation::ListImages);
    scene
        .fixture
        .received(RuntimeOperation::ListImages, 1)
        .await?;
    let result = scene.apply(StartContainer).await;
    assert_eq!(category(&result), "resource_exhausted");
    assert_eq!(scene.calls(StartContainer), 0);
    holder.abort();
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn malformed_runtime_replies_are_errors() -> TestResult {
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    for reply in ["", "short", &"A".repeat(64)] {
        fixture.mock.reply_create_with(reply);
        let result = create(&fixture, &sandbox).await.map(drop);
        assert_eq!(category(&result), "outcome_unknown", "{reply}");
    }

    for operation in [StartContainer, StopContainer, RemoveContainer] {
        let scene = Scene::new(operation).await?;
        let other = proto::ContainerStatus {
            id: "d".repeat(64),
            ..proto::ContainerStatus::default()
        };
        for status in [None, Some(other)] {
            scene.fixture.mock.script_container_status(status);
            assert_eq!(category(&scene.apply(operation).await), "internal");
        }
        assert_eq!(scene.calls(operation), 0, "{operation}");
    }

    let scene = Scene::new(CreateContainer).await?;
    scene
        .fixture
        .mock
        .change_container(scene.container.as_str(), |c| {
            c.id = "short".to_owned();
        });
    let result = create(&scene.fixture, &scene.sandbox).await.map(drop);
    assert_eq!(category(&result), "internal", "{result:?}");
    assert_eq!(scene.calls(CreateContainer), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn runtime_errors_are_mapped() -> TestResult {
    let cases = [
        (Status::invalid_argument("bad"), "invalid_spec"),
        (Status::failed_precondition("state"), "failed_precondition"),
        (Status::permission_denied("no"), "permission_denied"),
        (Status::resource_exhausted("disk"), "resource_exhausted"),
        (Status::unimplemented("no"), "unsupported_runtime"),
        (Status::unknown("odd"), "internal"),
        (Status::deadline_exceeded("late"), "outcome_unknown"),
        (Status::cancelled("gone"), "outcome_unknown"),
    ];
    for operation in CHANGES {
        let scene = Scene::new(operation).await?;
        for (status, expected) in &cases {
            scene.script(operation, Fault::Fail(status.clone()));
            let result = scene.apply(operation).await;
            assert_eq!(category(&result), *expected, "{operation}");
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn environment_stays_out_of_errors_and_logs() -> TestResult {
    let fixture = open()?;
    let sandbox = ready(&fixture).await?;
    crate::cri::testing::keep_tracing_enabled();
    let logs = LogCapture::default();
    let _guard = tracing::subscriber::set_default(logs.clone());
    fixture.mock.script(
        CreateContainer,
        [Fault::Fail(Status::invalid_argument(format!(
            "bad env {SECRET}"
        )))],
    );
    let error = create(&fixture, &sandbox).await.err().ok_or("created")?;
    assert!(!format!("{error} {error:?}").contains(SECRET), "{error:?}");

    create(&fixture, &sandbox).await?;
    let events = logs.take();
    let text = format!("{events:?}");
    assert!(
        !text.contains(SECRET) && !text.contains("/bin/proxy"),
        "{text}"
    );
    assert!(
        events
            .iter()
            .any(|event| event.field("missing") == Some("cpu,memory")),
        "{text}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn every_change_is_audited() -> TestResult {
    let fixture = open()?;
    let client = &fixture.client;
    let sandbox = ready(&fixture).await?;
    let logs = LogCapture::default();
    let _guard = tracing::subscriber::set_default(logs.clone());
    let id = create(&fixture, &sandbox).await?;
    client.start_container(&id).await?;
    let _refused = client.remove_container(&id).await;
    client.stop_container(&id, GRACE).await?;
    client.remove_container(&id).await?;
    let events: Vec<_> = logs
        .take()
        .into_iter()
        .filter(|event| event.target == "rustora::cri::audit")
        .collect();
    let operations: Vec<_> = events
        .iter()
        .filter_map(|event| event.field("operation"))
        .collect();
    assert_eq!(
        operations,
        [
            "create_container",
            "create_container",
            "start_container",
            "start_container",
            "remove_container",
            "remove_container",
            "stop_container",
            "stop_container",
            "remove_container",
            "remove_container",
        ]
    );
    for event in events.iter().skip(1) {
        assert_eq!(event.field("container_id"), Some(id.as_str()));
        assert_eq!(event.field("container_name"), Some("proxy"));
        assert_eq!(event.field("image_id"), Some(IMAGE));
        assert_eq!(event.field("namespace"), Some("default"));
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn log_path_must_be_a_plain_file() -> TestResult {
    let root = log_root();
    let fixture = open_with(|config| config.log_root.clone_from(&root))?;
    let sandbox = ready(&fixture).await?;
    let dir = root.join(&sandbox_spec().identity.uid).join("1");
    let path = dir.join("proxy_0.log");
    std::fs::create_dir(&path)?;
    let result = create(&fixture, &sandbox).await.map(drop);
    assert_eq!(category(&result), "failed_precondition", "{result:?}");
    assert_eq!(fixture.mock.calls(CreateContainer), 0);
    let mut next = container_spec()?;
    next.attempt = 1;
    std::fs::write(dir.join("proxy_1.log"), "")?;
    fixture
        .client
        .create_container(&sandbox, &sandbox_spec(), &next)
        .await?;
    Ok(())
}
