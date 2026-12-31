//! Runs the real client against the mock runtime over an in-memory connection.

mod connection;
mod container;
mod details;
mod discovery;
mod images;
mod inspect;
mod sandbox;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use tonic::Status;

use super::client::CriClient;
use super::config::RuntimeConfig;
use super::connection::MAX_REQUEST_BYTES;
use super::operation::RuntimeOperation;
use super::ownership::labels_for_container;
use super::proto;
use super::testing::{Fault, MockCri, MockNetwork};
use super::transport::CriTransport;
use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::{ImageRemovalAuthorization, ImageSpec, RegistryAuth, RuntimeState};
use crate::secret::SecretString;
use crate::spec::tests::{largest_container, largest_sandbox};
use crate::spec::{ContainerId, SandboxId};

type TestResult = Result<(), Box<dyn Error>>;

const IMAGE: &str = "busybox:1.36";
/// The digits of the IDs that [`call`] asks for.
const SANDBOX: &str = "a";
const CONTAINER: &str = "c";
const MIB: usize = 1024 * 1024;
/// ID of the image that a removal call removes.
const REMOVABLE_ID: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

struct Fixture {
    network: MockNetwork,
    mock: MockCri,
    client: Arc<CriClient>,
}

/// A client without a server.
fn offline(change: impl FnOnce(&mut RuntimeConfig)) -> RuntimeResult<Fixture> {
    let network = MockNetwork::default();
    let mock = MockCri::new(&network);
    let mut config = RuntimeConfig::for_node("worker-01");
    change(&mut config);
    let client = CriClient::with_transport(config, CriTransport::InMemory(network.clone()))?;
    Ok(Fixture {
        network,
        mock,
        client: Arc::new(client),
    })
}

/// A client with a server that has both services.
fn online(change: impl FnOnce(&mut RuntimeConfig)) -> RuntimeResult<Fixture> {
    let fixture = offline(change)?;
    fixture.network.serve(&fixture.mock, true, true);
    Ok(fixture)
}

impl Fixture {
    /// Calls the client method for an operation and forgets the reply.
    async fn call(&self, operation: RuntimeOperation) -> RuntimeResult<()> {
        self.prepare(operation);
        call(&self.client, operation).await
    }

    fn spawn(&self, operation: RuntimeOperation) -> tokio::task::JoinHandle<RuntimeResult<()>> {
        self.prepare(operation);
        let client = Arc::clone(&self.client);
        tokio::spawn(async move { call(&client, operation).await })
    }

    /// A removal reaches the runtime only if the image is there, so every removal call gets
    /// an image with only the tag `IMAGE` and the ID `REMOVABLE_ID`.
    fn prepare(&self, operation: RuntimeOperation) {
        if operation == RuntimeOperation::RemoveImage && !self.mock.has_image(IMAGE) {
            self.mock.add_image(IMAGE, REMOVABLE_ID.to_owned());
        }
    }

    /// Waits until the runtime has received this many requests.
    async fn received(&self, operation: RuntimeOperation, count: usize) -> TestResult {
        tokio::time::timeout(Duration::from_mins(1), async {
            while self.mock.calls(operation) < count {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .map_err(|_| format!("{operation} did not arrive {count} times").into())
    }
}

async fn call(client: &CriClient, operation: RuntimeOperation) -> RuntimeResult<()> {
    let image = ImageSpec::new(IMAGE);
    match operation {
        RuntimeOperation::Version => client.version().await.map(drop),
        RuntimeOperation::Status => client.runtime_status().await.map(drop),
        RuntimeOperation::ListImages => client.list_images().await.map(drop),
        RuntimeOperation::ImageStatus => client.inspect_image(&image).await.map(drop),
        RuntimeOperation::PullImage => client.pull_image(&image).await.map(drop),
        RuntimeOperation::RemoveImage => {
            let id = crate::spec::ImageId::new(REMOVABLE_ID)?;
            let authorization = ImageRemovalAuthorization::new(id, "test", "cleanup")?;
            client.remove_image(&image, authorization).await
        }
        RuntimeOperation::ImageFsInfo => client.image_fs_info().await.map(drop),
        RuntimeOperation::PodSandboxStatus => {
            let id = SandboxId::new(SANDBOX.repeat(64))?;
            client.pod_sandbox_status(&id).await.map(drop)
        }
        RuntimeOperation::ListPodSandbox => client.list_pod_sandboxes().await.map(drop),
        RuntimeOperation::ContainerStatus => {
            let id = ContainerId::new(CONTAINER.repeat(64))?;
            client.container_status(&id).await.map(drop)
        }
        RuntimeOperation::ListContainers => client.list_containers(None).await.map(drop),
        other => Err(RuntimeError::Internal {
            detail: format!("the test cannot call {other}"),
        }),
    }
}

/// The parts of a probe that the connection tests look at.
#[derive(Debug, PartialEq, Eq)]
struct Readiness {
    connected: bool,
    runtime_ready: bool,
    detail: &'static str,
}

impl CriClient {
    async fn readiness(&self) -> RuntimeResult<Readiness> {
        let probe = self.probe().await?;
        let (connected, detail) = match probe.state {
            RuntimeState::Unavailable { category } | RuntimeState::Unsupported { category } => {
                (false, category)
            }
            RuntimeState::Pending => (false, "pending"),
            RuntimeState::Degraded { .. } | RuntimeState::Ready => (true, "connected"),
        };
        Ok(Readiness {
            connected,
            runtime_ready: probe.runtime_ready,
            detail,
        })
    }
}

/// Every operation that the client offers.
const OFFERED: [RuntimeOperation; 11] = [
    RuntimeOperation::Version,
    RuntimeOperation::Status,
    RuntimeOperation::ListImages,
    RuntimeOperation::ImageStatus,
    RuntimeOperation::PullImage,
    RuntimeOperation::RemoveImage,
    RuntimeOperation::ImageFsInfo,
    RuntimeOperation::PodSandboxStatus,
    RuntimeOperation::ListPodSandbox,
    RuntimeOperation::ContainerStatus,
    RuntimeOperation::ListContainers,
];

fn unknown_removal() -> RuntimeError {
    RuntimeError::OutcomeUnknown {
        operation: RuntimeOperation::RemoveImage,
        subject: REMOVABLE_ID.to_owned(),
    }
}

fn category(result: &RuntimeResult<()>) -> &'static str {
    result
        .as_ref()
        .map_or_else(RuntimeError::category, |()| "ok")
}

#[tokio::test(start_paused = true)]
async fn version_status_and_image_round_trip() -> TestResult {
    let fixture = online(|_| {})?;
    let client = &fixture.client;

    assert_eq!(client.version().await?.runtime_name, "containerd");
    assert!(client.runtime_status().await?.runtime_ready);
    assert_eq!(client.probe().await?.state, RuntimeState::Ready);
    assert!(client.capabilities().await?.status.network_ready);
    assert_eq!(client.image_fs_info().await?, Vec::new());

    let image = ImageSpec::new(IMAGE);
    let pulled = client.pull_image(&image).await?;
    assert_eq!(client.inspect_image(&image).await?.size_bytes, 42);
    assert_eq!(client.list_images().await?.len(), 1);
    // The mock gives the image only the one tag, so no other name is lost.
    let authorization = ImageRemovalAuthorization::new(pulled.id, "test", "round trip")?;
    client.remove_image(&image, authorization).await?;
    assert_eq!(
        client.inspect_image(&image).await,
        Err(RuntimeError::ImageNotFound {
            image: IMAGE.to_owned()
        })
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn pull_failures_are_mapped() -> TestResult {
    let fixture = online(|_| {})?;
    for (status, category_name, calls) in [
        (
            Status::unauthenticated("pull access denied"),
            "authentication_failed",
            1,
        ),
        (
            Status::unknown("pull access denied"),
            "image_pull_failed",
            1,
        ),
    ] {
        let before = fixture.mock.calls(RuntimeOperation::PullImage);
        fixture
            .mock
            .script(RuntimeOperation::PullImage, [Fault::Fail(status)]);
        let result = fixture.call(RuntimeOperation::PullImage).await;
        assert_eq!(category(&result), category_name);
        let after = fixture.mock.calls(RuntimeOperation::PullImage);
        assert_eq!(after - before, calls, "{category_name}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn reply_above_4_mib_is_accepted() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.mock.add_image(IMAGE, "x".repeat(5 * MIB));
    let images = fixture.client.list_images().await?;
    assert_eq!(images.first().map(|image| image.id.len()), Some(5 * MIB));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn reply_above_16_mib_is_resource_exhausted() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.mock.add_image(IMAGE, "x".repeat(17 * MIB));
    let result = fixture.call(RuntimeOperation::ListImages).await;
    assert_eq!(category(&result), "resource_exhausted");
    assert_eq!(fixture.mock.calls(RuntimeOperation::ListImages), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn request_above_4_mib_is_not_sent() -> TestResult {
    let fixture = online(|_| {})?;
    let image = ImageSpec {
        auth: Some(RegistryAuth {
            password: Some(SecretString::new("x".repeat(5 * MIB))),
            server_address: Some("docker.io".to_owned()),
            ..RegistryAuth::default()
        }),
        ..ImageSpec::new(IMAGE)
    };
    let result = fixture.client.pull_image(&image).await.map(drop);
    assert_eq!(category(&result), "resource_exhausted");
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 0);
    Ok(())
}

/// The bounds of `spec.rs` keep every valid container far below the request limit.
#[test]
fn largest_valid_container_fits_in_one_request() -> TestResult {
    let sandbox = largest_sandbox();
    sandbox.validate()?;
    let spec = largest_container()?;
    spec.validate()?;

    let identity = &sandbox.identity;
    let labels = labels_for_container(&"n".repeat(253), &sandbox, &spec.name);
    let dns = sandbox.dns.ok_or("the largest sandbox has DNS settings")?;
    let request = proto::CreateContainerRequest {
        pod_sandbox_id: "a".repeat(64),
        config: Some(proto::ContainerConfig {
            metadata: Some(proto::ContainerMetadata {
                name: spec.name,
                attempt: spec.attempt,
            }),
            image: Some(proto::ImageSpec {
                image: spec.image.to_string(),
                ..proto::ImageSpec::default()
            }),
            command: spec.command,
            args: spec.args,
            working_dir: spec.working_dir.unwrap_or_default(),
            envs: spec
                .env
                .into_iter()
                .map(|(key, value)| proto::KeyValue {
                    key,
                    value: value.expose_secret().to_owned(),
                })
                .collect(),
            labels: labels.clone(),
            log_path: "l".repeat(255),
            ..proto::ContainerConfig::default()
        }),
        sandbox_config: Some(proto::PodSandboxConfig {
            metadata: Some(proto::PodSandboxMetadata {
                name: identity.name.clone(),
                uid: identity.uid.clone(),
                namespace: identity.namespace.clone(),
                attempt: identity.attempt,
            }),
            hostname: "h".repeat(63),
            log_directory: "l".repeat(4096),
            dns_config: Some(proto::DnsConfig {
                servers: dns.servers.iter().map(ToString::to_string).collect(),
                searches: dns.searches,
                options: dns.options,
            }),
            labels,
            ..proto::PodSandboxConfig::default()
        }),
    };
    let size = request.encoded_len();
    let process = (2048 - 192) * 1024;
    // The security context, which is missing here, is a fixed list of less than 2 KiB.
    assert!(size > process && size < process + 30 * 1024, "{size}");
    assert!(size < MAX_REQUEST_BYTES / 2, "{size}");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn malformed_bytes_are_an_error() -> TestResult {
    let undecodable = offline(|_| {})?;
    undecodable.network.serve_raw_images(&[0xff, 0xff, 0xff]);
    let result = undecodable.call(RuntimeOperation::ListImages).await;
    assert_eq!(category(&result), "internal");
    // The runtime did answer, but nobody can tell what. The removal stops at its first read
    // and sends nothing.
    let result = undecodable.call(RuntimeOperation::RemoveImage).await;
    assert_eq!(category(&result), "internal", "{result:?}");
    assert_eq!(undecodable.mock.calls(RuntimeOperation::RemoveImage), 0);

    let garbage = offline(|_| {})?;
    garbage.network.serve_garbage();
    let result = garbage.call(RuntimeOperation::ListImages).await;
    assert_eq!(category(&result), "runtime_unavailable");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn runtime_service_missing_is_unsupported_runtime() -> TestResult {
    let fixture = offline(|_| {})?;
    fixture.network.serve(&fixture.mock, false, true);
    let result = fixture.call(RuntimeOperation::Version).await;
    assert_eq!(category(&result), "unsupported_runtime");
    assert_eq!(fixture.call(RuntimeOperation::ListImages).await, Ok(()));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn image_service_missing_is_unsupported_runtime() -> TestResult {
    let fixture = offline(|_| {})?;
    fixture.network.serve(&fixture.mock, true, false);
    for operation in [
        RuntimeOperation::ListImages,
        RuntimeOperation::PullImage,
        RuntimeOperation::RemoveImage,
    ] {
        let result = fixture.call(operation).await;
        assert_eq!(category(&result), "unsupported_runtime", "{operation}");
    }
    assert_eq!(fixture.call(RuntimeOperation::Version).await, Ok(()));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn runtime_service_unavailable() -> TestResult {
    let fixture = online(|_| {})?;
    fixture
        .mock
        .script(RuntimeOperation::Version, vec![Fault::unavailable(); 8]);
    let result = fixture.call(RuntimeOperation::Version).await;
    assert_eq!(category(&result), "runtime_unavailable");
    let probe = fixture.client.probe().await?;
    let category = "runtime_unavailable";
    assert_eq!(probe.state, RuntimeState::Unavailable { category });
    assert!(!probe.runtime_ready && !probe.network_ready);
    assert_eq!(fixture.call(RuntimeOperation::ListImages).await, Ok(()));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn image_service_unavailable() -> TestResult {
    let fixture = online(|_| {})?;
    for operation in [RuntimeOperation::ListImages, RuntimeOperation::PullImage] {
        fixture
            .mock
            .script(operation, vec![Fault::unavailable(); 4]);
        let result = fixture.call(operation).await;
        assert_eq!(category(&result), "runtime_unavailable", "{operation}");
    }
    assert_eq!(fixture.client.probe().await?.state, RuntimeState::Ready);
    Ok(())
}
