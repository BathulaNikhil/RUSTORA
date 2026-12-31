//! Typed CRI v1 calls. [`CallExecutor`] adds the deadline, limits, retries and cancellation.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::time::Instant;
use tonic::{Response, Status};

use super::call::{Attempt, CallExecutor};
use super::config::{CRI_API_VERSION, RuntimeConfig};
use super::discovery::{evaluate_state, map_status_response, map_version};
use super::inspect::{
    self, AnyContainer, ContainerIdentity, InspectedSandbox, Matches, container_list, sandbox_list,
};
use super::operation::RuntimeOperation;
use super::ownership::{Labels, container_selector, node_selector, sandbox_selector};
use super::proto;
use super::sandbox::Creating;
use super::security::AppArmor;
use super::transport::CriTransport;
use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::{
    ContainerStatus, ContainerSummary, ImageFilesystemInfo, ProbeCall, RuntimeCapabilities,
    RuntimeProbe, RuntimeStatusInfo, RuntimeVersionInfo, SandboxStatus, VersionSupport,
};
use crate::spec::{ContainerId, SandboxId, SandboxIdentity};

/// Subject of calls about the runtime as a whole.
const RUNTIME: &str = "container runtime";

/// CRI client that connects on first use.
pub(crate) struct CriClient {
    pub(super) config: RuntimeConfig,
    pub(super) executor: CallExecutor,
    /// Number of the last connection whose version was reported as outside the baseline.
    warned_connection: AtomicU64,
    /// Identities whose sandbox create is still running.
    pub(super) creating: Creating,
    /// Containers whose create, start, stop or removal is still running.
    pub(super) container_changes: super::container::ContainerChanges,
    pub(super) armor: AppArmor,
}

impl fmt::Debug for CriClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CriClient")
            .field("socket_path", &self.config.socket_path)
            .field("shutdown", &self.executor.is_shut_down())
            .finish_non_exhaustive()
    }
}

impl CriClient {
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidConfiguration`] when a setting is invalid.
    pub(crate) fn new(config: RuntimeConfig) -> RuntimeResult<Self> {
        let transport = CriTransport::for_socket(&config.socket_path);
        Self::with_transport(config, transport)
    }

    pub(super) fn with_transport(
        config: RuntimeConfig,
        transport: CriTransport,
    ) -> RuntimeResult<Self> {
        config.validate()?;
        let (creating, armor) = Self::new_lifecycle();
        Ok(Self {
            executor: CallExecutor::new(&config, transport),
            config,
            warned_connection: AtomicU64::new(0),
            creating,
            container_changes: super::container::ContainerChanges::default(),
            armor,
        })
    }

    #[cfg(test)]
    pub(super) const fn executor(&self) -> &CallExecutor {
        &self.executor
    }

    pub(crate) async fn version(&self) -> RuntimeResult<RuntimeVersionInfo> {
        self.version_by(self.operation_deadline()).await
    }

    pub(crate) async fn runtime_status(&self) -> RuntimeResult<RuntimeStatusInfo> {
        self.status_by(self.operation_deadline()).await
    }

    /// Asks for version and status under one probe deadline. Fails only after a shutdown.
    pub(crate) async fn probe(&self) -> RuntimeResult<RuntimeProbe> {
        let deadline = Instant::now() + self.config.probe_timeout;
        let mut calls = Vec::with_capacity(2);
        let version = recorded(
            &mut calls,
            RuntimeOperation::Version,
            self.version_by(deadline),
        )
        .await;
        let status = match &version {
            Ok(_) => {
                let call = self.status_by(deadline);
                recorded(&mut calls, RuntimeOperation::Status, call).await
            }
            Err(error) => Err(error.clone()),
        };
        if status == Err(RuntimeError::Cancelled) {
            return Err(RuntimeError::Cancelled);
        }
        Ok(RuntimeProbe {
            state: evaluate_state(status.as_ref()),
            runtime_ready: status.as_ref().is_ok_and(|status| status.runtime_ready),
            network_ready: status.as_ref().is_ok_and(|status| status.network_ready),
            version: version.ok(),
            status: status.ok(),
            calls,
            connections: self.executor.connections().established(),
        })
    }

    pub(crate) async fn capabilities(&self) -> RuntimeResult<RuntimeCapabilities> {
        let deadline = self.operation_deadline();
        let version = self.version_by(deadline).await?;
        let status = self.status_by(deadline).await?;
        let features = BTreeMap::from([
            ("runtime_ready".to_owned(), status.runtime_ready),
            ("network_ready".to_owned(), status.network_ready),
        ]);
        Ok(RuntimeCapabilities {
            supplemental_groups_policy: status.supplemental_groups_policy,
            version,
            status,
            features,
        })
    }

    pub(crate) async fn image_fs_info(&self) -> RuntimeResult<Vec<ImageFilesystemInfo>> {
        let reply = self
            .call(
                RuntimeOperation::ImageFsInfo,
                RUNTIME,
                |mut attempt| async move {
                    let request = attempt.request(proto::ImageFsInfoRequest {})?;
                    attempt.clients.image.image_fs_info(request).await
                },
            )
            .await?;
        Ok(reply
            .image_filesystems
            .into_iter()
            .map(|usage| ImageFilesystemInfo {
                mountpoint: usage.fs_id.map_or_default(|id| id.mountpoint),
                used_bytes: usage.used_bytes.map(|value| value.value),
                inodes_used: usage.inodes_used.map(|value| value.value),
            })
            .collect())
    }

    pub(crate) async fn pod_sandbox_status(&self, id: &SandboxId) -> RuntimeResult<SandboxStatus> {
        let inspected = self
            .inspect_sandbox_by(id, self.operation_deadline())
            .await?;
        Ok(inspected.status)
    }

    pub(crate) async fn container_status(
        &self,
        id: &ContainerId,
    ) -> RuntimeResult<ContainerStatus> {
        self.inspect_container_by(id, self.operation_deadline())
            .await
    }

    pub(crate) async fn list_pod_sandboxes(&self) -> RuntimeResult<Vec<SandboxStatus>> {
        let node = &self.config.node_name;
        let items = self
            .sandboxes_by(node_selector(node), self.operation_deadline())
            .await?;
        Ok(sandbox_list(node, &items))
    }

    pub(crate) async fn list_containers(
        &self,
        sandbox: Option<&SandboxId>,
    ) -> RuntimeResult<Vec<ContainerSummary>> {
        let node = &self.config.node_name;
        let items = self
            .containers_by(sandbox, node_selector(node), self.operation_deadline())
            .await?;
        Ok(container_list(node, sandbox, &items))
    }

    /// Reads a sandbox from the runtime and proves that it is ours. Every change to a sandbox
    /// starts with this, and with nothing that was read earlier.
    ///
    /// # Errors
    ///
    /// `NotFound` when it does not exist, `NotManaged` when it is not ours.
    pub(super) async fn inspect_sandbox_by(
        &self,
        id: &SandboxId,
        deadline: Instant,
    ) -> RuntimeResult<InspectedSandbox> {
        let reply = self.sandbox_reply_by(id, deadline).await?;
        inspect::sandbox_status(&self.config.node_name, id, reply)
    }

    /// The raw status. The caller must prove ownership.
    pub(super) async fn sandbox_reply_by(
        &self,
        id: &SandboxId,
        deadline: Instant,
    ) -> RuntimeResult<proto::PodSandboxStatusResponse> {
        self.executor
            .run(
                RuntimeOperation::PodSandboxStatus,
                id.as_str(),
                deadline,
                |mut attempt| async move {
                    let request = attempt.request(proto::PodSandboxStatusRequest {
                        pod_sandbox_id: id.to_string(),
                        verbose: false,
                    })?;
                    attempt.clients.runtime.pod_sandbox_status(request).await
                },
            )
            .await
    }

    /// Like [`inspect_sandbox_by`](Self::inspect_sandbox_by), for a container.
    pub(super) async fn inspect_container_by(
        &self,
        id: &ContainerId,
        deadline: Instant,
    ) -> RuntimeResult<ContainerStatus> {
        let reply = self
            .executor
            .run(
                RuntimeOperation::ContainerStatus,
                id.as_str(),
                deadline,
                |mut attempt| async move {
                    let request = attempt.request(proto::ContainerStatusRequest {
                        container_id: id.to_string(),
                        verbose: false,
                    })?;
                    attempt.clients.runtime.container_status(request).await
                },
            )
            .await?;
        inspect::container_status(&self.config.node_name, id, reply)
    }

    /// Finds the sandboxes with exactly this identity (`G2E-DEC-16`).
    pub(super) async fn find_sandbox_by(
        &self,
        identity: &SandboxIdentity,
        deadline: Instant,
    ) -> RuntimeResult<Matches<SandboxStatus>> {
        let node = &self.config.node_name;
        let items = self
            .sandboxes_by(sandbox_selector(node, identity), deadline)
            .await?;
        inspect::matching_sandboxes(node, identity, &items)
    }

    /// Finds the containers with exactly this identity (`G2E-DEC-16`).
    pub(super) async fn find_container_by(
        &self,
        wanted: &ContainerIdentity<'_>,
        deadline: Instant,
    ) -> RuntimeResult<Matches<ContainerSummary>> {
        let node = &self.config.node_name;
        let selector = container_selector(node, wanted.sandbox, wanted.name);
        let items = self
            .containers_by(Some(wanted.sandbox_id), selector, deadline)
            .await?;
        inspect::matching_containers(node, wanted, &items)
    }

    /// Lists every container, also those of others, in one sandbox or in all. Only for checks
    /// that must not overlook one: whether an image is in use, and whether a sandbox may be
    /// stopped or removed.
    pub(super) async fn any_containers_by(
        &self,
        sandbox: Option<&SandboxId>,
        deadline: Instant,
    ) -> RuntimeResult<Vec<AnyContainer>> {
        let items = self.containers_by(sandbox, Labels::new(), deadline).await?;
        let node = &self.config.node_name;
        Ok(inspect::any_containers(node, sandbox, &items))
    }

    /// The raw list. The filter only saves work: the caller must check every entry again.
    async fn sandboxes_by(
        &self,
        selector: Labels,
        deadline: Instant,
    ) -> RuntimeResult<Vec<proto::PodSandbox>> {
        let filter = proto::PodSandboxFilter {
            label_selector: selector,
            ..proto::PodSandboxFilter::default()
        };
        self.filtered_sandboxes_by(filter, deadline).await
    }

    /// Like [`sandboxes_by`](Self::sandboxes_by), with every part of the filter.
    pub(super) async fn filtered_sandboxes_by(
        &self,
        filter: proto::PodSandboxFilter,
        deadline: Instant,
    ) -> RuntimeResult<Vec<proto::PodSandbox>> {
        let filter = &filter;
        let reply = self
            .executor
            .run(
                RuntimeOperation::ListPodSandbox,
                RUNTIME,
                deadline,
                |mut attempt| async move {
                    let request = attempt.request(proto::ListPodSandboxRequest {
                        filter: Some(filter.clone()),
                    })?;
                    attempt.clients.runtime.list_pod_sandbox(request).await
                },
            )
            .await?;
        Ok(reply.items)
    }

    /// The raw list. The filter only saves work: the caller must check every entry again.
    async fn containers_by(
        &self,
        sandbox: Option<&SandboxId>,
        selector: Labels,
        deadline: Instant,
    ) -> RuntimeResult<Vec<proto::Container>> {
        let filter = proto::ContainerFilter {
            pod_sandbox_id: sandbox.map_or_default(SandboxId::to_string),
            label_selector: selector,
            ..proto::ContainerFilter::default()
        };
        self.filtered_containers_by(filter, deadline).await
    }

    /// Like [`containers_by`](Self::containers_by), with every part of the filter.
    pub(super) async fn filtered_containers_by(
        &self,
        filter: proto::ContainerFilter,
        deadline: Instant,
    ) -> RuntimeResult<Vec<proto::Container>> {
        let filter = &filter;
        let reply = self
            .executor
            .run(
                RuntimeOperation::ListContainers,
                RUNTIME,
                deadline,
                |mut attempt| async move {
                    let request = attempt.request(proto::ListContainersRequest {
                        filter: Some(filter.clone()),
                    })?;
                    attempt.clients.runtime.list_containers(request).await
                },
            )
            .await?;
        Ok(reply.containers)
    }

    /// Ends all calls and refuses new ones. Containers keep running.
    pub(crate) fn shutdown(&self) {
        self.executor.shutdown();
    }

    pub(super) fn operation_deadline(&self) -> Instant {
        Instant::now() + self.config.operation_timeout
    }

    pub(super) fn pull_timeout(&self) -> std::time::Duration {
        self.config.pull_timeout
    }

    async fn call<T, F, Fut>(
        &self,
        operation: RuntimeOperation,
        subject: &str,
        send: F,
    ) -> RuntimeResult<T>
    where
        F: Fn(Attempt) -> Fut,
        Fut: Future<Output = Result<Response<T>, Status>>,
    {
        self.executor
            .run(operation, subject, self.operation_deadline(), send)
            .await
    }

    async fn version_by(&self, deadline: Instant) -> RuntimeResult<RuntimeVersionInfo> {
        let reply = self
            .executor
            .run(
                RuntimeOperation::Version,
                RUNTIME,
                deadline,
                |mut attempt| async move {
                    let request = attempt.request(proto::VersionRequest {
                        version: CRI_API_VERSION.to_owned(),
                    })?;
                    attempt.clients.runtime.version(request).await
                },
            )
            .await?;
        let version = map_version(&reply)?;
        self.warn_once_per_connection(&version);
        Ok(version)
    }

    /// The runtime can only change its version by restarting, which needs a new connection.
    fn warn_once_per_connection(&self, version: &RuntimeVersionInfo) {
        if version.support == VersionSupport::WithinBaseline {
            return;
        }
        let connection = self.executor.connections().established();
        if self
            .warned_connection
            .fetch_max(connection, Ordering::Relaxed)
            < connection
        {
            tracing::warn!(
                runtime_version = %version.runtime_version,
                "the containerd version is outside the supported baseline 1.7.x and 2.0.x"
            );
        }
    }

    pub(super) async fn status_by(&self, deadline: Instant) -> RuntimeResult<RuntimeStatusInfo> {
        let reply = self
            .executor
            .run(
                RuntimeOperation::Status,
                RUNTIME,
                deadline,
                |mut attempt| async move {
                    let request = attempt.request(proto::StatusRequest { verbose: false })?;
                    attempt.clients.runtime.status(request).await
                },
            )
            .await?;
        Ok(map_status_response(reply))
    }
}

/// Runs one call of a probe and notes how it went.
async fn recorded<T>(
    calls: &mut Vec<ProbeCall>,
    operation: RuntimeOperation,
    call: impl Future<Output = RuntimeResult<T>>,
) -> RuntimeResult<T> {
    let started = Instant::now();
    let result = call.await;
    calls.push(ProbeCall {
        operation,
        error: result.as_ref().err().cloned(),
        elapsed: started.elapsed(),
    });
    result
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use tracing::Level;

    use super::*;
    use crate::cri::testing::{Fault, LogCapture, MockCri, MockNetwork};
    use crate::runtime::{ImageSpec, RegistryAuth};
    use crate::secret::SecretString;

    type TestResult = Result<(), Box<dyn Error>>;

    const IMAGE: &str = "registry.example/app:v1";

    fn client(serve: bool) -> RuntimeResult<(CriClient, MockCri)> {
        let network = MockNetwork::default();
        let mock = MockCri::new(&network);
        if serve {
            network.serve(&mock, true, true);
        }
        let config = RuntimeConfig::for_node("worker-01");
        let client = CriClient::with_transport(config, CriTransport::InMemory(network))?;
        Ok((client, mock))
    }

    fn login(password: &str, server: &str) -> ImageSpec {
        ImageSpec {
            auth: Some(RegistryAuth {
                username: Some("alice".to_owned()),
                password: Some(SecretString::new(password)),
                // `alice:auth-hunter2`
                auth: Some(SecretString::new("YWxpY2U6YXV0aC1odW50ZXIy")),
                server_address: Some(server.to_owned()),
                identity_token: Some(SecretString::new("identity-hunter2")),
                registry_token: Some(SecretString::new("registry-hunter2")),
            }),
            ..ImageSpec::new(IMAGE)
        }
    }

    /// The runtime repeats every credential, plain and encoded, with every gRPC code. None
    /// may reach the caller or any log, including the logs of the libraries.
    #[tokio::test(start_paused = true)]
    async fn credentials_never_appear_in_errors_or_logs() -> TestResult {
        let echoes = [
            "password-hunter2",
            "auth-hunter2",
            "identity-hunter2",
            "registry-hunter2",
            "YWxpY2U6YXV0aC1odW50ZXIy",
            // `alice:password-hunter2`
            "YWxpY2U6cGFzc3dvcmQtaHVudGVyMg",
            "password%2Dhunter2",
        ];
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let image = login("password-hunter2", "registry.example");
        let secret_seen = |text: &str| {
            let text = text.replace("%2D", "-");
            text.contains("hunter2") || echoes.iter().any(|echo| text.contains(echo))
        };
        for code in 1..=16 {
            let (client, mock) = client(true)?;
            let status = Status::new(code.into(), echoes.join(" | "));
            let faults = std::iter::repeat_n(Fault::Fail(status), 10);
            mock.script(RuntimeOperation::PullImage, faults);
            let Err(error) = client.pull_image(&image).await else {
                return Err("the pull must fail".into());
            };
            let shown = format!("{error} {error:?} {image:?} {client:?}");
            assert!(!secret_seen(&shown), "{shown}");

            let auth = mock.pull_auth().pop().flatten().ok_or("no credentials")?;
            assert_eq!(auth.password, "password-hunter2");
            assert_eq!(auth.server_address, "https://registry.example");
        }
        let events = logs.take();
        let audited = events
            .iter()
            .filter(|event| event.target == "rustora::cri::audit")
            .count();
        assert_eq!(audited, 32);
        for event in &events {
            assert!(!secret_seen(&format!("{event:?}")), "{event:?}");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn credentials_for_another_registry_are_not_sent() -> TestResult {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let (client, mock) = client(true)?;
        let result = client
            .pull_image(&login("password-hunter2", "docker.io"))
            .await;
        assert!(matches!(result, Err(RuntimeError::InvalidSpec { .. })));
        assert_eq!(mock.calls(RuntimeOperation::PullImage), 0);
        assert!(!format!("{result:?} {:?}", logs.take()).contains("hunter2"));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn pull_is_audited() -> TestResult {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        for (serve, level, outcome, category) in [
            (true, Level::INFO, "succeeded", None),
            (false, Level::WARN, "failed", Some("runtime_unavailable")),
        ] {
            let (client, _mock) = client(serve)?;
            let result = client.pull_image(&ImageSpec::new(IMAGE)).await;
            assert_eq!(result.is_ok(), serve, "{result:?}");
            let events: Vec<_> = logs
                .take()
                .into_iter()
                .filter(|event| event.target == "rustora::cri::audit")
                .collect();
            let [start, end] = events.as_slice() else {
                return Err(format!("{events:?}").into());
            };
            assert_eq!(start.field("outcome"), None);
            assert_eq!(end.level, level);
            assert_eq!(end.field("operation"), Some("pull_image"));
            assert_eq!(end.field("image"), Some(IMAGE));
            assert_eq!(end.field("outcome"), Some(outcome));
            assert_eq!(end.field("category"), category);
        }
        Ok(())
    }
}
