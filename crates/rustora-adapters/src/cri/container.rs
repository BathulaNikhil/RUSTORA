//! Creating, starting, stopping and removing containers (`G2E-DEC-13` to `G2E-DEC-17`).
//!
//! A create or a start is sent once. A create first proves the sandbox and the image, and that
//! no container of this identity exists. A start requires `Created`. A stop waits for the grace
//! period. A removal refuses a running container. Every change reads the object's ownership
//! first and is recorded in the audit log.
//!
//! A failed create is never undone here. After [`RuntimeError::OutcomeUnknown`] the caller lists
//! the containers of the sandbox and decides what to do with what it finds.

use std::collections::HashSet;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::audit::{AuditRecord, ContainerChange, NewObject};
use super::client::CriClient;
use super::image_ops::image_spec;
use super::inspect::{ContainerIdentity, InspectedSandbox, Matches};
use super::logs::prepare_log_dir;
use super::operation::RuntimeOperation;
use super::ownership::labels_for_container;
use super::proto;
use super::resources::linux_resources;
use super::sandbox::pod_sandbox_config;
use super::sanitize::Redactor;
use super::security::{NetworkMode, SecuritySupport, container_config_base};
use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::{ContainerState, ContainerStatus, SandboxState};
use crate::spec::{ContainerId, ContainerSpec, PodSandboxSpec, SandboxId, SandboxIdentity};

/// Environment values that are cut out of an error message one by one. With more than this the
/// whole message is left out, because searching for each of them would take too long.
const MAX_HIDDEN_VALUES: usize = 16;
const MAX_HIDDEN_LENGTH: usize = 1024;
/// Shorter values are common words or numbers. Hiding them would erase every message.
const MIN_HIDDEN_BYTES: usize = 8;

/// The container configuration that `CreateContainer` sends. Security settings come unchanged
/// from [`container_config_base`]. Logs the protections that this node cannot give.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidSpec`] when the spec is invalid.
pub(super) fn container_config(
    sandbox: &PodSandboxSpec,
    spec: &ContainerSpec,
    node: &str,
    network: NetworkMode,
    support: SecuritySupport,
) -> RuntimeResult<proto::ContainerConfig> {
    spec.validate()?;
    let resources = linux_resources(&spec.resources)?;
    let mut config = container_config_base(spec, network, support, resources)?.into_config();
    config.metadata = Some(proto::ContainerMetadata {
        name: spec.name.clone(),
        attempt: spec.attempt,
    });
    config.image = Some(image_spec(spec.image.as_str(), ""));
    config.command.clone_from(&spec.command);
    config.args.clone_from(&spec.args);
    if let Some(dir) = &spec.working_dir {
        config.working_dir.clone_from(dir);
    }
    config.envs = spec
        .env
        .iter()
        .map(|(key, value)| proto::KeyValue {
            key: key.clone(),
            value: value.expose_secret().to_owned(),
        })
        .collect();
    config.labels = labels_for_container(node, sandbox, &spec.name);
    config.log_path = container_log_name(spec);
    Ok(config)
}

/// The name of the container's log file, relative to the sandbox's log directory.
fn container_log_name(spec: &ContainerSpec) -> String {
    format!("{}_{}.log", spec.name, spec.attempt)
}

/// A container change that is running.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Busy {
    Create {
        sandbox: SandboxId,
        name: String,
        attempt: u32,
    },
    Change(ContainerId),
}

/// The container changes that are running now. Two changes of the same container never run at
/// the same time in one adapter, so each check still holds when the next change starts.
#[derive(Debug, Default)]
pub(super) struct ContainerChanges(Mutex<HashSet<Busy>>);

impl ContainerChanges {
    fn reserve(&self, key: Busy) -> RuntimeResult<Reservation<'_>> {
        let mut busy = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !busy.insert(key.clone()) {
            return Err(precondition(
                "another change of this container is still in progress",
            ));
        }
        Ok(Reservation { changes: self, key })
    }
}

/// Frees the container when the change ends or its future is dropped.
struct Reservation<'a> {
    changes: &'a ContainerChanges,
    key: Busy,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.changes
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// A start, stop or removal of one existing container.
#[derive(Clone, Copy)]
struct RuntimeChange<'a> {
    change: ContainerChange,
    operation: RuntimeOperation,
    id: &'a ContainerId,
    deadline: Instant,
    /// The grace period of a stop.
    seconds: i64,
}

impl CriClient {
    pub(crate) async fn create_container(
        &self,
        sandbox_id: &SandboxId,
        sandbox: &PodSandboxSpec,
        spec: &ContainerSpec,
    ) -> RuntimeResult<ContainerId> {
        sandbox.validate()?;
        spec.validate()?;
        let deadline = self.operation_deadline();
        // A sandbox that reports another mode is refused, so this is the mode that is used.
        let network = NetworkMode::from(&sandbox.network);
        let record = AuditRecord::create_container(sandbox_id, &sandbox.identity, network, spec);
        let create = Box::pin(self.create_checked(sandbox_id, sandbox, spec, deadline));
        record
            .run(create, |id: &ContainerId| NewObject::Container(id.clone()))
            .await
    }

    async fn create_checked(
        &self,
        sandbox_id: &SandboxId,
        sandbox: &PodSandboxSpec,
        spec: &ContainerSpec,
        deadline: Instant,
    ) -> RuntimeResult<ContainerId> {
        let _busy = self.container_changes.reserve(Busy::Create {
            sandbox: sandbox_id.clone(),
            name: spec.name.clone(),
            attempt: spec.attempt,
        })?;
        let inspected = self.inspect_sandbox_by(sandbox_id, deadline).await?;
        let network = fitting_network(&inspected, sandbox)?;
        self.confirm_image(&spec.image, deadline).await?;
        let wanted = ContainerIdentity {
            sandbox_id,
            sandbox: &sandbox.identity,
            name: &spec.name,
            attempt: spec.attempt,
        };
        let subject = create_subject(sandbox_id, &sandbox.identity, spec);
        match self.find_container_by(&wanted, deadline).await? {
            Matches::None => {}
            Matches::One(found) => {
                return Err(RuntimeError::AlreadyExists {
                    object: subject,
                    existing_id: Some(found.id.to_string()),
                });
            }
            Matches::Several(_) => {
                return Err(precondition(
                    "several containers have this identity; none was created",
                ));
            }
        }

        let runtime = self.status_by(deadline).await?;
        if !runtime.runtime_ready {
            return Err(RuntimeError::RuntimeNotReady {
                detail: "the runtime does not report RuntimeReady".to_owned(),
            });
        }
        let protected = self.within(deadline, self.armor.is_enabled()).await?;
        let support = SecuritySupport::new(protected, runtime.supplemental_groups_policy);
        let log_directory = self
            .within(
                deadline,
                container_log_directory(
                    self.config.log_root.clone(),
                    sandbox.identity.clone(),
                    container_log_name(spec),
                ),
            )
            .await??;

        warn_without_limits(spec);
        let node = &self.config.node_name;
        let request = &proto::CreateContainerRequest {
            pod_sandbox_id: sandbox_id.to_string(),
            config: Some(container_config(sandbox, spec, node, network, support)?),
            sandbox_config: Some(pod_sandbox_config(sandbox, node, support, &log_directory)?),
        };
        let hidden = Hidden::of(spec);
        let sent = self
            .executor
            .run_with_secrets(
                RuntimeOperation::CreateContainer,
                &subject,
                deadline,
                &hidden.redactor,
                |mut attempt| async move {
                    let request = attempt.request(request.clone())?;
                    attempt.clients.runtime.create_container(request).await
                },
            )
            .await
            .map_err(|error| hidden.clean_error(error))?;
        // The runtime said that it created a container, but not which one.
        ContainerId::new(sent.container_id).map_err(|_| RuntimeError::OutcomeUnknown {
            operation: RuntimeOperation::CreateContainer,
            subject,
        })
    }

    pub(crate) async fn start_container(&self, id: &ContainerId) -> RuntimeResult<()> {
        let deadline = self.operation_deadline();
        let call = RuntimeChange {
            change: ContainerChange::Start,
            operation: RuntimeOperation::StartContainer,
            id,
            deadline,
            seconds: 0,
        };
        self.change_container(call).await
    }

    /// The runtime stops a container that has already ended without complaint.
    pub(crate) async fn stop_container(
        &self,
        id: &ContainerId,
        grace: Duration,
    ) -> RuntimeResult<()> {
        let seconds = grace_seconds(grace, self.config.max_stop_grace)?;
        let call = RuntimeChange {
            change: ContainerChange::Stop,
            operation: RuntimeOperation::StopContainer,
            id,
            deadline: Instant::now() + grace + self.config.operation_timeout,
            seconds,
        };
        self.change_container(call).await
    }

    pub(crate) async fn remove_container(&self, id: &ContainerId) -> RuntimeResult<()> {
        let call = RuntimeChange {
            change: ContainerChange::Remove,
            operation: RuntimeOperation::RemoveContainer,
            id,
            deadline: self.operation_deadline(),
            seconds: 0,
        };
        self.change_container(call).await
    }

    async fn change_container(&self, call: RuntimeChange<'_>) -> RuntimeResult<()> {
        let busy = self
            .container_changes
            .reserve(Busy::Change(call.id.clone()));
        let (busy, seen) = match busy {
            Ok(busy) => (
                Some(busy),
                self.inspect_container_by(call.id, call.deadline).await,
            ),
            Err(error) => (None, Err(error)),
        };
        let mut record = AuditRecord::change_container(call.change, call.id, None);
        if let Ok(status) = &seen {
            record = record.describing(status);
        }
        let result = record
            .run(self.send_change(call, seen), |()| NewObject::None)
            .await;
        drop(busy);
        result
    }

    async fn send_change(
        &self,
        call: RuntimeChange<'_>,
        seen: RuntimeResult<ContainerStatus>,
    ) -> RuntimeResult<()> {
        let RuntimeChange {
            change,
            operation,
            id,
            deadline,
            seconds,
        } = call;
        let state = match (seen, change) {
            (Ok(status), _) => status.state,
            (
                Err(RuntimeError::NotFound { .. }),
                ContainerChange::Stop | ContainerChange::Remove,
            ) => {
                return Ok(());
            }
            (Err(error), _) => return Err(error),
        };
        match (change, state) {
            (ContainerChange::Start, ContainerState::Created)
            | (ContainerChange::Stop, _)
            | (ContainerChange::Remove, ContainerState::Created | ContainerState::Exited) => {}
            (ContainerChange::Start, _) => {
                return Err(precondition("only a created container can be started"));
            }
            // CRI would kill a running container without any grace.
            (ContainerChange::Remove, ContainerState::Running | ContainerState::Unknown) => {
                return Err(precondition(
                    "a running or unknown container must be stopped before it is removed",
                ));
            }
        }
        let sent = self
            .executor
            .run(operation, id.as_str(), deadline, |mut attempt| async move {
                let container_id = id.to_string();
                match change {
                    ContainerChange::Start => {
                        let request =
                            attempt.request(proto::StartContainerRequest { container_id })?;
                        let reply = attempt.clients.runtime.start_container(request).await?;
                        Ok(reply.map(drop))
                    }
                    ContainerChange::Stop => {
                        let request = attempt.request(proto::StopContainerRequest {
                            container_id,
                            timeout: seconds,
                        })?;
                        let reply = attempt.clients.runtime.stop_container(request).await?;
                        Ok(reply.map(drop))
                    }
                    ContainerChange::Remove => {
                        let request =
                            attempt.request(proto::RemoveContainerRequest { container_id })?;
                        let reply = attempt.clients.runtime.remove_container(request).await?;
                        Ok(reply.map(drop))
                    }
                }
            })
            .await;
        match sent {
            Err(RuntimeError::NotFound { .. }) if operation != RuntimeOperation::StartContainer => {
                Ok(())
            }
            other => other,
        }
    }

    /// Ends local work at the deadline or the shutdown, before anything is sent.
    async fn within<T>(
        &self,
        deadline: Instant,
        work: impl Future<Output = T>,
    ) -> RuntimeResult<T> {
        self.executor.wait_locally(deadline, work).await
    }
}

/// The network mode of a sandbox in which a container of `spec` may be created.
fn fitting_network(
    inspected: &InspectedSandbox,
    spec: &PodSandboxSpec,
) -> RuntimeResult<NetworkMode> {
    let status = &inspected.status;
    if status.state != Some(SandboxState::Ready) {
        return Err(precondition("the sandbox is not ready"));
    }
    if status.identity != spec.identity || status.generation != spec.generation {
        return Err(precondition(
            "the sandbox does not belong to the workload of the given spec",
        ));
    }
    let network = inspected
        .network
        .ok_or_else(|| precondition("the sandbox reports no supported network mode"))?;
    if network != NetworkMode::from(&spec.network) {
        return Err(precondition(
            "the sandbox uses another network than its spec",
        ));
    }
    if inspected.runtime_handler != spec.runtime_handler.as_deref().unwrap_or_default() {
        return Err(precondition(
            "the sandbox uses another runtime handler than its spec",
        ));
    }
    Ok(network)
}

/// Names a container that is being created, so that the caller can find it.
fn create_subject(
    sandbox_id: &SandboxId,
    sandbox: &SandboxIdentity,
    spec: &ContainerSpec,
) -> String {
    format!(
        "{}/{}/{}/{} (sandbox {sandbox_id})",
        sandbox.uid, sandbox.attempt, spec.name, spec.attempt
    )
}

fn warn_without_limits(spec: &ContainerSpec) {
    let missing = match (spec.resources.cpu_millicores, spec.resources.memory_bytes) {
        (Some(_), Some(_)) => return,
        (None, None) => "cpu,memory",
        (None, Some(_)) => "cpu",
        (Some(_), None) => "memory",
    };
    tracing::warn!(
        container = %spec.name,
        missing,
        "the container is created without a resource limit"
    );
}

/// The sandbox's log directory for a new container. File system work runs on a blocking thread.
async fn container_log_directory(
    root: PathBuf,
    identity: SandboxIdentity,
    file: String,
) -> RuntimeResult<String> {
    let work = move || {
        let dir = prepare_log_dir(&root, &identity)?;
        check_log_file(&dir.join(file))?;
        dir.to_str()
            .map(str::to_owned)
            .ok_or_else(|| RuntimeError::InvalidSpec {
                detail: "the log directory must be valid UTF-8".to_owned(),
            })
    };
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| RuntimeError::Internal {
            detail: "the log directory could not be prepared".to_owned(),
        })?
}

/// An earlier container with the same identity may have left a log file. Anything but a plain
/// file could send the output somewhere else.
fn check_log_file(path: &std::path::Path) -> RuntimeResult<()> {
    if cfg!(unix) {
        match std::fs::symlink_metadata(path) {
            Ok(found) if found.file_type().is_file() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) | Err(_) => {
                return Err(precondition("the container log path is not usable"));
            }
        }
    }
    Ok(())
}

/// CRI counts the grace period in whole seconds.
fn grace_seconds(grace: Duration, maximum: Duration) -> RuntimeResult<i64> {
    if grace > maximum || grace.subsec_nanos() != 0 {
        return Err(RuntimeError::InvalidSpec {
            detail: format!(
                "grace must be a whole number of seconds, at most {}",
                maximum.as_secs()
            ),
        });
    }
    i64::try_from(grace.as_secs()).map_err(|_| RuntimeError::InvalidSpec {
        detail: "grace is too long".to_owned(),
    })
}

fn precondition(detail: &str) -> RuntimeError {
    RuntimeError::FailedPrecondition {
        detail: detail.to_owned(),
    }
}

/// Keeps the environment of one create out of its error.
struct Hidden {
    redactor: Redactor,
    all: bool,
}

impl Hidden {
    fn of(spec: &ContainerSpec) -> Self {
        let values: Vec<&str> = spec
            .env
            .values()
            .map(crate::secret::SecretString::expose_secret)
            .filter(|value| value.trim().len() >= MIN_HIDDEN_BYTES)
            .collect();
        let mut redactor = Redactor::default();
        let all = values.len() > MAX_HIDDEN_VALUES
            || values.iter().any(|value| value.len() > MAX_HIDDEN_LENGTH);
        if !all {
            for value in values {
                redactor.hide(value.as_bytes());
            }
        }
        Self { redactor, all }
    }

    fn clean_error(&self, mut error: RuntimeError) -> RuntimeError {
        if self.all {
            match &mut error {
                RuntimeError::RuntimeUnavailable { detail }
                | RuntimeError::PermissionDenied { detail }
                | RuntimeError::ResourceExhausted { detail }
                | RuntimeError::Internal { detail }
                | RuntimeError::InvalidSpec { detail }
                | RuntimeError::FailedPrecondition { detail }
                | RuntimeError::UnsupportedRuntime { detail } => {
                    "the runtime message was left out because it may hold environment values"
                        .clone_into(detail);
                }
                _ => {}
            }
        }
        error
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error;

    use super::*;
    use crate::secret::SecretString;
    use crate::spec::{ImageId, ResourceLimits};

    type TestResult = Result<(), Box<dyn Error>>;

    fn sandbox() -> PodSandboxSpec {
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

    fn spec() -> RuntimeResult<ContainerSpec> {
        let mut spec = ContainerSpec::new(
            "proxy",
            2,
            ImageId::new(format!("sha256:{}", "a".repeat(64)))?,
        );
        spec.command = vec!["sleep".to_owned(), "infinity".to_owned()];
        spec.args = vec!["1".to_owned(), "two words".to_owned()];
        spec.env = BTreeMap::from([
            ("A".to_owned(), SecretString::new("one")),
            ("B".to_owned(), SecretString::new("two")),
        ]);
        spec.working_dir = Some("/srv".to_owned());
        spec.resources = ResourceLimits {
            cpu_millicores: Some(250),
            memory_bytes: Some(64 * 1024 * 1024),
        };
        Ok(spec)
    }

    #[test]
    fn container_config_matches_expected_message() -> TestResult {
        let spec = spec()?;
        let support = SecuritySupport::new(false, false);
        for network in [NetworkMode::Pod, NetworkMode::Host] {
            let resources = Some(proto::LinuxContainerResources {
                cpu_period: 100_000,
                cpu_quota: 25_000,
                memory_limit_in_bytes: 67_108_864,
                ..proto::LinuxContainerResources::default()
            });
            let mut expected =
                container_config_base(&spec, network, support, resources)?.into_config();
            expected.metadata = Some(proto::ContainerMetadata {
                name: "proxy".to_owned(),
                attempt: 2,
            });
            expected.image = Some(proto::ImageSpec {
                image: spec.image.to_string(),
                ..proto::ImageSpec::default()
            });
            expected.command = vec!["sleep".to_owned(), "infinity".to_owned()];
            expected.args = vec!["1".to_owned(), "two words".to_owned()];
            expected.working_dir = "/srv".to_owned();
            expected.envs = [("A", "one"), ("B", "two")]
                .map(|(key, value)| proto::KeyValue {
                    key: key.to_owned(),
                    value: value.to_owned(),
                })
                .to_vec();
            expected.labels = [
                ("io.rustora.managed", "true"),
                ("io.rustora.node", "worker-01"),
                ("io.rustora.namespace", "default"),
                ("io.rustora.workload.name", "web"),
                (
                    "io.rustora.workload.uid",
                    "0f8fad5b-d9cb-469f-a165-70867728950e",
                ),
                ("io.rustora.workload.generation", "7"),
                ("io.rustora.container.name", "proxy"),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .into();
            expected.log_path = "proxy_2.log".to_owned();

            let config = container_config(&sandbox(), &spec, "worker-01", network, support)?;
            assert_eq!(config, expected);
        }
        Ok(())
    }

    #[test]
    fn invalid_container_spec_builds_no_config() -> TestResult {
        let mut bad = spec()?;
        bad.env.insert("A=B".to_owned(), SecretString::new("x"));
        let support = SecuritySupport::new(false, false);
        let result = container_config(&sandbox(), &bad, "worker-01", NetworkMode::Pod, support);
        assert!(matches!(result, Err(RuntimeError::InvalidSpec { .. })));
        Ok(())
    }

    #[test]
    fn grace_is_whole_seconds_within_the_maximum() {
        let max = Duration::from_mins(2);
        assert_eq!(grace_seconds(Duration::ZERO, max), Ok(0));
        assert_eq!(grace_seconds(max, max), Ok(120));
        for bad in [Duration::from_millis(1500), max + Duration::from_secs(1)] {
            assert!(matches!(
                grace_seconds(bad, max),
                Err(RuntimeError::InvalidSpec { .. })
            ));
        }
    }

    #[test]
    fn many_environment_values_hide_the_whole_message() -> TestResult {
        let mut spec = spec()?;
        for index in 0..=MAX_HIDDEN_VALUES {
            spec.env
                .insert(format!("V{index}"), SecretString::new("hunter2XYZ"));
        }
        let error = Hidden::of(&spec).clean_error(RuntimeError::Internal {
            detail: "hunter2XYZ".to_owned(),
        });
        assert!(!error.to_string().contains("hunter2XYZ"), "{error}");
        Ok(())
    }
}
