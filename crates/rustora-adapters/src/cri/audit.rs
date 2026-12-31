//! The audit log of every call that changes something in the runtime (`G2E-DEC-24`).
//!
//! An [`AuditRecord`] is made only from typed values, by one constructor for each kind of
//! change. None of them takes a free text, except the actor and the reason of a removal, and
//! those are sanitized. A container's environment, command and arguments are never copied.
//! Of an error only its category is logged, because its text can come from the runtime.
//!
//! A change leaves these traces:
//!
//! - One event when it starts and one with its result.
//! - If the caller drops the future, the second event has the outcome `abandoned`.
//! - If the process is killed, there is only the first event.
//! - If the future is never polled, there is nothing, because nothing was done.

use std::future::Future;

use tokio::time::Instant;

use super::image::NormalizedImageRef;
use super::operation::RuntimeOperation;
use super::sanitize::sanitize_runtime_detail;
use super::security::NetworkMode;
use crate::error::{RuntimeError, RuntimeResult};
use crate::spec::{
    AddedCapability, ContainerId, ContainerSpec, ImageId, PodSandboxSpec, RootFilesystem,
    SandboxId, SandboxIdentity,
};

const TARGET: &str = "rustora::cri::audit";
/// Shown instead of a name that breaks the rules for names. It could contain anything.
const INVALID: &str = "<invalid>";

/// A change to an existing sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SandboxChange {
    Stop,
    Remove,
}

/// A change to an existing container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ContainerChange {
    Start,
    Stop,
    Remove,
}

/// The object that a successful change created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NewObject {
    None,
    Sandbox(SandboxId),
    Container(ContainerId),
    Image(ImageId),
}

/// One change, before it starts. [`run`](Self::run) is the only way to use it, so a start
/// without a result cannot be logged.
#[derive(Debug)]
#[must_use = "a change is logged only by `run`"]
pub(super) struct AuditRecord {
    operation: RuntimeOperation,
    sandbox_id: Option<SandboxId>,
    container_id: Option<ContainerId>,
    image_id: Option<ImageId>,
    /// The validated reference. At the start of a pull there is no ID yet.
    image: Option<String>,
    namespace: Option<String>,
    name: Option<String>,
    uid: Option<String>,
    /// The attempt of the sandbox.
    attempt: Option<u32>,
    container_name: Option<String>,
    container_attempt: Option<u32>,
    network_mode: Option<NetworkMode>,
    opt_outs: Vec<&'static str>,
    actor: Option<String>,
    reason: Option<String>,
}

/// Logs with all fields of the record. A macro, because the level must be a constant.
macro_rules! log {
    ($level:ident, $record:expr, $($rest:tt)+) => {{
        let record: &AuditRecord = $record;
        tracing::event!(
            target: TARGET,
            tracing::Level::$level,
            operation = record.operation.as_str(),
            sandbox_id = record.sandbox_id.as_ref().map(SandboxId::as_str),
            container_id = record.container_id.as_ref().map(ContainerId::as_str),
            image_id = record.image_id.as_ref().map(ImageId::as_str),
            image = record.image.as_deref(),
            namespace = record.namespace.as_deref(),
            name = record.name.as_deref(),
            uid = record.uid.as_deref(),
            attempt = record.attempt,
            container_name = record.container_name.as_deref(),
            container_attempt = record.container_attempt,
            network_mode = record.network_mode.map(NetworkMode::as_str),
            opt_outs = record.opt_outs.join(","),
            actor = record.actor.as_deref(),
            reason = record.reason.as_deref(),
            $($rest)+
        );
    }};
}

impl AuditRecord {
    pub(super) fn pull_image(image: &NormalizedImageRef) -> Self {
        Self {
            image: Some(image.canonical.clone()),
            ..Self::new(RuntimeOperation::PullImage)
        }
    }

    fn new(operation: RuntimeOperation) -> Self {
        Self {
            operation,
            sandbox_id: None,
            container_id: None,
            image_id: None,
            image: None,
            namespace: None,
            name: None,
            uid: None,
            attempt: None,
            container_name: None,
            container_attempt: None,
            network_mode: None,
            opt_outs: Vec::new(),
            actor: None,
            reason: None,
        }
    }

    /// Performs the change and logs its start and its result. `created` names the new object
    /// after a success.
    pub(super) async fn run<T>(
        self,
        change: impl Future<Output = RuntimeResult<T>>,
        created: impl FnOnce(&T) -> NewObject,
    ) -> RuntimeResult<T> {
        log!(INFO, &self, "container runtime change started");
        let mut running = Running {
            record: self,
            started: Instant::now(),
            finished: false,
        };
        let result = change.await;
        running.finished = true;
        match result.as_ref().map(created) {
            Ok(NewObject::Sandbox(id)) => running.record.sandbox_id = Some(id),
            Ok(NewObject::Container(id)) => running.record.container_id = Some(id),
            Ok(NewObject::Image(id)) => running.record.image_id = Some(id),
            Ok(NewObject::None) | Err(_) => {}
        }
        running.log_result(result.as_ref().err());
        result
    }
}

impl AuditRecord {
    pub(super) fn run_sandbox(spec: &PodSandboxSpec) -> Self {
        Self {
            network_mode: Some((&spec.network).into()),
            ..Self::new(RuntimeOperation::RunPodSandbox).in_sandbox(&spec.identity)
        }
    }

    /// `identity` and `network` are what the runtime reports, if it does.
    pub(super) fn change_sandbox(
        change: SandboxChange,
        id: &SandboxId,
        identity: Option<&SandboxIdentity>,
        network: Option<NetworkMode>,
    ) -> Self {
        let record = Self::new(match change {
            SandboxChange::Stop => RuntimeOperation::StopPodSandbox,
            SandboxChange::Remove => RuntimeOperation::RemovePodSandbox,
        });
        Self {
            sandbox_id: Some(id.clone()),
            network_mode: network,
            ..match identity {
                Some(identity) => record.in_sandbox(identity),
                None => record,
            }
        }
    }

    /// `network` is the mode that the container gets, as reported for its sandbox.
    pub(super) fn create_container(
        sandbox_id: &SandboxId,
        sandbox: &SandboxIdentity,
        network: NetworkMode,
        spec: &ContainerSpec,
    ) -> Self {
        // Without `..`, so that a new field needs a decision here.
        let ContainerSpec {
            name,
            attempt,
            image,
            command: _,
            args: _,
            env: _,
            working_dir: _,
            root_filesystem,
            added_capabilities,
            user: _,
            resources: _,
        } = spec;
        let writable = match root_filesystem {
            RootFilesystem::ReadOnly => None,
            RootFilesystem::Writable => Some("writable_root_filesystem"),
        };
        let capabilities = added_capabilities
            .iter()
            .map(|capability| match capability {
                AddedCapability::NetBindService => "net_bind_service",
            });
        Self {
            sandbox_id: Some(sandbox_id.clone()),
            image_id: Some(image.clone()),
            container_name: Some(valid_or_hidden(spec.validate().is_ok(), name)),
            container_attempt: Some(*attempt),
            network_mode: Some(network),
            opt_outs: writable.into_iter().chain(capabilities).collect(),
            ..Self::new(RuntimeOperation::CreateContainer).in_sandbox(sandbox)
        }
    }

    /// `sandbox` is the container's sandbox as the runtime reports it, if it does.
    pub(super) fn change_container(
        change: ContainerChange,
        id: &ContainerId,
        sandbox: Option<(&SandboxId, &SandboxIdentity)>,
    ) -> Self {
        let record = Self::new(match change {
            ContainerChange::Start => RuntimeOperation::StartContainer,
            ContainerChange::Stop => RuntimeOperation::StopContainer,
            ContainerChange::Remove => RuntimeOperation::RemoveContainer,
        });
        Self {
            container_id: Some(id.clone()),
            sandbox_id: sandbox.map(|(id, _)| id.clone()),
            ..match sandbox {
                Some((_, identity)) => record.in_sandbox(identity),
                None => record,
            }
        }
    }

    /// Adds what the status of one of our containers says. That status is already validated
    /// and does not name the container's sandbox.
    pub(super) fn describing(self, status: &crate::runtime::ContainerStatus) -> Self {
        Self {
            namespace: Some(status.workload.namespace.clone()),
            name: Some(status.workload.name.clone()),
            uid: Some(status.workload.uid.clone()),
            container_name: Some(status.name.clone()),
            container_attempt: Some(status.attempt),
            image_id: status.image_id.clone(),
            ..self
        }
    }

    pub(super) fn remove_image(
        image: &NormalizedImageRef,
        id: &ImageId,
        actor: &str,
        reason: &str,
    ) -> Self {
        Self {
            image: Some(image.canonical.clone()),
            image_id: Some(id.clone()),
            actor: Some(sanitize_runtime_detail(actor)),
            reason: Some(sanitize_runtime_detail(reason)),
            ..Self::new(RuntimeOperation::RemoveImage)
        }
    }

    fn in_sandbox(self, identity: &SandboxIdentity) -> Self {
        let valid = identity.validate().is_ok();
        let SandboxIdentity {
            namespace,
            name,
            uid,
            attempt,
        } = identity;
        Self {
            namespace: Some(valid_or_hidden(valid, namespace)),
            name: Some(valid_or_hidden(valid, name)),
            uid: Some(valid_or_hidden(valid, uid)),
            attempt: Some(*attempt),
            ..self
        }
    }
}

fn valid_or_hidden(valid: bool, name: &str) -> String {
    if valid { name } else { INVALID }.to_owned()
}

/// A change that has started. Logs a result even if the future is dropped.
struct Running {
    record: AuditRecord,
    started: Instant,
    finished: bool,
}

impl Running {
    fn log_result(&self, error: Option<&RuntimeError>) {
        let duration_ms = self.duration_ms();
        let Some(error) = error else {
            log!(
                INFO,
                &self.record,
                outcome = "succeeded",
                duration_ms,
                "container runtime change finished"
            );
            return;
        };
        let outcome = if matches!(error, RuntimeError::OutcomeUnknown { .. }) {
            "unknown"
        } else {
            "failed"
        };
        log!(
            WARN,
            &self.record,
            outcome,
            category = error.category(),
            duration_ms,
            "container runtime change finished"
        );
    }

    fn duration_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.finished {
            log!(
                WARN,
                &self.record,
                outcome = "abandoned",
                category = "outcome_unknown",
                duration_ms = self.duration_ms(),
                "the caller gave up on a container runtime change"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::time::Duration;

    use tracing::Level;

    use super::*;
    use crate::cri::testing::{LogCapture, LogEvent};
    use crate::secret::SecretString;
    use crate::spec::{DnsConfig, SandboxNetwork};

    type TestResult = Result<(), Box<dyn Error>>;

    const MARK: &str = "hunter2XYZ";
    const UID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    /// Every field that an event may have. A new one needs a decision here.
    const FIELDS: [&str; 19] = [
        "actor",
        "attempt",
        "category",
        "container_attempt",
        "container_id",
        "container_name",
        "duration_ms",
        "image",
        "image_id",
        "message",
        "name",
        "namespace",
        "network_mode",
        "operation",
        "opt_outs",
        "outcome",
        "reason",
        "sandbox_id",
        "uid",
    ];

    fn identity() -> SandboxIdentity {
        SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: UID.to_owned(),
            attempt: 3,
        }
    }

    fn image_ref() -> NormalizedImageRef {
        NormalizedImageRef {
            canonical: "registry.example/app:v1".to_owned(),
        }
    }

    /// A container with the marker in every field that takes free text.
    fn container() -> RuntimeResult<ContainerSpec> {
        let mut spec = ContainerSpec::new("proxy", 4, ImageId::new(image_id())?);
        spec.command = vec![MARK.to_owned()];
        spec.args = vec![format!("--password={MARK}"), MARK.to_owned()];
        spec.env = BTreeMap::from([(MARK.to_owned(), SecretString::new(MARK))]);
        spec.working_dir = Some(format!("/{MARK}"));
        spec.root_filesystem = RootFilesystem::Writable;
        spec.added_capabilities
            .insert(AddedCapability::NetBindService);
        Ok(spec)
    }

    fn image_id() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    /// The fields of an event without the ones that every test has.
    fn shown(event: &LogEvent) -> Vec<(&str, &str)> {
        event
            .fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .filter(|(name, _)| !["message", "duration_ms"].contains(name))
            .collect()
    }

    fn failed(detail: &str) -> RuntimeError {
        RuntimeError::Internal {
            detail: detail.to_owned(),
        }
    }

    #[tokio::test]
    async fn audit_record_has_no_secret_fields() -> TestResult {
        let sandbox_id = SandboxId::new("b".repeat(64))?;
        let container_id = ContainerId::new("c".repeat(64))?;
        let mut sandbox = PodSandboxSpec::new(identity(), 1, MARK);
        sandbox.runtime_handler = Some(MARK.to_owned());
        sandbox.dns = Some(DnsConfig {
            searches: vec![MARK.to_owned()],
            ..DnsConfig::default()
        });
        let mut foreign = identity();
        foreign.name = format!("password={MARK}\n");
        let mut misnamed = container()?;
        misnamed.name = MARK.to_owned();

        let records = [
            AuditRecord::pull_image(&image_ref()),
            AuditRecord::remove_image(
                &image_ref(),
                &ImageId::new(image_id())?,
                &format!("alice Bearer {MARK}"),
                &format!("password={MARK}"),
            ),
            AuditRecord::run_sandbox(&sandbox),
            AuditRecord::change_sandbox(
                SandboxChange::Stop,
                &sandbox_id,
                Some(&foreign),
                Some(NetworkMode::Pod),
            ),
            AuditRecord::change_sandbox(SandboxChange::Remove, &sandbox_id, None, None),
            AuditRecord::create_container(
                &sandbox_id,
                &identity(),
                NetworkMode::Pod,
                &container()?,
            ),
            AuditRecord::create_container(&sandbox_id, &foreign, NetworkMode::Host, &misnamed),
            AuditRecord::change_container(
                ContainerChange::Start,
                &container_id,
                Some((&sandbox_id, &foreign)),
            ),
            AuditRecord::change_container(ContainerChange::Stop, &container_id, None),
            AuditRecord::change_container(ContainerChange::Remove, &container_id, None),
        ];
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        for record in records {
            assert!(record.operation.mutates());
            let change = async { Err::<(), _>(failed(MARK)) };
            let result = record.run(change, |()| NewObject::None).await;
            assert!(result.is_err());

            let events = logs.take();
            assert_eq!(events.len(), 2, "{events:?}");
            for event in &events {
                assert_eq!(event.target, "rustora::cri::audit");
                for name in event.fields.keys() {
                    assert!(FIELDS.contains(&name.as_str()), "{name}");
                }
            }
            assert!(!format!("{events:?}").contains(MARK), "{events:?}");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn start_and_result_have_the_agreed_fields() -> TestResult {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let sandbox_id = SandboxId::new("b".repeat(64))?;
        let container_id = ContainerId::new("c".repeat(64))?;
        let record = AuditRecord::create_container(
            &sandbox_id,
            &identity(),
            NetworkMode::Host,
            &container()?,
        );
        let created = container_id.clone();
        let change = async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            Ok(created)
        };
        let result = record
            .run(change, |id| NewObject::Container(id.clone()))
            .await;
        assert_eq!(result.as_ref(), Ok(&container_id));

        let events = logs.take();
        let [start, end] = events.as_slice() else {
            return Err(format!("{events:?}").into());
        };
        let image_id = image_id();
        let mut expected = vec![
            ("attempt", "3"),
            ("container_attempt", "4"),
            ("container_name", "proxy"),
            ("image_id", image_id.as_str()),
            ("name", "web"),
            ("namespace", "default"),
            ("network_mode", "host"),
            ("operation", "create_container"),
            ("opt_outs", "writable_root_filesystem,net_bind_service"),
            ("sandbox_id", sandbox_id.as_str()),
            ("uid", UID),
        ];
        assert_eq!(start.level, Level::INFO);
        assert_eq!(shown(start), expected);
        assert_eq!(start.field("duration_ms"), None);

        expected.insert(2, ("container_id", container_id.as_str()));
        expected.insert(10, ("outcome", "succeeded"));
        assert_eq!(end.level, Level::INFO);
        assert_eq!(shown(end), expected);
        assert_eq!(end.field("duration_ms"), Some("1500"));
        Ok(())
    }

    #[tokio::test]
    async fn result_table() -> TestResult {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let id = SandboxId::new("b".repeat(64))?;
        let mut host = PodSandboxSpec::new(identity(), 1, "web-0");
        host.network = SandboxNetwork::HostNetwork;
        for (result, level, outcome, category, sandbox_id) in [
            (
                Ok(id.clone()),
                Level::INFO,
                "succeeded",
                None,
                Some(id.as_str()),
            ),
            (
                Err(failed("text")),
                Level::WARN,
                "failed",
                Some("internal"),
                None,
            ),
            (
                Err(RuntimeError::OutcomeUnknown {
                    operation: RuntimeOperation::RunPodSandbox,
                    subject: "web".to_owned(),
                }),
                Level::WARN,
                "unknown",
                Some("outcome_unknown"),
                None,
            ),
        ] {
            let change = std::future::ready(result.clone());
            let returned = AuditRecord::run_sandbox(&host)
                .run(change, |id| NewObject::Sandbox(id.clone()))
                .await;
            assert_eq!(returned, result);
            let events = logs.take();
            let end = events.last().ok_or("no result")?;
            assert_eq!(end.level, level);
            assert_eq!(end.field("outcome"), Some(outcome));
            assert_eq!(end.field("category"), category);
            assert_eq!(end.field("sandbox_id"), sandbox_id);
            assert_eq!(end.field("network_mode"), Some("host"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn removal_shows_actor_and_reason() -> TestResult {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        AuditRecord::remove_image(
            &image_ref(),
            &ImageId::new(image_id())?,
            "alice",
            "disk is full",
        )
        .run(std::future::ready(Ok(())), |()| NewObject::None)
        .await?;
        for event in logs.take() {
            assert_eq!(event.field("actor"), Some("alice"));
            assert_eq!(event.field("reason"), Some("disk is full"));
            assert_eq!(event.field("image"), Some("registry.example/app:v1"));
            assert_eq!(event.field("image_id"), Some(image_id().as_str()));
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_change_leaves_a_trace() -> TestResult {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let change = || {
            AuditRecord::pull_image(&image_ref())
                .run(std::future::pending::<RuntimeResult<()>>(), |()| {
                    NewObject::None
                })
        };

        drop(change());
        assert_eq!(logs.take().len(), 0, "nothing was started");

        let timeout = Duration::from_millis(250);
        assert!(tokio::time::timeout(timeout, change()).await.is_err());
        let events = logs.take();
        let [start, end] = events.as_slice() else {
            return Err(format!("{events:?}").into());
        };
        assert_eq!(start.field("outcome"), None);
        assert_eq!(end.target, TARGET);
        assert_eq!(end.level, Level::WARN);
        assert_eq!(end.field("operation"), Some("pull_image"));
        assert_eq!(end.field("image"), Some("registry.example/app:v1"));
        assert_eq!(end.field("outcome"), Some("abandoned"));
        assert_eq!(end.field("category"), Some("outcome_unknown"));
        assert_eq!(end.field("duration_ms"), Some("250"));
        Ok(())
    }
}
