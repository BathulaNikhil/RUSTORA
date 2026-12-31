//! Interprets what the runtime says about sandboxes and containers (`G2E-DEC-15` to
//! `G2E-DEC-17`).
//!
//! Pure functions, so every rule is tested without a runtime. All text that leaves this module
//! is validated or sanitized. Nothing about a foreign object leaves it, except its ID, its state
//! and the IDs of its image, and those only for the checks inside this crate.

use std::time::{Duration, SystemTime};

use super::operation::RuntimeOperation;
use super::ownership::{
    NotOurs, OwnedContainer, OwnedSandbox, owned_container, owned_sandbox, workload_of,
};
use super::proto;
use super::sanitize::sanitize_runtime_detail;
use super::security::NetworkMode;
use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::{
    ContainerState, ContainerStatus, ContainerSummary, SandboxState, SandboxStatus,
};
use crate::spec::{ContainerId, ImageId, SandboxId, SandboxIdentity};

/// One of our sandboxes, with what only the adapter needs to know about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InspectedSandbox {
    pub(super) status: SandboxStatus,
    /// `None` when the runtime reports no mode, or one that RUSTORA never asks for.
    pub(super) network: Option<NetworkMode>,
    /// As the runtime reports it. Only for comparison, never for output.
    pub(super) runtime_handler: String,
}

/// Any container of the runtime, also one of a stranger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AnyContainer {
    /// `None` when the runtime reported something that is not a complete ID.
    pub(super) id: Option<ContainerId>,
    pub(super) state: ContainerState,
    /// The images that it uses. Empty means not known, and not that it uses none.
    pub(super) image_ids: Vec<ImageId>,
    /// `None` when it is not ours.
    pub(super) ours: Option<ContainerSummary>,
}

/// Everything that identifies one container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ContainerIdentity<'a> {
    pub(super) sandbox_id: &'a SandboxId,
    pub(super) sandbox: &'a SandboxIdentity,
    pub(super) name: &'a str,
    pub(super) attempt: u32,
}

/// The objects with exactly one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Matches<T> {
    None,
    One(T),
    /// At least two. Nobody can tell which one is meant, so none of them may be changed.
    Several(Vec<T>),
}

impl<T> From<Vec<T>> for Matches<T> {
    fn from(mut found: Vec<T>) -> Self {
        match (found.pop(), found.is_empty()) {
            (None, _) => Self::None,
            (Some(only), true) => Self::One(only),
            (Some(last), false) => {
                found.push(last);
                Self::Several(found)
            }
        }
    }
}

/// Reads the answer to a status request for the sandbox `id`.
pub(super) fn sandbox_status(
    node: &str,
    id: &SandboxId,
    reply: proto::PodSandboxStatusResponse,
) -> RuntimeResult<InspectedSandbox> {
    let status = reply.status.ok_or_else(missing_status)?;
    require_same_id(id.as_str(), &status.id)?;
    let OwnedSandbox {
        identity,
        generation,
    } = owned_sandbox(node, &status.labels, status.metadata.as_ref())
        .map_err(|reason| not_managed(id.as_str(), reason))?;
    Ok(InspectedSandbox {
        network: NetworkMode::reported(&status),
        runtime_handler: status.runtime_handler,
        status: SandboxStatus {
            id: id.clone(),
            identity,
            generation,
            state: sandbox_state(status.state),
            created_at: timestamp(status.created_at),
        },
    })
}

/// Reads the answer to a status request for the container `id`.
pub(super) fn container_status(
    node: &str,
    id: &ContainerId,
    reply: proto::ContainerStatusResponse,
) -> RuntimeResult<ContainerStatus> {
    let status = reply.status.ok_or_else(missing_status)?;
    require_same_id(id.as_str(), &status.id)?;
    let OwnedContainer {
        workload,
        generation,
        name,
        attempt,
    } = owned_container(node, &status.labels, status.metadata.as_ref())
        .map_err(|reason| not_managed(id.as_str(), reason))?;
    let state = container_state(status.state);
    let finished_at = if state == ContainerState::Exited {
        timestamp(status.finished_at)
    } else {
        None
    };
    Ok(ContainerStatus {
        id: id.clone(),
        workload,
        generation,
        name,
        attempt,
        state,
        created_at: timestamp(status.created_at),
        started_at: timestamp(status.started_at),
        finished_at,
        // Without an end time the number is only the default of the protocol.
        exit_code: finished_at.map(|_| status.exit_code),
        image_ref: sanitize_runtime_detail(&status.image_ref),
        image_id: container_image_id(&status.image_id, &status.image_ref),
        reason: sanitize_runtime_detail(&status.reason),
        message: sanitize_runtime_detail(&status.message),
    })
}

/// Keeps our own sandboxes, whatever the runtime made of the filter.
pub(super) fn sandbox_list(node: &str, items: &[proto::PodSandbox]) -> Vec<SandboxStatus> {
    let entries = items.iter().map(|item| sandbox_entry(node, item));
    only_ours(RuntimeOperation::ListPodSandbox, entries)
}

/// Keeps our own containers, whatever the runtime made of the filter.
pub(super) fn container_list(
    node: &str,
    sandbox: Option<&SandboxId>,
    items: &[proto::Container],
) -> Vec<ContainerSummary> {
    let entries = items
        .iter()
        .filter(|item| may_be_in(sandbox, item))
        .map(|item| container_entry(node, item));
    only_ours(RuntimeOperation::ListContainers, entries)
}

/// Keeps every container that is, or could be, in the sandbox.
pub(super) fn any_containers(
    node: &str,
    sandbox: Option<&SandboxId>,
    items: &[proto::Container],
) -> Vec<AnyContainer> {
    items
        .iter()
        .filter(|item| may_be_in(sandbox, item))
        .map(|item| {
            let image = item.image.as_ref().map(|image| image.image.as_str());
            let mut image_ids: Vec<_> = [item.image_id.as_str(), &item.image_ref]
                .into_iter()
                .chain(image)
                .filter_map(|text| ImageId::new(text).ok())
                .collect();
            image_ids.sort();
            image_ids.dedup();
            AnyContainer {
                id: ContainerId::new(item.id.as_str()).ok(),
                state: container_state(item.state),
                image_ids,
                ours: container_entry(node, item).ok(),
            }
        })
        .collect()
}

/// Finds the sandboxes with exactly this identity.
///
/// # Errors
///
/// `RuntimeError::Internal` when there is one but its ID is unusable. Saying that there is none
/// would allow a second one.
pub(super) fn matching_sandboxes(
    node: &str,
    identity: &SandboxIdentity,
    items: &[proto::PodSandbox],
) -> RuntimeResult<Matches<SandboxStatus>> {
    let mut found = Vec::new();
    for item in items {
        let owned = owned_sandbox(node, &item.labels, item.metadata.as_ref());
        if owned.is_ok_and(|owned| owned.identity == *identity) {
            found.push(sandbox_entry(node, item).map_err(|_| unusable_id())?);
        }
    }
    Ok(found.into())
}

/// Finds the containers with exactly this identity. The same name in another sandbox, also in
/// an earlier one of the same workload, is another container.
///
/// # Errors
///
/// Like [`matching_sandboxes`].
pub(super) fn matching_containers(
    node: &str,
    wanted: &ContainerIdentity<'_>,
    items: &[proto::Container],
) -> RuntimeResult<Matches<ContainerSummary>> {
    let workload = workload_of(wanted.sandbox);
    let mut found = Vec::new();
    for item in items {
        let owned = owned_container(node, &item.labels, item.metadata.as_ref());
        let is_same = owned.is_ok_and(|owned| {
            owned.name == wanted.name
                && owned.attempt == wanted.attempt
                && owned.workload == workload
        });
        if is_same && may_be_in(Some(wanted.sandbox_id), item) {
            found.push(container_entry(node, item).map_err(|_| unusable_id())?);
        }
    }
    Ok(found.into())
}

fn sandbox_entry(node: &str, item: &proto::PodSandbox) -> Result<SandboxStatus, NotOurs> {
    let OwnedSandbox {
        identity,
        generation,
    } = owned_sandbox(node, &item.labels, item.metadata.as_ref())?;
    Ok(SandboxStatus {
        id: SandboxId::new(item.id.as_str()).map_err(|_| NotOurs::Malformed)?,
        identity,
        generation,
        state: sandbox_state(item.state),
        created_at: timestamp(item.created_at),
    })
}

fn container_entry(node: &str, item: &proto::Container) -> Result<ContainerSummary, NotOurs> {
    let OwnedContainer {
        workload,
        generation,
        name,
        attempt,
    } = owned_container(node, &item.labels, item.metadata.as_ref())?;
    Ok(ContainerSummary {
        id: ContainerId::new(item.id.as_str()).map_err(|_| NotOurs::Malformed)?,
        sandbox_id: SandboxId::new(item.pod_sandbox_id.as_str()).map_err(|_| NotOurs::Malformed)?,
        workload,
        generation,
        name,
        attempt,
        state: container_state(item.state),
        created_at: timestamp(item.created_at),
        image_ref: sanitize_runtime_detail(&item.image_ref),
        image_id: container_image_id(&item.image_id, &item.image_ref),
    })
}

/// The image ID of a container. containerd 1.7 and 2.0 leave `image_id` empty and put the ID
/// into `image_ref` of a list entry.
fn container_image_id(image_id: &str, image_ref: &str) -> Option<ImageId> {
    ImageId::new(image_id)
        .or_else(|_| ImageId::new(image_ref))
        .ok()
}

/// False only when the container is certainly in another sandbox.
fn may_be_in(sandbox: Option<&SandboxId>, item: &proto::Container) -> bool {
    sandbox.is_none_or(|sandbox| {
        SandboxId::new(item.pod_sandbox_id.as_str()).map_or(true, |found| found == *sandbox)
    })
}

/// Drops what is not ours. The runtime was asked not to send it, so that is worth a warning. It
/// has only numbers, because the names and labels of others are none of our business.
fn only_ours<T>(
    operation: RuntimeOperation,
    entries: impl Iterator<Item = Result<T, NotOurs>>,
) -> Vec<T> {
    let (mut foreign, mut malformed) = (0_usize, 0_usize);
    let ours = entries
        .filter_map(|entry| {
            match entry {
                Ok(entry) => return Some(entry),
                Err(NotOurs::Foreign) => foreign += 1,
                Err(NotOurs::Malformed) => malformed += 1,
            }
            None
        })
        .collect();
    if foreign + malformed > 0 {
        tracing::warn!(
            %operation,
            foreign,
            malformed,
            "the container runtime listed objects that are not ours; they were left out"
        );
    }
    ours
}

/// `None` for a number that CRI does not define. No state would be a safe guess.
fn sandbox_state(number: i32) -> Option<SandboxState> {
    Some(match proto::PodSandboxState::try_from(number).ok()? {
        proto::PodSandboxState::SandboxReady => SandboxState::Ready,
        proto::PodSandboxState::SandboxNotready => SandboxState::NotReady,
    })
}

fn container_state(number: i32) -> ContainerState {
    match proto::ContainerState::try_from(number) {
        Ok(proto::ContainerState::ContainerCreated) => ContainerState::Created,
        Ok(proto::ContainerState::ContainerRunning) => ContainerState::Running,
        Ok(proto::ContainerState::ContainerExited) => ContainerState::Exited,
        Ok(proto::ContainerState::ContainerUnknown) | Err(_) => ContainerState::Unknown,
    }
}

/// Nanoseconds since 1970. Zero means "not set", and containerd sends a negative number for a
/// time that it does not know.
fn timestamp(nanos: i64) -> Option<SystemTime> {
    let nanos = u64::try_from(nanos).ok().filter(|nanos| *nanos > 0)?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
}

/// A shortened ID can match another object, so only the same ID counts.
fn require_same_id(requested: &str, returned: &str) -> RuntimeResult<()> {
    if requested == returned {
        Ok(())
    } else {
        Err(broken_reply(
            "the runtime answered with the status of another object",
        ))
    }
}

fn not_managed(id: &str, reason: NotOurs) -> RuntimeError {
    if reason == NotOurs::Malformed {
        tracing::warn!(
            id,
            "an object has the labels of this node, but they are incomplete or contradict its \
             metadata; it is treated as foreign"
        );
    }
    RuntimeError::NotManaged {
        object: id.to_owned(),
    }
}

fn missing_status() -> RuntimeError {
    broken_reply("the runtime answered without a status")
}

fn unusable_id() -> RuntimeError {
    broken_reply("the runtime listed the requested object with an incomplete ID")
}

fn broken_reply(detail: &str) -> RuntimeError {
    RuntimeError::Internal {
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::cri::ownership::{Labels, labels_for_container, labels_for_sandbox};
    use crate::cri::testing::LogCapture;
    use crate::spec::PodSandboxSpec;

    type TestResult = Result<(), Box<dyn Error>>;

    const NODE: &str = "worker-01";
    const MARK: &str = "hunter2XYZ";
    const NANOS: i64 = 1_766_000_000_000_000_000;

    fn spec() -> PodSandboxSpec {
        let identity = SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            attempt: 1,
        };
        PodSandboxSpec::new(identity, 7, "web-0")
    }

    fn id(digit: char) -> String {
        digit.to_string().repeat(64)
    }

    fn time(nanos: i64) -> Option<SystemTime> {
        let nanos = u64::try_from(nanos).ok()?;
        Some(SystemTime::UNIX_EPOCH + Duration::from_nanos(nanos))
    }

    fn sandbox_metadata() -> proto::PodSandboxMetadata {
        let identity = spec().identity;
        proto::PodSandboxMetadata {
            name: identity.name,
            uid: identity.uid,
            namespace: identity.namespace,
            attempt: identity.attempt,
        }
    }

    fn sandbox_item(digit: char) -> proto::PodSandbox {
        proto::PodSandbox {
            id: id(digit),
            metadata: Some(sandbox_metadata()),
            created_at: NANOS,
            labels: labels_for_sandbox(NODE, &spec()),
            ..proto::PodSandbox::default()
        }
    }

    fn container_item(digit: char) -> proto::Container {
        proto::Container {
            id: id(digit),
            pod_sandbox_id: id('a'),
            metadata: Some(proto::ContainerMetadata {
                name: "proxy".to_owned(),
                attempt: 3,
            }),
            image_ref: format!("sha256:{}", id('e')),
            created_at: NANOS,
            labels: labels_for_container(NODE, &spec(), "proxy"),
            ..proto::Container::default()
        }
    }

    /// An exited container.
    fn exited() -> proto::ContainerStatus {
        proto::ContainerStatus {
            id: id('c'),
            metadata: container_item('c').metadata,
            state: 2,
            created_at: NANOS,
            started_at: NANOS + 1000,
            finished_at: NANOS + 2000,
            exit_code: 7,
            labels: container_item('c').labels,
            ..proto::ContainerStatus::default()
        }
    }

    fn read_container(status: proto::ContainerStatus) -> RuntimeResult<ContainerStatus> {
        let reply = proto::ContainerStatusResponse {
            status: Some(status),
            ..proto::ContainerStatusResponse::default()
        };
        container_status(NODE, &ContainerId::new(id('c'))?, reply)
    }

    fn sandbox_reply(change: impl FnOnce(&mut proto::PodSandboxStatus)) -> SandboxReply {
        let mut status = proto::PodSandboxStatus {
            id: id('a'),
            metadata: Some(sandbox_metadata()),
            created_at: NANOS,
            labels: labels_for_sandbox(NODE, &spec()),
            ..proto::PodSandboxStatus::default()
        };
        change(&mut status);
        proto::PodSandboxStatusResponse {
            status: Some(status),
            ..SandboxReply::default()
        }
    }

    type SandboxReply = proto::PodSandboxStatusResponse;

    fn read_sandbox(reply: SandboxReply) -> RuntimeResult<InspectedSandbox> {
        sandbox_status(NODE, &SandboxId::new(id('a'))?, reply)
    }

    // The numbers are those of the protocol and not of the generated code.
    #[test]
    fn container_state_table() -> TestResult {
        for (number, state) in [
            (0, ContainerState::Created),
            (1, ContainerState::Running),
            (2, ContainerState::Exited),
            (3, ContainerState::Unknown),
        ] {
            let mut status = exited();
            status.state = number;
            assert_eq!(read_container(status)?.state, state, "{number}");

            let mut item = container_item('c');
            item.state = number;
            let listed = container_list(NODE, None, std::slice::from_ref(&item));
            assert_eq!(listed.first().map(|entry| entry.state), Some(state));
            let any = any_containers(NODE, None, &[item]);
            assert_eq!(any.first().map(|entry| entry.state), Some(state));
        }
        Ok(())
    }

    #[test]
    fn sandbox_state_table() -> TestResult {
        for (number, state) in [
            (0, Some(SandboxState::Ready)),
            (1, Some(SandboxState::NotReady)),
            (2, None),
            (-1, None),
            (i32::MAX, None),
        ] {
            let inspected = read_sandbox(sandbox_reply(|status| status.state = number))?;
            assert_eq!(inspected.status.state, state, "{number}");

            let mut item = sandbox_item('a');
            item.state = number;
            let listed = sandbox_list(NODE, &[item]);
            assert_eq!(listed.first().map(|entry| entry.state), Some(state));
        }
        Ok(())
    }

    #[test]
    fn unknown_state_number_is_unknown() -> TestResult {
        for number in [4, 99, -1, i32::MIN, i32::MAX] {
            let mut status = exited();
            status.state = number;
            let status = read_container(status)?;
            assert_eq!(status.state, ContainerState::Unknown, "{number}");
            // It may still run, so there is no result yet.
            assert_eq!((status.finished_at, status.exit_code), (None, None));
        }
        Ok(())
    }

    #[test]
    fn missing_status_message_is_an_error() -> TestResult {
        let container = container_status(
            NODE,
            &ContainerId::new(id('c'))?,
            proto::ContainerStatusResponse::default(),
        );
        let sandbox = read_sandbox(SandboxReply::default());
        assert_eq!(container, Err(missing_status()));
        assert_eq!(sandbox, Err(missing_status()));
        Ok(())
    }

    #[test]
    fn zero_timestamps_are_none() -> TestResult {
        // The last one is what Go makes of a time that was never set.
        for nanos in [0, -1, i64::MIN, -6_795_364_578_871_345_152] {
            let mut status = exited();
            (status.created_at, status.started_at, status.finished_at) = (nanos, nanos, nanos);
            let status = read_container(status)?;
            assert_eq!(
                (status.created_at, status.started_at, status.finished_at),
                (None, None, None),
                "{nanos}"
            );

            let inspected = read_sandbox(sandbox_reply(|status| status.created_at = nanos))?;
            assert_eq!(inspected.status.created_at, None);
            let mut item = container_item('c');
            item.created_at = nanos;
            let listed = container_list(NODE, None, &[item]);
            assert_eq!(listed.first().map(|entry| entry.created_at), Some(None));
        }
        let status = read_container(exited())?;
        assert_eq!(status.created_at, time(NANOS));
        assert_eq!(status.started_at, time(NANOS + 1000));
        assert_eq!(status.finished_at, time(NANOS + 2000));
        assert!(timestamp(i64::MAX).is_some());
        Ok(())
    }

    #[test]
    fn exit_code_only_when_exited() -> TestResult {
        for code in [0, 7, 137, -1] {
            for (state, finished_at, expected) in [
                (2, NANOS, Some(code)),
                (2, 0, None),
                (2, -1, None),
                (0, NANOS, None),
                (1, NANOS, None),
                (3, NANOS, None),
                (4, NANOS, None),
            ] {
                let status = read_container(proto::ContainerStatus {
                    state,
                    finished_at,
                    exit_code: code,
                    ..exited()
                })?;
                assert_eq!(status.exit_code, expected, "{state} {finished_at}");
                assert_eq!(status.finished_at.is_some(), expected.is_some());
            }
        }
        Ok(())
    }

    #[test]
    fn runtime_text_is_sanitized() -> TestResult {
        let dirty = format!("a\u{1b}[31m password={MARK} \u{e9}\n").repeat(100);
        let status = read_container(proto::ContainerStatus {
            image_ref: dirty.clone(),
            reason: dirty.clone(),
            message: dirty.clone(),
            ..exited()
        })?;
        for text in [&status.image_ref, &status.reason, &status.message] {
            assert!(!text.is_empty() && text.len() <= 512, "{}", text.len());
            assert!(!text.contains(MARK), "{text}");
            assert!(!text.contains(char::is_control), "{text:?}");
        }

        let digest = format!("docker.io/library/busybox@sha256:{}", id('d'));
        let status = read_container(proto::ContainerStatus {
            image_ref: digest.clone(),
            reason: "OOMKilled".to_owned(),
            ..exited()
        })?;
        assert_eq!(
            (status.image_ref, status.reason.as_str()),
            (digest, "OOMKilled")
        );
        Ok(())
    }

    #[test]
    fn returned_id_must_match() {
        for returned in [
            String::new(),
            id('b'),
            id('a').to_uppercase(),
            "a".repeat(63),
            "a".repeat(12),
        ] {
            let sandbox = read_sandbox(sandbox_reply(|status| status.id = returned.clone()));
            assert_eq!(category(&sandbox), "internal", "{returned}");
            let container = read_container(proto::ContainerStatus {
                id: returned,
                ..exited()
            });
            assert_eq!(category(&container), "internal");
        }
    }

    fn category<T>(result: &RuntimeResult<T>) -> &'static str {
        result.as_ref().err().map_or("ok", RuntimeError::category)
    }

    /// The labels of other objects may hold secrets.
    fn foreign_labels() -> Vec<Labels> {
        let secret = Labels::from([(MARK.to_owned(), MARK.to_owned())]);
        let ours = labels_for_container(NODE, &spec(), "proxy");
        let mut other_node = ours.clone();
        other_node.insert("io.rustora.node".to_owned(), format!("node-{MARK}"));
        let mut other_workload = ours;
        other_workload.insert("io.rustora.workload.name".to_owned(), MARK.to_owned());
        vec![Labels::new(), secret, other_node, other_workload]
    }

    #[test]
    fn status_of_foreign_objects_is_refused_without_details() {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        for labels in foreign_labels() {
            let sandbox = read_sandbox(sandbox_reply(|status| status.labels = labels.clone()));
            assert_eq!(sandbox, Err(RuntimeError::NotManaged { object: id('a') }));
            let container = read_container(proto::ContainerStatus {
                labels,
                message: MARK.to_owned(),
                ..exited()
            });
            assert_eq!(container, Err(RuntimeError::NotManaged { object: id('c') }));
        }
        let logs = logs.take();
        // Only the last labels claim to be ours.
        assert_eq!(logs.len(), 2, "{logs:?}");
        assert!(!format!("{logs:?}").contains(MARK), "{logs:?}");
    }

    #[test]
    fn lists_keep_ours_between_foreign_and_malformed_objects() {
        let logs = LogCapture::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let mut sandboxes = vec![sandbox_item('1')];
        let mut containers = vec![container_item('1')];
        for labels in foreign_labels() {
            sandboxes.push(proto::PodSandbox {
                labels: labels.clone(),
                ..sandbox_item('f')
            });
            containers.push(proto::Container {
                labels: labels.clone(),
                annotations: labels,
                ..container_item('f')
            });
        }
        sandboxes.push(proto::PodSandbox {
            id: MARK.to_owned(),
            ..sandbox_item('f')
        });
        containers.push(proto::Container {
            id: MARK.to_owned(),
            ..container_item('f')
        });
        containers.push(proto::Container {
            pod_sandbox_id: MARK.to_owned(),
            ..container_item('f')
        });
        sandboxes.push(sandbox_item('2'));
        containers.push(container_item('2'));

        let listed = sandbox_list(NODE, &sandboxes);
        let ids: Vec<_> = listed.iter().map(|entry| entry.id.to_string()).collect();
        assert_eq!(ids, [id('1'), id('2')]);
        let listed = container_list(NODE, None, &containers);
        let ids: Vec<_> = listed.iter().map(|entry| entry.id.to_string()).collect();
        assert_eq!(ids, [id('1'), id('2')]);

        let logs = logs.take();
        let counts: Vec<_> = logs
            .iter()
            .map(|event| (event.field("foreign"), event.field("malformed")))
            .collect();
        assert_eq!(
            counts,
            [(Some("3"), Some("2")), (Some("3"), Some("3"))],
            "{logs:?}"
        );
        assert!(!format!("{logs:?}").contains(MARK), "{logs:?}");

        assert_eq!(sandbox_list(NODE, &[]), []);
        assert_eq!(container_list(NODE, None, &[container_item('1')]).len(), 1);
    }

    #[test]
    fn list_entries_have_every_field() -> TestResult {
        assert_eq!(
            sandbox_list(NODE, &[sandbox_item('a')]),
            [SandboxStatus {
                id: SandboxId::new(id('a'))?,
                identity: spec().identity,
                generation: 7,
                state: Some(SandboxState::Ready),
                created_at: time(NANOS),
            }]
        );
        assert_eq!(
            container_list(NODE, None, &[container_item('c')]),
            [ContainerSummary {
                id: ContainerId::new(id('c'))?,
                sandbox_id: SandboxId::new(id('a'))?,
                workload: workload_of(&spec().identity),
                generation: 7,
                name: "proxy".to_owned(),
                attempt: 3,
                state: ContainerState::Created,
                created_at: time(NANOS),
                image_ref: format!("sha256:{}", id('e')),
                image_id: Some(ImageId::new(format!("sha256:{}", id('e')))?),
            }]
        );
        Ok(())
    }

    #[test]
    fn container_image_id_prefers_its_own_field() -> TestResult {
        let image = |digit| format!("sha256:{}", id(digit));
        assert_eq!(
            container_image_id(&image('a'), &image('b')),
            Some(ImageId::new(image('a'))?)
        );
        assert_eq!(
            container_image_id("", &image('b')),
            Some(ImageId::new(image('b'))?)
        );
        assert_eq!(
            container_image_id("", &format!("example.com/app@{}", image('c'))),
            None
        );
        let status = read_container(proto::ContainerStatus {
            image_id: image('a'),
            ..exited()
        })?;
        assert_eq!(status.image_id, Some(ImageId::new(image('a'))?));
        Ok(())
    }

    /// Stopping a sandbox kills what runs in it, so nothing in it may be overlooked.
    #[test]
    fn unfiltered_list_shows_foreign_and_malformed_containers() -> TestResult {
        let image = |digit| ImageId::new(format!("sha256:{}", id(digit)));
        let foreign = proto::Container {
            state: 1,
            labels: Labels::from([("app".to_owned(), MARK.to_owned())]),
            image: Some(proto::ImageSpec {
                image: "busybox:1.36".to_owned(),
                ..proto::ImageSpec::default()
            }),
            ..container_item('f')
        };
        let malformed = proto::Container {
            id: MARK.to_owned(),
            pod_sandbox_id: MARK.to_owned(),
            state: 99,
            image_ref: format!("busybox@sha256:{}", id('d')),
            ..container_item('f')
        };
        let elsewhere = proto::Container {
            pod_sandbox_id: id('b'),
            image: Some(proto::ImageSpec {
                image: format!("sha256:{}", id('d')),
                ..proto::ImageSpec::default()
            }),
            image_id: format!("sha256:{}", id('e')),
            ..container_item('9')
        };
        let items = [container_item('c'), foreign, malformed, elsewhere];

        let sandbox = SandboxId::new(id('a'))?;
        let inside = any_containers(NODE, Some(&sandbox), &items);
        let [ours, foreign, malformed] = inside.as_slice() else {
            return Err(format!("{inside:?}").into());
        };
        assert!(ours.ours.is_some());
        assert_eq!(foreign.id, Some(ContainerId::new(id('f'))?));
        assert_eq!(foreign.state, ContainerState::Running);
        assert_eq!(foreign.image_ids, [image('e')?]);
        assert_eq!(foreign.ours, None);
        // Nothing is known about it, and it says so.
        assert_eq!(
            *malformed,
            AnyContainer {
                id: None,
                state: ContainerState::Unknown,
                image_ids: vec![],
                ours: None,
            }
        );
        assert!(!format!("{inside:?}").contains(MARK), "{inside:?}");

        let all = any_containers(NODE, None, &items);
        assert_eq!(all.len(), 4);
        assert_eq!(
            all.last().map(|entry| entry.image_ids.as_slice()),
            Some([image('d')?, image('e')?].as_slice())
        );
        Ok(())
    }

    #[test]
    fn container_list_checks_the_sandbox_again() -> TestResult {
        let mut elsewhere = container_item('9');
        elsewhere.pod_sandbox_id = id('b');
        let items = [container_item('c'), elsewhere];
        for (sandbox, expected) in [('a', 'c'), ('b', '9')] {
            let sandbox = SandboxId::new(id(sandbox))?;
            let listed = container_list(NODE, Some(&sandbox), &items);
            let ids: Vec<_> = listed.iter().map(|entry| entry.id.to_string()).collect();
            assert_eq!(ids, [id(expected)]);
        }
        let nowhere = SandboxId::new(id('0'))?;
        assert_eq!(container_list(NODE, Some(&nowhere), &items), []);
        Ok(())
    }

    /// A sandbox whose labels and metadata agree, but on something else.
    fn sandbox_like(digit: char, change: impl FnOnce(&mut SandboxIdentity)) -> proto::PodSandbox {
        let mut spec = spec();
        change(&mut spec.identity);
        let labels = labels_for_sandbox(NODE, &spec);
        proto::PodSandbox {
            metadata: Some(proto::PodSandboxMetadata {
                name: spec.identity.name,
                uid: spec.identity.uid,
                namespace: spec.identity.namespace,
                attempt: spec.identity.attempt,
            }),
            labels,
            ..sandbox_item(digit)
        }
    }

    #[test]
    fn identity_lookup_ignores_near_matches() -> TestResult {
        let identity = spec().identity;
        let near = [
            sandbox_like('1', |identity| identity.attempt = 0),
            sandbox_like('2', |identity| identity.attempt = 11),
            sandbox_like('3', |identity| identity.name = "web-1".to_owned()),
            sandbox_like('4', |identity| identity.namespace = "default2".to_owned()),
            sandbox_like('5', |identity| {
                identity.uid = identity.uid.replace("0f8", "1f8");
            }),
            // Right metadata, but the labels of another node.
            proto::PodSandbox {
                labels: labels_for_sandbox("worker-02", &spec()),
                ..sandbox_item('6')
            },
            // Right labels, but other metadata.
            proto::PodSandbox {
                metadata: sandbox_like('7', |identity| identity.name = "x".to_owned()).metadata,
                ..sandbox_item('7')
            },
            proto::PodSandbox {
                metadata: None,
                ..sandbox_item('8')
            },
        ];
        assert_eq!(
            matching_sandboxes(NODE, &identity, &near)?,
            Matches::<SandboxStatus>::None
        );
        let mut items = near.to_vec();
        items.insert(3, sandbox_item('a'));
        let Matches::One(found) = matching_sandboxes(NODE, &identity, &items)? else {
            return Err("expected one match".into());
        };
        assert_eq!(found.id.to_string(), id('a'));

        items.push(sandbox_item('b'));
        let Matches::Several(found) = matching_sandboxes(NODE, &identity, &items)? else {
            return Err("expected several matches".into());
        };
        let ids: Vec<_> = found.iter().map(|entry| entry.id.to_string()).collect();
        assert_eq!(ids, [id('a'), id('b')]);
        Ok(())
    }

    #[test]
    fn container_lookup_ignores_near_matches() -> TestResult {
        let sandbox_id = SandboxId::new(id('a'))?;
        let identity = spec().identity;
        let wanted = ContainerIdentity {
            sandbox_id: &sandbox_id,
            sandbox: &identity,
            name: "proxy",
            attempt: 3,
        };
        let named = |digit, name: &str, attempt| proto::Container {
            metadata: Some(proto::ContainerMetadata {
                name: name.to_owned(),
                attempt,
            }),
            labels: labels_for_container(NODE, &spec(), name),
            ..container_item(digit)
        };
        let mut other_workload = spec();
        other_workload.identity.namespace = "other".to_owned();
        let near = [
            named('1', "proxy", 2),
            named('2', "proxy-1", 3),
            proto::Container {
                labels: labels_for_container(NODE, &other_workload, "proxy"),
                ..container_item('3')
            },
            proto::Container {
                labels: labels_for_container("worker-02", &spec(), "proxy"),
                ..container_item('4')
            },
            // The container of an earlier sandbox.
            proto::Container {
                pod_sandbox_id: id('b'),
                ..container_item('5')
            },
        ];
        assert_eq!(matching_containers(NODE, &wanted, &near)?, Matches::None);

        let mut items = near.to_vec();
        items.push(container_item('c'));
        let Matches::One(found) = matching_containers(NODE, &wanted, &items)? else {
            return Err("expected one match".into());
        };
        assert_eq!(found.id.to_string(), id('c'));
        items.push(container_item('d'));
        assert!(matches!(
            matching_containers(NODE, &wanted, &items)?,
            Matches::Several(found) if found.len() == 2
        ));
        Ok(())
    }

    /// "None" would lead to a duplicate.
    #[test]
    fn match_with_an_unusable_id_is_an_error() -> TestResult {
        let sandbox = proto::PodSandbox {
            id: "abc".to_owned(),
            ..sandbox_item('a')
        };
        let found = matching_sandboxes(NODE, &spec().identity, &[sandbox]);
        assert_eq!(found, Err(unusable_id()));

        let sandbox_id = SandboxId::new(id('a'))?;
        let identity = spec().identity;
        let wanted = ContainerIdentity {
            sandbox_id: &sandbox_id,
            sandbox: &identity,
            name: "proxy",
            attempt: 3,
        };
        let no_id = proto::Container {
            id: String::new(),
            ..container_item('c')
        };
        let no_sandbox = proto::Container {
            pod_sandbox_id: String::new(),
            ..container_item('c')
        };
        for item in [no_id, no_sandbox] {
            assert_eq!(
                matching_containers(NODE, &wanted, &[item]),
                Err(unusable_id())
            );
        }
        Ok(())
    }
}
