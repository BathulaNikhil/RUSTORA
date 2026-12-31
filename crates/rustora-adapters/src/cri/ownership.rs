//! Which sandboxes and containers belong to this node (`G2E-DEC-12`, `G2E-DEC-17`).
//!
//! An object is ours only if its labels name RUSTORA and this node, if all other RUSTORA labels
//! are complete and valid, and if they say the same as the CRI metadata. Everything else is
//! treated like the object of a stranger.
//!
//! Labels of strangers may hold secrets. Nothing here returns or logs them.

use std::collections::HashMap;

use rustora_core::validate_dns_label;

use super::proto;
use crate::runtime::WorkloadIdentity;
use crate::spec::{PodSandboxSpec, SandboxIdentity};

const MANAGED: &str = "io.rustora.managed";
const NODE: &str = "io.rustora.node";
const NAMESPACE: &str = "io.rustora.namespace";
const WORKLOAD_NAME: &str = "io.rustora.workload.name";
const WORKLOAD_UID: &str = "io.rustora.workload.uid";
const WORKLOAD_GENERATION: &str = "io.rustora.workload.generation";
const CONTAINER_NAME: &str = "io.rustora.container.name";

/// The only value of the managed label that counts.
const IS_MANAGED: &str = "true";

pub(super) type Labels = HashMap<String, String>;

/// Selects everything that claims to belong to this node.
pub(super) fn node_selector(node: &str) -> Labels {
    labels([(MANAGED, IS_MANAGED), (NODE, node)])
}

/// Selects the sandboxes of one workload. CRI cannot select by attempt.
pub(super) fn sandbox_selector(node: &str, identity: &SandboxIdentity) -> Labels {
    let mut selector = node_selector(node);
    selector.extend(labels([
        (NAMESPACE, identity.namespace.as_str()),
        (WORKLOAD_NAME, &identity.name),
        (WORKLOAD_UID, &identity.uid),
    ]));
    selector
}

/// Selects the containers with one name in the sandboxes of one workload.
pub(super) fn container_selector(node: &str, identity: &SandboxIdentity, name: &str) -> Labels {
    let mut selector = sandbox_selector(node, identity);
    selector.extend(labels([(CONTAINER_NAME, name)]));
    selector
}

/// Selects any combination of this node's objects.
pub(super) fn scope_selector(
    node: &str,
    namespace: Option<&str>,
    workload: Option<&WorkloadIdentity>,
    container: Option<&str>,
) -> Labels {
    let mut selector = workload.map_or_else(
        || node_selector(node),
        |workload| sandbox_selector(node, &workload.as_identity()),
    );
    if let Some(namespace) = namespace {
        selector.insert(NAMESPACE.to_owned(), namespace.to_owned());
    }
    if let Some(container) = container {
        selector.insert(CONTAINER_NAME.to_owned(), container.to_owned());
    }
    selector
}

/// All labels of a new sandbox. The spec must be valid.
pub(super) fn labels_for_sandbox(node: &str, spec: &PodSandboxSpec) -> Labels {
    let mut all = sandbox_selector(node, &spec.identity);
    all.extend(labels([(
        WORKLOAD_GENERATION,
        spec.generation.to_string().as_str(),
    )]));
    all
}

/// All labels of a new container in the sandbox that was created from `spec`.
pub(super) fn labels_for_container(node: &str, spec: &PodSandboxSpec, name: &str) -> Labels {
    let mut all = labels_for_sandbox(node, spec);
    all.extend(labels([(CONTAINER_NAME, name)]));
    all
}

fn labels<const N: usize>(pairs: [(&str, &str); N]) -> Labels {
    pairs
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .into()
}

/// Why an object is not ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotOurs {
    /// It does not claim to be.
    Foreign,
    /// It claims to be, but it is incomplete, invalid or contradicts itself.
    Malformed,
}

/// What the labels and the metadata of one of our sandboxes agree on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OwnedSandbox {
    pub(super) identity: SandboxIdentity,
    pub(super) generation: u64,
}

/// What the labels and the metadata of one of our containers agree on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OwnedContainer {
    pub(super) workload: WorkloadIdentity,
    pub(super) generation: u64,
    pub(super) name: String,
    pub(super) attempt: u32,
}

/// Checks that a sandbox belongs to this node.
pub(super) fn owned_sandbox(
    node: &str,
    labels: &Labels,
    metadata: Option<&proto::PodSandboxMetadata>,
) -> Result<OwnedSandbox, NotOurs> {
    let (workload, generation) = owned_workload(node, labels)?;
    let metadata = metadata.ok_or(NotOurs::Malformed)?;
    let identity = SandboxIdentity {
        namespace: metadata.namespace.clone(),
        name: metadata.name.clone(),
        uid: metadata.uid.clone(),
        attempt: metadata.attempt,
    };
    // We never give a sandbox the label of a container.
    if workload != workload_of(&identity) || labels.contains_key(CONTAINER_NAME) {
        return Err(NotOurs::Malformed);
    }
    Ok(OwnedSandbox {
        identity,
        generation,
    })
}

/// Checks that a container belongs to this node.
pub(super) fn owned_container(
    node: &str,
    labels: &Labels,
    metadata: Option<&proto::ContainerMetadata>,
) -> Result<OwnedContainer, NotOurs> {
    let (workload, generation) = owned_workload(node, labels)?;
    let metadata = metadata.ok_or(NotOurs::Malformed)?;
    let name = labels.get(CONTAINER_NAME).ok_or(NotOurs::Malformed)?;
    if *name != metadata.name || validate_dns_label(name, "name").is_err() {
        return Err(NotOurs::Malformed);
    }
    Ok(OwnedContainer {
        workload,
        generation,
        name: name.clone(),
        attempt: metadata.attempt,
    })
}

pub(super) fn workload_of(identity: &SandboxIdentity) -> WorkloadIdentity {
    WorkloadIdentity {
        namespace: identity.namespace.clone(),
        name: identity.name.clone(),
        uid: identity.uid.clone(),
    }
}

/// The part of the check that is the same for sandboxes and containers.
fn owned_workload(node: &str, labels: &Labels) -> Result<(WorkloadIdentity, u64), NotOurs> {
    let label = |key: &str| labels.get(key).map(String::as_str);
    if label(MANAGED) != Some(IS_MANAGED) || label(NODE) != Some(node) {
        return Err(NotOurs::Foreign);
    }
    let text = |key: &str| label(key).map(str::to_owned).ok_or(NotOurs::Malformed);
    let identity = SandboxIdentity {
        namespace: text(NAMESPACE)?,
        name: text(WORKLOAD_NAME)?,
        uid: text(WORKLOAD_UID)?,
        attempt: 0,
    };
    identity.validate().map_err(|_| NotOurs::Malformed)?;
    let generation = label(WORKLOAD_GENERATION)
        .and_then(parse_generation)
        .ok_or(NotOurs::Malformed)?;
    Ok((workload_of(&identity), generation))
}

/// Accepts only the text that [`labels_for_sandbox`] writes, so not `01` or `+1`.
fn parse_generation(text: &str) -> Option<u64> {
    text.parse()
        .ok()
        .filter(|generation: &u64| *generation >= 1 && generation.to_string() == text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_NAME: &str = "worker-01";
    const UID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    /// Every label of a sandbox. A container has one more.
    const SANDBOX_LABELS: [&str; 6] = [
        "io.rustora.managed",
        "io.rustora.node",
        "io.rustora.namespace",
        "io.rustora.workload.name",
        "io.rustora.workload.uid",
        "io.rustora.workload.generation",
    ];

    fn spec() -> PodSandboxSpec {
        let identity = SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web.example".to_owned(),
            uid: UID.to_owned(),
            attempt: 2,
        };
        PodSandboxSpec::new(identity, 7, "web")
    }

    fn sandbox_metadata() -> proto::PodSandboxMetadata {
        proto::PodSandboxMetadata {
            name: "web.example".to_owned(),
            uid: UID.to_owned(),
            namespace: "default".to_owned(),
            attempt: 2,
        }
    }

    fn container_metadata() -> proto::ContainerMetadata {
        proto::ContainerMetadata {
            name: "proxy".to_owned(),
            attempt: 3,
        }
    }

    fn sandbox(labels: &Labels) -> Result<OwnedSandbox, NotOurs> {
        owned_sandbox(NODE_NAME, labels, Some(&sandbox_metadata()))
    }

    fn container(labels: &Labels) -> Result<OwnedContainer, NotOurs> {
        owned_container(NODE_NAME, labels, Some(&container_metadata()))
    }

    /// Checks a sandbox and a container after the same change to their labels.
    fn verdicts(change: impl Fn(&mut Labels)) -> [Result<(), NotOurs>; 2] {
        let mut of_sandbox = labels_for_sandbox(NODE_NAME, &spec());
        let mut of_container = labels_for_container(NODE_NAME, &spec(), "proxy");
        change(&mut of_sandbox);
        change(&mut of_container);
        [
            sandbox(&of_sandbox).map(drop),
            container(&of_container).map(drop),
        ]
    }

    #[test]
    fn labels_are_the_agreed_ones() {
        let expected = Labels::from(
            [
                ("io.rustora.managed", "true"),
                ("io.rustora.node", "worker-01"),
                ("io.rustora.namespace", "default"),
                ("io.rustora.workload.name", "web.example"),
                ("io.rustora.workload.uid", UID),
                ("io.rustora.workload.generation", "7"),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned())),
        );
        let of_sandbox = labels_for_sandbox(NODE_NAME, &spec());
        assert_eq!(of_sandbox, expected);

        let mut of_container = labels_for_container(NODE_NAME, &spec(), "proxy");
        assert_eq!(
            of_container.remove("io.rustora.container.name").as_deref(),
            Some("proxy")
        );
        assert_eq!(of_container, expected);
    }

    /// A selector with a label that we do not write would never find anything.
    #[test]
    fn selectors_are_part_of_the_labels() {
        let identity = &spec().identity;
        let of_sandbox = labels_for_sandbox(NODE_NAME, &spec());
        let of_container = labels_for_container(NODE_NAME, &spec(), "proxy");
        for (selector, all, count) in [
            (node_selector(NODE_NAME), &of_sandbox, 2),
            (sandbox_selector(NODE_NAME, identity), &of_sandbox, 5),
            (
                container_selector(NODE_NAME, identity, "proxy"),
                &of_container,
                6,
            ),
        ] {
            assert_eq!(selector.len(), count);
            for (key, value) in &selector {
                assert_eq!(all.get(key), Some(value), "{key}");
            }
        }
    }

    #[test]
    fn our_own_objects_are_recognized() {
        assert_eq!(
            sandbox(&labels_for_sandbox(NODE_NAME, &spec())),
            Ok(OwnedSandbox {
                identity: spec().identity,
                generation: 7,
            })
        );
        assert_eq!(
            container(&labels_for_container(NODE_NAME, &spec(), "proxy")),
            Ok(OwnedContainer {
                workload: workload_of(&spec().identity),
                generation: 7,
                name: "proxy".to_owned(),
                attempt: 3,
            })
        );
        // A label that we do not know changes nothing.
        let with_other = verdicts(|labels| {
            labels.insert("example.com/team".to_owned(), "a".to_owned());
        });
        assert_eq!(with_other, [Ok(()), Ok(())]);
    }

    #[test]
    fn foreign_node_label_is_not_managed() {
        for (key, values) in [
            (
                "io.rustora.node",
                ["", "worker-02", "worker-0", "worker-011", "WORKER-01"],
            ),
            ("io.rustora.managed", ["", "false", "True", "true ", "1"]),
        ] {
            for value in values {
                let changed = verdicts(|labels| {
                    labels.insert(key.to_owned(), value.to_owned());
                });
                assert_eq!(changed, [Err(NotOurs::Foreign); 2], "{key}={value:?}");
            }
            let removed = verdicts(|labels| {
                labels.remove(key);
            });
            assert_eq!(removed, [Err(NotOurs::Foreign); 2], "{key}");
        }
        assert_eq!(sandbox(&Labels::new()), Err(NotOurs::Foreign));
        assert_eq!(container(&Labels::new()), Err(NotOurs::Foreign));
    }

    #[test]
    fn missing_or_invalid_labels_are_malformed() {
        for key in SANDBOX_LABELS.iter().skip(2) {
            let removed = verdicts(|labels| {
                labels.remove(*key);
            });
            assert_eq!(removed, [Err(NotOurs::Malformed); 2], "{key}");
        }
        for value in [
            "",
            "0",
            "07",
            "+7",
            "-7",
            " 7",
            "7.0",
            "18446744073709551616",
        ] {
            let changed = verdicts(|labels| {
                labels.insert(
                    "io.rustora.workload.generation".to_owned(),
                    value.to_owned(),
                );
            });
            assert_eq!(changed, [Err(NotOurs::Malformed); 2], "{value:?}");
        }
        assert_eq!(parse_generation("18446744073709551615"), Some(u64::MAX));
    }

    /// Invalid names are refused even when labels and metadata agree on them.
    #[test]
    fn invalid_names_are_malformed() {
        let mut metadata = sandbox_metadata();
        metadata.uid = "../../etc".to_owned();
        let mut labels = labels_for_sandbox(NODE_NAME, &spec());
        labels.insert(WORKLOAD_UID.to_owned(), metadata.uid.clone());
        assert_eq!(
            owned_sandbox(NODE_NAME, &labels, Some(&metadata)),
            Err(NotOurs::Malformed)
        );

        let mut metadata = container_metadata();
        metadata.name = "a/b".to_owned();
        let labels = labels_for_container(NODE_NAME, &spec(), "a/b");
        assert_eq!(
            owned_container(NODE_NAME, &labels, Some(&metadata)),
            Err(NotOurs::Malformed)
        );
    }

    #[test]
    fn labels_that_contradict_the_metadata_are_malformed() {
        let labels = labels_for_sandbox(NODE_NAME, &spec());
        let changes: [fn(&mut proto::PodSandboxMetadata); 3] = [
            |metadata| metadata.namespace = "other".to_owned(),
            |metadata| metadata.name = "web".to_owned(),
            |metadata| metadata.uid = UID.replace('0', "1"),
        ];
        for change in changes {
            let mut metadata = sandbox_metadata();
            change(&mut metadata);
            assert_eq!(
                owned_sandbox(NODE_NAME, &labels, Some(&metadata)),
                Err(NotOurs::Malformed),
                "{metadata:?}"
            );
        }
        assert_eq!(
            owned_sandbox(NODE_NAME, &labels, None),
            Err(NotOurs::Malformed)
        );

        let of_container = labels_for_container(NODE_NAME, &spec(), "proxy");
        let mut other_name = container_metadata();
        other_name.name = "web".to_owned();
        for metadata in [None, Some(&other_name)] {
            assert_eq!(
                owned_container(NODE_NAME, &of_container, metadata),
                Err(NotOurs::Malformed)
            );
        }
        // Each kind with the labels of the other.
        assert_eq!(sandbox(&of_container), Err(NotOurs::Malformed));
        assert_eq!(container(&labels), Err(NotOurs::Malformed));
    }
}
