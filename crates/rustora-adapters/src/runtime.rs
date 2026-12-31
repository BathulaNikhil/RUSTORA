//! CRI container runtime adapter contract (`ADR-006`, `ADR-024`).
//!
//! Initial default target: `containerd` via CRI; adapter boundary preserved for `CRI-O`.
//! Offers discovery, probing, image operations and the lifecycle of sandboxes and containers.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::AdapterFuture;
use crate::cri::RuntimeOperation;
use crate::error::{RuntimeError, RuntimeResult, sanitize_runtime_detail};
use crate::secret::SecretString;
use crate::spec::{ContainerId, ImageId, SandboxId, SandboxIdentity};

/// Reported version and capability metadata from a CRI-compatible container runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeVersionInfo {
    pub runtime_name: String,
    pub runtime_version: String,
    pub runtime_api_version: String,
    /// The reply's `version` field, normally `0.1.0`. Recorded, but never used for a decision.
    pub kubelet_api_version: String,
    pub support: VersionSupport,
}

/// Whether the runtime version belongs to a release line that RUSTORA is written for. This is
/// information for operators. No feature depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VersionSupport {
    /// containerd 1.7.x or 2.0.x. Not a claim that this exact version was tested.
    WithinBaseline,
    /// Another release line, a pre-release, or text that is not a version.
    OutsideBaseline,
}

/// Registry credentials for one pull. They exist only in memory.
///
/// They cannot be serialized:
///
/// ```compile_fail,E0277
/// fn serialize<T: serde::Serialize>() {}
/// serialize::<rustora_adapters::RegistryAuth>();
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RegistryAuth {
    pub username: Option<String>,
    pub password: Option<SecretString>,
    /// Base64 form of `username:password`.
    pub auth: Option<SecretString>,
    pub server_address: Option<String>,
    pub identity_token: Option<SecretString>,
    pub registry_token: Option<SecretString>,
}

impl fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            username,
            password,
            auth,
            server_address,
            identity_token,
            registry_token,
        } = self;
        // The address is not validated yet and may contain `user:password@`.
        let server_address = server_address.as_deref().map(sanitize_runtime_detail);
        f.debug_struct("RegistryAuth")
            .field("username", username)
            .field("password", password)
            .field("auth", auth)
            .field("server_address", &server_address)
            .field("identity_token", identity_token)
            .field("registry_token", registry_token)
            .finish()
    }
}

/// Minimal OCI image reference requested for pull/verification.
///
/// It cannot be serialized, because it may contain credentials:
///
/// ```compile_fail,E0277
/// fn serialize<T: serde::Serialize>() {}
/// serialize::<rustora_adapters::ImageSpec>();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ImageSpec {
    pub image_reference: String,
    pub digest: Option<String>,
    pub auth: Option<RegistryAuth>,
}

impl fmt::Debug for ImageSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            image_reference,
            digest,
            auth,
        } = self;
        // The reference is not validated yet and may contain `user:password@`.
        f.debug_struct("ImageSpec")
            .field("image_reference", &sanitize_runtime_detail(image_reference))
            .field("digest", digest)
            .field("auth", auth)
            .finish()
    }
}

impl ImageSpec {
    #[must_use]
    pub fn new(image_reference: impl Into<String>) -> Self {
        Self {
            image_reference: image_reference.into(),
            digest: None,
            auth: None,
        }
    }
}

/// Explicit authorization to remove one image (`G2E-DEC-19`).
///
/// It has no default and no constant constructor, so a removal is always a deliberate call
/// that names the image, who asks for it and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRemovalAuthorization {
    pub(crate) expected_id: ImageId,
    pub(crate) actor: String,
    pub(crate) reason: String,
    pub(crate) accept_other_references: bool,
}

impl ImageRemovalAuthorization {
    /// Authorizes removing the image `expected_id`. The removal is refused if the reference
    /// names another image.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] when the actor or the reason is empty, longer
    /// than 256 bytes, or contains control characters.
    pub fn new(
        expected_id: ImageId,
        actor: impl Into<String>,
        reason: impl Into<String>,
    ) -> RuntimeResult<Self> {
        let (actor, reason) = (actor.into(), reason.into());
        for (field, value) in [("actor", &actor), ("reason", &reason)] {
            if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(RuntimeError::InvalidSpec {
                    detail: format!("image removal {field} must be 1 to 256 bytes of text"),
                });
            }
        }
        Ok(Self {
            expected_id,
            actor,
            reason,
            accept_other_references: false,
        })
    }

    /// Also accepts that the image loses its other names. Removing an image removes all of
    /// them.
    #[must_use]
    pub fn accepting_other_references(mut self) -> Self {
        self.accept_other_references = true;
        self
    }
}

/// One runtime readiness or health condition reported by CRI `Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeConditionInfo {
    pub condition_type: String,
    pub status: bool,
    pub reason: String,
    pub message: String,
}

/// Typed runtime status mapped from CRI `Status`. A condition that is not reported is false.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStatusInfo {
    pub runtime_ready: bool,
    pub network_ready: bool,
    pub conditions: Vec<RuntimeConditionInfo>,
    pub handlers: Vec<String>,
    /// The runtime can be told not to add groups from the image.
    pub supplemental_groups_policy: bool,
}

/// What is known about the runtime (`G2E-DEC-09`). Contains no text from the runtime.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RuntimeState {
    /// Not probed yet.
    #[default]
    Pending,
    /// No usable answer. `category` is a [`RuntimeError::category`].
    Unavailable { category: &'static str },
    /// This platform, CRI version or runtime cannot be used.
    Unsupported { category: &'static str },
    /// Connected and supported, but not fully ready. `reasons` is never empty.
    Degraded { reasons: Vec<DegradedReason> },
    /// `Version` and `Status` succeeded in the same probe, and the runtime and its network
    /// are ready.
    Ready,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradedReason {
    RuntimeNotReady,
    /// Only containers in the host network can run.
    NetworkNotReady,
}

/// Result of one probe: one `Version` call and, if that succeeded, one `Status` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeProbe {
    pub state: RuntimeState,
    pub runtime_ready: bool,
    pub network_ready: bool,
    /// Set when `Version` succeeded, even if `Status` failed.
    pub version: Option<RuntimeVersionInfo>,
    /// Conditions, handlers and features. Set when both calls succeeded.
    pub status: Option<RuntimeStatusInfo>,
    /// The calls that were made, in order.
    pub calls: Vec<ProbeCall>,
    /// How many connections to the runtime were opened so far, including this probe's.
    pub connections: u64,
}

/// Outcome of one call of a probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCall {
    pub operation: RuntimeOperation,
    /// `None` when the call succeeded.
    pub error: Option<RuntimeError>,
    pub elapsed: Duration,
}

/// Inspected image metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInfo {
    pub id: String,
    pub repo_tags: Vec<String>,
    pub repo_digests: Vec<String>,
    pub size_bytes: u64,
    /// The runtime protects the image from removal.
    pub pinned: bool,
}

/// What a pull proved about the image (`G2E-DEC-18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PullVerification {
    /// The requested digest is among the image's repository digests.
    Digest,
    /// Only the tag was resolved. A tag can be moved, so the content is not proven.
    TagOnly,
}

/// The image that a pull confirmed with the runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledImage {
    pub id: ImageId,
    /// The reference that was sent to the runtime.
    pub reference: String,
    /// The tag the caller wrote. It is kept for display and never verified.
    pub tag: Option<String>,
    pub verification: PullVerification,
}

/// Image filesystem usage reported by CRI `ImageFsInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageFilesystemInfo {
    pub mountpoint: String,
    pub used_bytes: Option<u64>,
    pub inodes_used: Option<u64>,
}

/// The workload that a sandbox or container belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkloadIdentity {
    pub namespace: String,
    pub name: String,
    pub uid: String,
}

/// State of a pod sandbox. The protocol has only these two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxState {
    Ready,
    NotReady,
}

/// State of a container. Says nothing about the health of what runs in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    Created,
    Running,
    Exited,
    /// The runtime does not know the state, or reported one that the protocol does not define.
    Unknown,
}

/// A pod sandbox of this node (`G2E-DEC-15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStatus {
    pub id: SandboxId,
    pub identity: SandboxIdentity,
    /// Generation of the workload that the sandbox was created for.
    pub generation: u64,
    /// `None` when the runtime reported a state that the protocol does not define.
    pub state: Option<SandboxState>,
    /// `None` when the runtime does not know it.
    pub created_at: Option<SystemTime>,
}

/// A container of this node (`G2E-DEC-15`). CRI does not say here which sandbox it is in.
/// [`ContainerSummary`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerStatus {
    pub id: ContainerId,
    pub workload: WorkloadIdentity,
    /// Generation of the workload that the container was created for.
    pub generation: u64,
    pub name: String,
    pub attempt: u32,
    pub state: ContainerState,
    pub created_at: Option<SystemTime>,
    pub started_at: Option<SystemTime>,
    /// Only set for an exited container.
    pub finished_at: Option<SystemTime>,
    /// Only set together with `finished_at`. An exited container without it ended in a way that
    /// the runtime does not know, which is not the same as exit code 0.
    pub exit_code: Option<i32>,
    /// The runtime's name for the image: a digest reference or an image ID. Sanitized.
    pub image_ref: String,
    /// The ID of the image on this node, when the runtime reports it directly. `None` when it
    /// reports only a digest reference, as the status of containerd 1.7 and 2.0 does. The
    /// entry of [`ContainerSummary`] then has the ID.
    pub image_id: Option<ImageId>,
    /// Sanitized.
    pub reason: String,
    /// Sanitized. The container may have influenced this text.
    pub message: String,
}

/// A container of this node, as it appears in a list. [`ContainerStatus`] has the details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSummary {
    pub id: ContainerId,
    pub sandbox_id: SandboxId,
    pub workload: WorkloadIdentity,
    /// Generation of the workload that the container was created for.
    pub generation: u64,
    pub name: String,
    pub attempt: u32,
    pub state: ContainerState,
    pub created_at: Option<SystemTime>,
    /// Like [`ContainerStatus::image_ref`].
    pub image_ref: String,
    /// Like [`ContainerStatus::image_id`].
    pub image_id: Option<ImageId>,
}

/// Capability discovery summary for the connected runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    pub version: RuntimeVersionInfo,
    pub status: RuntimeStatusInfo,
    pub features: BTreeMap<String, bool>,
    pub supplemental_groups_policy: bool,
}

/// Replaceable container runtime boundary (CRI gRPC contract).
pub trait ContainerRuntimeAdapter: Send + Sync + std::fmt::Debug {
    fn adapter_name(&self) -> &'static str;

    fn version(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeVersionInfo>>;

    fn runtime_status(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeStatusInfo>>;

    /// Asks for version and status under one probe deadline. An unusable runtime is a result
    /// and not an error. The only error is [`RuntimeError::Cancelled`], after `shutdown`.
    fn probe(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeProbe>>;

    fn capabilities(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeCapabilities>>;

    fn list_images(&self) -> AdapterFuture<'_, RuntimeResult<Vec<ImageInfo>>>;

    fn inspect_image<'a>(
        &'a self,
        image: &'a ImageSpec,
    ) -> AdapterFuture<'a, RuntimeResult<ImageInfo>>;

    /// Pulls an image and confirms it with the runtime. With a digest, the digest is verified.
    fn pull_image<'a>(
        &'a self,
        image: &'a ImageSpec,
    ) -> AdapterFuture<'a, RuntimeResult<PulledImage>>;

    fn remove_image<'a>(
        &'a self,
        image: &'a ImageSpec,
        authorization: ImageRemovalAuthorization,
    ) -> AdapterFuture<'a, RuntimeResult<()>>;

    fn image_fs_info(&self) -> AdapterFuture<'_, RuntimeResult<Vec<ImageFilesystemInfo>>>;

    /// Reads one sandbox of this node. The error is [`RuntimeError::NotFound`] when it does not
    /// exist and [`RuntimeError::NotManaged`] when it is not ours.
    fn pod_sandbox_status<'a>(
        &'a self,
        id: &'a SandboxId,
    ) -> AdapterFuture<'a, RuntimeResult<SandboxStatus>>;

    /// Lists the sandboxes of this node. Sandboxes of others are left out.
    fn list_pod_sandboxes(&self) -> AdapterFuture<'_, RuntimeResult<Vec<SandboxStatus>>>;

    /// Reads one container of this node. The error is [`RuntimeError::NotFound`] when it does
    /// not exist and [`RuntimeError::NotManaged`] when it is not ours.
    fn container_status<'a>(
        &'a self,
        id: &'a ContainerId,
    ) -> AdapterFuture<'a, RuntimeResult<ContainerStatus>>;

    /// Lists the containers of this node, in one sandbox or in all. Containers of others are
    /// left out, also when they are in a sandbox of this node.
    fn list_containers<'a>(
        &'a self,
        sandbox: Option<&'a SandboxId>,
    ) -> AdapterFuture<'a, RuntimeResult<Vec<ContainerSummary>>>;

    /// Reads one sandbox of this node with its runtime handler and network. Errors as for
    /// [`pod_sandbox_status`](Self::pod_sandbox_status).
    fn sandbox_details<'a>(
        &'a self,
        id: &'a SandboxId,
    ) -> AdapterFuture<'a, RuntimeResult<crate::inspection::SandboxDetails>>;

    /// Reads one container of this node together with its sandbox. Refused when the sandbox is
    /// not of this node or belongs to another workload.
    fn container_details<'a>(
        &'a self,
        id: &'a ContainerId,
    ) -> AdapterFuture<'a, RuntimeResult<crate::inspection::ContainerDetails>>;

    /// Lists the sandboxes of this node that match `filter`, oldest first.
    fn list_sandboxes_where<'a>(
        &'a self,
        filter: &'a crate::inspection::SandboxFilter,
    ) -> AdapterFuture<'a, RuntimeResult<Vec<SandboxStatus>>>;

    /// Lists the containers of this node that match `filter`, oldest first. A named sandbox
    /// that does not exist is [`RuntimeError::NotFound`], and a foreign one is
    /// [`RuntimeError::NotManaged`].
    fn list_containers_where<'a>(
        &'a self,
        filter: &'a crate::inspection::ContainerFilter,
    ) -> AdapterFuture<'a, RuntimeResult<Vec<ContainerSummary>>>;

    /// Creates and starts a sandbox. The call is never retried. A second call for an identity
    /// that already exists returns [`RuntimeError::AlreadyExists`] with the existing ID.
    fn run_pod_sandbox<'a>(
        &'a self,
        spec: &'a crate::spec::PodSandboxSpec,
    ) -> AdapterFuture<'a, RuntimeResult<SandboxId>>;

    /// Stops a sandbox of this node. Absent is success. Refused while a container is running,
    /// unknown, or not ours.
    fn stop_pod_sandbox<'a>(&'a self, id: &'a SandboxId) -> AdapterFuture<'a, RuntimeResult<()>>;

    /// Removes a sandbox of this node. Absent is success. The same refusal as stop.
    fn remove_pod_sandbox<'a>(&'a self, id: &'a SandboxId) -> AdapterFuture<'a, RuntimeResult<()>>;

    /// Creates a container in a ready sandbox of this node. `sandbox` is the spec that the
    /// sandbox was created with. Never retried. A second call for the same name and attempt in
    /// this sandbox returns [`RuntimeError::AlreadyExists`] with the existing ID.
    fn create_container<'a>(
        &'a self,
        sandbox_id: &'a SandboxId,
        sandbox: &'a crate::spec::PodSandboxSpec,
        spec: &'a crate::spec::ContainerSpec,
    ) -> AdapterFuture<'a, RuntimeResult<ContainerId>>;

    /// Starts a container that is `Created`. Any other state is refused. Never retried.
    fn start_container<'a>(&'a self, id: &'a ContainerId) -> AdapterFuture<'a, RuntimeResult<()>>;

    /// Stops a container, waiting `grace` whole seconds before killing it. Absent is success.
    fn stop_container<'a>(
        &'a self,
        id: &'a ContainerId,
        grace: Duration,
    ) -> AdapterFuture<'a, RuntimeResult<()>>;

    /// Removes a created or exited container. Running and unknown ones are refused. Absent is
    /// success.
    fn remove_container<'a>(&'a self, id: &'a ContainerId) -> AdapterFuture<'a, RuntimeResult<()>>;

    fn shutdown(&self) -> AdapterFuture<'_, RuntimeResult<()>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_auth_debug_hides_every_secret_field() {
        let secret = |text: &str| Some(SecretString::new(text));
        let auth = RegistryAuth {
            username: Some("alice".to_owned()),
            password: secret("password-hunter2"),
            auth: secret("auth-hunter2"),
            server_address: Some("https://bob:address-hunter2@registry.example".to_owned()),
            identity_token: secret("identity-hunter2"),
            registry_token: secret("registry-hunter2"),
        };
        let image = ImageSpec {
            auth: Some(auth.clone()),
            ..ImageSpec::new("bob:reference-hunter2@registry.example/app:v1")
        };
        for text in [
            format!("{auth:?}"),
            format!("{auth:#?}"),
            format!("{image:?}"),
            format!("{image:#?}"),
        ] {
            assert!(!text.contains("hunter2"), "{text}");
            assert!(text.contains("alice"), "{text}");
            assert!(text.contains("registry.example"), "{text}");
        }
        assert_eq!(format!("{auth:?}").matches("<redacted>").count(), 5);
    }

    #[test]
    fn image_spec_debug_keeps_ordinary_references() {
        let image = ImageSpec::new("registry.example:5000/team/app:v1");
        assert_eq!(
            format!("{image:?}"),
            "ImageSpec { image_reference: \"registry.example:5000/team/app:v1\", \
             digest: None, auth: None }"
        );
    }
}
