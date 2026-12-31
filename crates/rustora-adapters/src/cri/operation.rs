//! The closed set of CRI calls the adapter knows, and how each one may be executed.

use std::fmt;

use serde::{Deserialize, Serialize};

/// One CRI remote call. The names match the operation labels of the CRI metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeOperation {
    Version,
    Status,
    ListImages,
    ImageStatus,
    PullImage,
    RemoveImage,
    ImageFsInfo,
    RunPodSandbox,
    StopPodSandbox,
    RemovePodSandbox,
    PodSandboxStatus,
    ListPodSandbox,
    CreateContainer,
    StartContainer,
    StopContainer,
    RemoveContainer,
    ContainerStatus,
    ListContainers,
}

/// Which concurrency limit a call counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PermitClass {
    Probe,
    Pull,
    General,
}

/// Which failures may be retried automatically. Connect failures always may, because they
/// prove that the request was never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryClass {
    /// Also when the runtime is unavailable.
    ReadOnly,
    /// Also when the runtime or the registry is unavailable. Pulling twice is harmless.
    Pull,
    /// Nothing else.
    ConnectOnly,
}

impl RuntimeOperation {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 18] = [
        Self::Version,
        Self::Status,
        Self::ListImages,
        Self::ImageStatus,
        Self::PullImage,
        Self::RemoveImage,
        Self::ImageFsInfo,
        Self::RunPodSandbox,
        Self::StopPodSandbox,
        Self::RemovePodSandbox,
        Self::PodSandboxStatus,
        Self::ListPodSandbox,
        Self::CreateContainer,
        Self::StartContainer,
        Self::StopContainer,
        Self::RemoveContainer,
        Self::ContainerStatus,
        Self::ListContainers,
    ];

    /// Stable label for logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Status => "status",
            Self::ListImages => "list_images",
            Self::ImageStatus => "image_status",
            Self::PullImage => "pull_image",
            Self::RemoveImage => "remove_image",
            Self::ImageFsInfo => "image_fs_info",
            Self::RunPodSandbox => "run_pod_sandbox",
            Self::StopPodSandbox => "stop_pod_sandbox",
            Self::RemovePodSandbox => "remove_pod_sandbox",
            Self::PodSandboxStatus => "pod_sandbox_status",
            Self::ListPodSandbox => "list_pod_sandbox",
            Self::CreateContainer => "create_container",
            Self::StartContainer => "start_container",
            Self::StopContainer => "stop_container",
            Self::RemoveContainer => "remove_container",
            Self::ContainerStatus => "container_status",
            Self::ListContainers => "list_containers",
        }
    }

    pub(crate) const fn permit_class(self) -> PermitClass {
        match self {
            Self::Version | Self::Status => PermitClass::Probe,
            Self::PullImage => PermitClass::Pull,
            _ => PermitClass::General,
        }
    }

    pub(crate) const fn retry_class(self) -> RetryClass {
        if matches!(self, Self::PullImage) {
            RetryClass::Pull
        } else if self.mutates() {
            RetryClass::ConnectOnly
        } else {
            RetryClass::ReadOnly
        }
    }

    /// True when the call changes state in the runtime.
    pub(crate) const fn mutates(self) -> bool {
        match self {
            Self::PullImage
            | Self::RemoveImage
            | Self::RunPodSandbox
            | Self::StopPodSandbox
            | Self::RemovePodSandbox
            | Self::CreateContainer
            | Self::StartContainer
            | Self::StopContainer
            | Self::RemoveContainer => true,
            Self::Version
            | Self::Status
            | Self::ListImages
            | Self::ImageStatus
            | Self::ImageFsInfo
            | Self::PodSandboxStatus
            | Self::ListPodSandbox
            | Self::ContainerStatus
            | Self::ListContainers => false,
        }
    }

    /// True when an interrupted call must be reported as `OutcomeUnknown` once its request
    /// may have been sent. A pull is excluded: repeating it is safe, so its real error is
    /// more useful to the caller.
    pub(crate) const fn has_unknown_outcome(self) -> bool {
        self.mutates() && !matches!(self.retry_class(), RetryClass::Pull)
    }
}

impl fmt::Display for RuntimeOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_known_metric_labels() {
        let metrics = include_str!("../../../rustora-observability/src/metrics.rs");
        for operation in RuntimeOperation::ALL {
            let arm = format!("b\"{operation}\" => \"{operation}\"");
            assert!(metrics.contains(&arm), "{operation}");
        }
    }

    #[test]
    fn only_probes_and_pulls_leave_the_general_limit() {
        for operation in RuntimeOperation::ALL {
            let expected = match operation {
                RuntimeOperation::Version | RuntimeOperation::Status => PermitClass::Probe,
                RuntimeOperation::PullImage => PermitClass::Pull,
                _ => PermitClass::General,
            };
            assert_eq!(operation.permit_class(), expected, "{operation}");
        }
    }

    #[test]
    fn changes_are_only_retried_when_never_sent() {
        for operation in RuntimeOperation::ALL {
            let name = operation.as_str();
            let changes = ["run_", "stop_", "remove_", "create_", "start_"]
                .iter()
                .any(|verb| name.starts_with(verb));
            assert_eq!(operation.has_unknown_outcome(), changes, "{operation}");
            assert_eq!(
                operation.retry_class() == RetryClass::ConnectOnly,
                changes,
                "{operation}"
            );
        }
        assert!(RuntimeOperation::PullImage.mutates());
        assert_eq!(RuntimeOperation::PullImage.retry_class(), RetryClass::Pull);
    }
}
