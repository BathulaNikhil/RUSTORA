//! Detailed views of sandboxes and containers, and filters for their lists.
//!
//! Every value comes from the runtime. Nothing here is filled in by a guess.

use std::net::IpAddr;

use rustora_core::validate_dns_label;

use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::{
    ContainerState, ContainerStatus, SandboxState, SandboxStatus, WorkloadIdentity,
};
use crate::spec::{ContainerId, ImageId, SandboxId, SandboxIdentity};

/// Which network a sandbox uses, as the runtime reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedNetwork {
    /// A network namespace of its own.
    Pod,
    /// The network of the node.
    Host,
}

/// Everything that the adapter returns about one sandbox of this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDetails {
    pub status: SandboxStatus,
    /// `None` is the default handler of the runtime.
    pub runtime_handler: Option<String>,
    /// `None` when the runtime reports no mode that RUSTORA uses.
    pub network: Option<ReportedNetwork>,
    /// The addresses that the runtime assigned. CRI has no separate readiness of a sandbox's
    /// network.
    pub addresses: Vec<IpAddr>,
}

/// Everything that the adapter returns about one container of this node.
///
/// The values come from three reads. `status` is read last, so the reported state is the newest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerDetails {
    pub status: ContainerStatus,
    /// The sandbox that contains the container. It belongs to the same workload and generation.
    pub sandbox: SandboxStatus,
    /// The handler of the sandbox, which its containers share. `None` is the default handler.
    pub runtime_handler: Option<String>,
    /// The ID of the image from the status or, when the status has none, from the container's
    /// list entry.
    pub image_id: Option<ImageId>,
}

/// Selects sandboxes of this node. All given parts must match. The default selects all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxFilter {
    pub id: Option<SandboxId>,
    pub state: Option<SandboxState>,
    pub namespace: Option<String>,
    /// Selects every attempt of one workload.
    pub workload: Option<WorkloadIdentity>,
}

/// Selects containers of this node. All given parts must match. The default selects all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerFilter {
    pub id: Option<ContainerId>,
    /// Must be a sandbox of this node.
    pub sandbox: Option<SandboxId>,
    pub state: Option<ContainerState>,
    pub namespace: Option<String>,
    pub workload: Option<WorkloadIdentity>,
    /// Name of the container.
    pub name: Option<String>,
}

impl SandboxFilter {
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidSpec`] when a name is invalid or parts contradict each
    /// other.
    pub fn validate(&self) -> RuntimeResult<()> {
        validate_scope(self.namespace.as_deref(), self.workload.as_ref())
    }
}

impl ContainerFilter {
    /// # Errors
    ///
    /// Like [`SandboxFilter::validate`].
    pub fn validate(&self) -> RuntimeResult<()> {
        validate_scope(self.namespace.as_deref(), self.workload.as_ref())?;
        if let Some(name) = &self.name {
            label("filter.name", name)?;
        }
        Ok(())
    }
}

fn validate_scope(
    namespace: Option<&str>,
    workload: Option<&WorkloadIdentity>,
) -> RuntimeResult<()> {
    if let Some(namespace) = namespace {
        label("filter.namespace", namespace)?;
    }
    if let Some(workload) = workload {
        workload.as_identity().validate()?;
        if namespace.is_some_and(|namespace| namespace != workload.namespace) {
            return Err(RuntimeError::InvalidSpec {
                detail: "filter.namespace differs from the namespace of filter.workload".to_owned(),
            });
        }
    }
    Ok(())
}

fn label(field: &str, value: &str) -> RuntimeResult<()> {
    validate_dns_label(value, field).map_err(|_| RuntimeError::InvalidSpec {
        detail: format!("{field} must be a DNS label"),
    })
}

impl WorkloadIdentity {
    pub(crate) fn as_identity(&self) -> SandboxIdentity {
        SandboxIdentity {
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            uid: self.uid.clone(),
            attempt: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workload() -> WorkloadIdentity {
        WorkloadIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
        }
    }

    #[test]
    fn filter_validation_table() {
        assert_eq!(SandboxFilter::default().validate(), Ok(()));
        assert_eq!(ContainerFilter::default().validate(), Ok(()));
        let valid = ContainerFilter {
            namespace: Some("default".to_owned()),
            workload: Some(workload()),
            name: Some("app-1".to_owned()),
            state: Some(ContainerState::Running),
            ..ContainerFilter::default()
        };
        assert_eq!(valid.validate(), Ok(()));
        for bad in ["", "UPPER", "a b", "-a", "a/b", &"a".repeat(64)] {
            let filter = ContainerFilter {
                name: Some(bad.to_owned()),
                ..valid.clone()
            };
            assert!(filter.validate().is_err(), "{bad:?}");
            let filter = SandboxFilter {
                namespace: Some(bad.to_owned()),
                ..SandboxFilter::default()
            };
            assert!(filter.validate().is_err(), "{bad:?}");
        }
        let contradiction = SandboxFilter {
            namespace: Some("other".to_owned()),
            workload: Some(workload()),
            ..SandboxFilter::default()
        };
        assert!(matches!(
            contradiction.validate(),
            Err(RuntimeError::InvalidSpec { .. })
        ));
    }
}
