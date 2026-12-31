//! Replaceable infrastructure integration adapter contracts (`ADR-004`, `ADR-006`, `ADR-009`).
//!
//! Core RUSTORA orchestration logic MUST interact with container runtimes, networking,
//! storage, and cloud/infrastructure providers exclusively through these versioned contracts:
//! - [`runtime`]: CRI boundary (initial candidate: `containerd`; preserving `CRI-O` portability)
//! - [`network`]: CNI boundary (primary candidate: `Cilium`; alternative: `Calico`)
//! - [`storage`]: CSI boundary (initial candidate: `Longhorn`; generic CSI support)
//! - [`provider`]: Universal deployment boundary (AWS, Azure, GCP, on-prem, bare metal, VM, edge)
//!
//! Concrete adapter implementations belong to Phases 2, 5, 6, and 11 after version matrices
//! (`UD-02`..`UD-05`, `UD-09`) are validated. No fake/stub production adapters exist here.

pub mod containerd;
pub mod cri;
pub mod error;
pub mod inspection;
pub mod network;
pub mod provider;
pub mod runtime;
pub mod secret;
pub mod spec;
pub mod storage;

use std::future::Future;
use std::pin::Pin;

pub use containerd::ContainerdRuntimeAdapter;
pub use cri::{CRI_API_VERSION, DEFAULT_CRI_SOCKET, RuntimeConfig, RuntimeOperation};
pub use error::{ImageRemovalRefusal, RuntimeError, RuntimeResult};
pub use inspection::{
    ContainerDetails, ContainerFilter, ReportedNetwork, SandboxDetails, SandboxFilter,
};
pub use runtime::{
    ContainerRuntimeAdapter, ContainerState, ContainerStatus, ContainerSummary, DegradedReason,
    ImageFilesystemInfo, ImageInfo, ImageRemovalAuthorization, ImageSpec, ProbeCall,
    PullVerification, PulledImage, RegistryAuth, RuntimeCapabilities, RuntimeConditionInfo,
    RuntimeProbe, RuntimeState, RuntimeStatusInfo, RuntimeVersionInfo, SandboxState, SandboxStatus,
    VersionSupport, WorkloadIdentity,
};
pub use secret::SecretString;
pub use spec::{
    AddedCapability, ContainerId, ContainerSpec, DnsConfig, ImageId, PodSandboxSpec,
    ResourceLimits, RootFilesystem, RunAsUser, SandboxId, SandboxIdentity, SandboxNetwork,
};

/// Object-safe boxed future alias for async adapter contracts.
pub type AdapterFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
