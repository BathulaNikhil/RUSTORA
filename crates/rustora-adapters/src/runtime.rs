//! CRI container runtime adapter contract (`ADR-006`).
//!
//! Initial default target: `containerd` via CRI; adapter boundary preserved for `CRI-O`.

use rustora_core::Result;
use serde::{Deserialize, Serialize};

use crate::AdapterFuture;

/// Reported version and capability metadata from a CRI-compatible container runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeVersionInfo {
    pub runtime_name: String,
    pub runtime_version: String,
    pub runtime_api_version: String,
}

/// Minimal OCI image reference requested for pull/verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSpec {
    pub image_reference: String,
    pub digest: Option<String>,
}

/// Replaceable container runtime boundary (CRI gRPC contract).
pub trait ContainerRuntimeAdapter: Send + Sync + std::fmt::Debug {
    fn adapter_name(&self) -> &str;

    fn version(&self) -> AdapterFuture<'_, Result<RuntimeVersionInfo>>;

    fn pull_image<'a>(&'a self, image: &'a ImageSpec) -> AdapterFuture<'a, Result<String>>;
}
