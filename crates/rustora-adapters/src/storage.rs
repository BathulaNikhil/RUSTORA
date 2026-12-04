//! CSI storage adapter contract (`ADR-009`).
//!
//! Initial candidate: `Longhorn`; generic CSI driver compatibility preserved.

use rustora_core::Result;
use serde::{Deserialize, Serialize};

use crate::AdapterFuture;

/// CSI driver identity and reported capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDriverInfo {
    pub driver_name: String,
    pub driver_version: String,
    pub supports_snapshots: bool,
    pub supports_expansion: bool,
    pub supports_topology: bool,
}

/// Request to mount a provisioned CSI volume into a node-local target path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMountRequest {
    pub volume_id: String,
    pub target_path: String,
    pub read_only: bool,
}

/// Replaceable CSI storage boundary.
pub trait StorageAdapter: Send + Sync + std::fmt::Debug {
    fn driver_info(&self) -> AdapterFuture<'_, Result<StorageDriverInfo>>;

    fn mount_volume<'a>(&'a self, request: &'a VolumeMountRequest)
    -> AdapterFuture<'a, Result<()>>;

    fn unmount_volume<'a>(
        &'a self,
        volume_id: &'a str,
        target_path: &'a str,
    ) -> AdapterFuture<'a, Result<()>>;
}
