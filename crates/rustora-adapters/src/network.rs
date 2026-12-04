//! CNI networking adapter contract (`ADR-009`).
//!
//! Primary initial candidate: `Cilium`; alternative candidate: `Calico`.

use rustora_core::Result;
use serde::{Deserialize, Serialize};

use crate::AdapterFuture;

/// Network attachment request passed to a CNI adapter during sandbox setup/teardown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAttachmentRequest {
    pub sandbox_id: String,
    pub netns_path: String,
    pub interface_name: String,
    pub pod_namespace: String,
    pub pod_name: String,
}

/// Allocated IP and interface metadata returned by a CNI plugin execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAttachmentResult {
    pub interface_name: String,
    pub ip_addresses: Vec<String>,
}

/// Replaceable CNI networking boundary.
pub trait NetworkAdapter: Send + Sync + std::fmt::Debug {
    fn plugin_name(&self) -> &str;

    fn attach<'a>(
        &'a self,
        request: &'a NetworkAttachmentRequest,
    ) -> AdapterFuture<'a, Result<NetworkAttachmentResult>>;

    fn detach<'a>(&'a self, request: &'a NetworkAttachmentRequest)
    -> AdapterFuture<'a, Result<()>>;
}
