//! Universal infrastructure provider adapter contract (`ADR-004`).
//!
//! Covers cloud (AWS, Azure, GCP), on-premises, bare metal, VMs, and edge targets.

use rustora_core::Result;
use serde::{Deserialize, Serialize};

use crate::AdapterFuture;

/// Supported target infrastructure environment classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnvironmentClass {
    Cloud,
    OnPremises,
    BareMetal,
    VirtualMachine,
    Edge,
}

/// Provider capability descriptor used for deployment profile validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub provider_name: String,
    pub environment_class: EnvironmentClass,
    pub supports_load_balancer_provisioning: bool,
    pub supports_disconnected_operation: bool,
}

/// Replaceable infrastructure provider boundary.
pub trait InfrastructureProviderAdapter: Send + Sync + std::fmt::Debug {
    fn capabilities(&self) -> AdapterFuture<'_, Result<ProviderCapabilities>>;
}
