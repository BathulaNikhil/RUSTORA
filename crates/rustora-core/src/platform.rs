//! Platform metadata and compatibility-honesty constants (`ADR-003`, `ADR-014`).

use serde::{Deserialize, Serialize};

/// Canonical native API group for RUSTORA platform metadata endpoints.
pub const PLATFORM_API_GROUP: &str = "platform.rustora.io";

/// Initial versioned API contract revision.
pub const PLATFORM_API_VERSION: &str = "v1alpha1";

/// Current roadmap phase label for the active control-plane implementation.
pub const ARCHITECTURE_PHASE: &str = "phase-1-control-plane-foundation";

/// Explicit compatibility verification state.
///
/// Additional variants may ONLY be introduced after repeatable conformance suites
/// are implemented and passing in CI (`ADR-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompatibilityStatus {
    /// Repository foundation only; no Kubernetes conformance claim is made.
    UnverifiedFoundation,
}

impl CompatibilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnverifiedFoundation => "unverified-foundation",
        }
    }
}

/// Truthful metadata describing the running RUSTORA platform build and API contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfo {
    pub product: String,
    pub version: String,
    pub api_group: String,
    pub api_version: String,
    pub compatibility_status: CompatibilityStatus,
    pub architecture_phase: String,
}

impl PlatformInfo {
    pub fn current() -> Self {
        Self {
            product: "RUSTORA".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            api_group: PLATFORM_API_GROUP.to_owned(),
            api_version: PLATFORM_API_VERSION.to_owned(),
            compatibility_status: CompatibilityStatus::UnverifiedFoundation,
            architecture_phase: ARCHITECTURE_PHASE.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_info_reports_unverified_foundation() {
        let info = PlatformInfo::current();
        assert_eq!(info.product, "RUSTORA");
        assert_eq!(info.api_group, "platform.rustora.io");
        assert_eq!(info.api_version, "v1alpha1");
        assert_eq!(
            info.compatibility_status,
            CompatibilityStatus::UnverifiedFoundation
        );
        assert_eq!(info.compatibility_status.as_str(), "unverified-foundation");
    }
}
