//! Identity primitives covering human OIDC users, service accounts, worker nodes, and control-plane components.

use serde::{Deserialize, Serialize};

/// Category of authenticated actor across RUSTORA trust boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Human operator or developer authenticated via OIDC.
    HumanOidc,
    /// Workload or automation identity.
    ServiceAccount,
    /// Enrolled worker node agent authenticated via mTLS node certificate.
    WorkerNode,
    /// Internal control-plane component authenticated via mTLS.
    ControlPlaneComponent,
}

/// Optional organizational/tenant scoping attached to a principal or resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantScope {
    pub organization_id: Option<String>,
    pub tenant_id: Option<String>,
    pub project_id: Option<String>,
}

/// Authenticated identity evaluated by authorization and recorded in audit logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub subject: String,
    pub kind: PrincipalKind,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub scope: TenantScope,
}

impl Principal {
    pub fn new(subject: impl Into<String>, kind: PrincipalKind) -> Self {
        Self {
            subject: subject.into(),
            kind,
            groups: Vec::new(),
            scope: TenantScope::default(),
        }
    }
}
