//! Deny-by-default RBAC authorization contracts (`ADR-016`).

use rustora_core::Result;
use serde::{Deserialize, Serialize};

use crate::identity::Principal;

/// Standard authorization verbs aligned with declarative API lifecycle operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Get,
    List,
    Watch,
    Create,
    Update,
    Patch,
    Delete,
    Approve,
    /// Explicit administrative rejection of a pending enrollment request (Gate 2C.4).
    Reject,
    /// Administrative certificate serial revocation (`ADR-028` / Gate 2C.6.4).
    ///
    /// Distinct from [`Action::Delete`]: RBAC exact-match verbs do not inherit Revoke from Delete.
    Revoke,
}

/// Target resource identifier for authorization checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRef {
    pub api_group: String,
    pub resource: String,
    pub namespace: Option<String>,
    pub name: Option<String>,
}

/// Authorization input evaluated before any protected state read or mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    pub principal: Principal,
    pub action: Action,
    pub resource: ResourceRef,
}

/// Explicit authorization verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "lowercase")]
pub enum AuthzDecision {
    Allow { matched_policy: String },
    Deny { reason: String },
}

impl AuthzDecision {
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Pluggable authorization boundary.
///
/// Implementations MUST enforce deny-by-default semantics: absence of an explicit
/// matching allow rule MUST resolve to [`AuthzDecision::Deny`].
pub trait Authorizer: Send + Sync + std::fmt::Debug {
    fn authorize(&self, request: &AccessRequest) -> Result<AuthzDecision>;
}

/// Fail-closed default authorizer used until RBAC policy storage and OIDC claims
/// are finalized (`UD-08`, Phase 1/8).
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllAuthorizer;

impl Authorizer for DenyAllAuthorizer {
    fn authorize(&self, request: &AccessRequest) -> Result<AuthzDecision> {
        Ok(AuthzDecision::Deny {
            reason: format!(
                "access denied by default for subject '{}' on '{}/{}'",
                request.principal.subject, request.resource.api_group, request.resource.resource
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PrincipalKind;

    #[test]
    fn default_authorizer_denies_all_requests() -> Result<()> {
        let authorizer = DenyAllAuthorizer;
        let request = AccessRequest {
            principal: Principal::new("alice@example.com", PrincipalKind::HumanOidc),
            action: Action::Create,
            resource: ResourceRef {
                api_group: "platform.rustora.io".to_owned(),
                resource: "clusters".to_owned(),
                namespace: None,
                name: Some("prod-eu-1".to_owned()),
            },
        };

        let decision = authorizer.authorize(&request)?;
        assert!(!decision.is_allowed());
        Ok(())
    }
}
