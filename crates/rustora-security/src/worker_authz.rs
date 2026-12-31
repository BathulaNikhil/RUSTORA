//! Gate 2C.5 WP4 — worker self-scoping authorization helpers (`ADR-025`).
//!
//! Authentication remains [`crate::ClientCertAuthenticator`]. This module authorizes an
//! already-established [`AuthenticatedNodeSession`] against path/body/query assertions and the
//! approved worker self-operation allow-list. Deny-by-default; workers never inherit admin RBAC.

use rustora_core::{Result, RustoraError};
use uuid::Uuid;

use crate::authz::{Action, ResourceRef};
use crate::identity::PrincipalKind;
use crate::mtls_authn::AuthenticatedNodeSession;
use crate::node_identity::NodeIdentity;

const WORKER_API_GROUP: &str = "platform.rustora.io";

/// Approved worker self-scope operations (Gate 2C.5 authorization matrix / `OpenAPI` mTLS surface).
///
/// Business handlers remain Gate 2D / WP5 mounts. WP4 only classifies and authorizes these ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkerSelfOperation {
    Register,
    Heartbeat,
    ListWorkloads,
    WatchWorkloads,
    UpdateWorkloadStatus,
    /// Gate 2C.6 WP 2C.6.2 — authenticated self renew of worker mTLS credentials.
    RenewCredentials,
    /// Gate 2C.6 WP 2C.6.3 — idempotent delivery of current issued public credentials.
    GetCredentials,
}

impl WorkerSelfOperation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Heartbeat => "heartbeat",
            Self::ListWorkloads => "workloads.list",
            Self::WatchWorkloads => "workloads.watch",
            Self::UpdateWorkloadStatus => "workloads.status",
            Self::RenewCredentials => "credentials.renew",
            Self::GetCredentials => "credentials.get",
        }
    }

    #[must_use]
    pub const fn action(self) -> Action {
        match self {
            Self::Register | Self::UpdateWorkloadStatus | Self::RenewCredentials => Action::Update,
            Self::Heartbeat => Action::Create,
            Self::ListWorkloads => Action::List,
            Self::WatchWorkloads => Action::Watch,
            Self::GetCredentials => Action::Get,
        }
    }

    /// Closed allow-list: every `WorkerSelfOperation` variant is an approved self-op.
    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(
            self,
            Self::Register
                | Self::Heartbeat
                | Self::ListWorkloads
                | Self::WatchWorkloads
                | Self::UpdateWorkloadStatus
                | Self::RenewCredentials
                | Self::GetCredentials
        )
    }

    /// Resource plural used for audit / future RBAC evaluation (not a cluster-admin grant).
    #[must_use]
    pub const fn resource_plural(self) -> &'static str {
        match self {
            Self::Register => "noderegistrations",
            Self::Heartbeat => "nodeheartbeats",
            Self::ListWorkloads | Self::WatchWorkloads => "nodeworkloads",
            Self::UpdateWorkloadStatus => "nodeworkloadstatus",
            Self::RenewCredentials | Self::GetCredentials => "nodecredentials",
        }
    }

    #[must_use]
    pub fn resource_ref(self, node_name: &str) -> ResourceRef {
        ResourceRef {
            api_group: WORKER_API_GROUP.to_owned(),
            resource: self.resource_plural().to_owned(),
            namespace: None,
            name: Some(node_name.to_owned()),
        }
    }
}

/// Trusted ownership scope derived solely from [`AuthenticatedNodeSession`].
///
/// Callers must never construct this from HTTP headers, body, or query identity fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerOwnedScope {
    node_uid: Uuid,
    node_name: String,
}

impl WorkerOwnedScope {
    #[must_use]
    pub fn from_session(session: &AuthenticatedNodeSession) -> Self {
        Self {
            node_uid: session.node_uid(),
            node_name: session.node_name().to_owned(),
        }
    }

    #[must_use]
    pub const fn node_uid(&self) -> Uuid {
        self.node_uid
    }

    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    pub fn identity(&self) -> Result<NodeIdentity> {
        NodeIdentity::new(self.node_name.clone(), self.node_uid)
    }
}

/// Optional caller-supplied identity assertions (never authoritative).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerIdentityAssertion {
    pub path_node_name: Option<String>,
    pub claimed_node_name: Option<String>,
    pub claimed_node_uid: Option<Uuid>,
}

/// Validates that `session` is a usable worker principal for authorization.
pub fn require_worker_session(session: &AuthenticatedNodeSession) -> Result<()> {
    if session.principal().kind != PrincipalKind::WorkerNode {
        return Err(RustoraError::permission_denied(
            "worker authorization requires PrincipalKind::WorkerNode",
        ));
    }
    // Defense in depth: reject empty / non-RFC1123 names and non-v4 UIDs via NodeIdentity.
    let _ = NodeIdentity::new(session.node_name(), session.node_uid())?;
    Ok(())
}

/// Authorizes a worker self-operation against the trusted session and optional assertions.
///
/// - Effective scope is always taken from `session` (node UID canonical).
/// - Path/body/query identifiers are assertions only; mismatch → `PermissionDenied`.
/// - No cluster-admin or cross-node grant path exists.
pub fn authorize_worker_self_scope(
    session: &AuthenticatedNodeSession,
    operation: WorkerSelfOperation,
    assertion: &WorkerIdentityAssertion,
) -> Result<WorkerOwnedScope> {
    require_worker_session(session)?;

    let scope = WorkerOwnedScope::from_session(session);
    let identity = session.identity();

    if let Some(path_name) = assertion.path_node_name.as_deref() {
        identity.assert_matches_node_name(path_name)?;
    } else {
        return Err(RustoraError::permission_denied(
            "worker self-scope requires a path node name matching the authenticated identity",
        ));
    }

    if let Some(claimed_name) = assertion.claimed_node_name.as_deref() {
        // Do not rewrite: mismatch denies.
        identity.assert_matches_node_name(claimed_name)?;
    }

    if let Some(claimed_uid) = assertion.claimed_node_uid {
        identity.assert_matches_node_uid(claimed_uid)?;
    }

    if !operation.is_approved() {
        return Err(RustoraError::permission_denied(
            "unknown worker operation is denied",
        ));
    }
    Ok(scope)
}

/// Denies any attempt to treat a worker session as an administrator / OIDC principal.
pub fn reject_worker_privilege_escalation(session: &AuthenticatedNodeSession) -> Result<()> {
    require_worker_session(session)?;
    let principal = session.principal();
    if principal.kind != PrincipalKind::WorkerNode {
        return Err(RustoraError::permission_denied(
            "worker privilege escalation rejected",
        ));
    }
    // Workers may only carry the contract group `system:nodes` (plus future ADR-approved groups).
    // Presence of known admin-style group names must never expand worker privileges here.
    for group in &principal.groups {
        let lower = group.to_ascii_lowercase();
        if lower.contains("admin") || lower.contains("cluster-admin") || lower == "system:masters" {
            return Err(RustoraError::permission_denied(
                "worker principal carries forbidden privilege group",
            ));
        }
    }
    Ok(())
}

/// Compares a resource ownership UID to the trusted session UID (canonical ownership check).
pub fn assert_resource_owned_by_session(
    session: &AuthenticatedNodeSession,
    resource_owner_uid: Option<Uuid>,
) -> Result<()> {
    require_worker_session(session)?;
    let Some(owner) = resource_owner_uid else {
        return Err(RustoraError::permission_denied(
            "resource ownership metadata is missing; worker access denied",
        ));
    };
    session.identity().assert_matches_node_uid(owner)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::identity::Principal;
    use crate::mtls_authn::AuthenticatedNodeSession;

    fn session(name: &str, uid: Uuid) -> AuthenticatedNodeSession {
        AuthenticatedNodeSession::for_tests(NodeIdentity::new(name, uid).unwrap())
    }

    #[test]
    fn allows_matching_path_and_uid_assertion() {
        let uid = Uuid::new_v4();
        let s = session("worker-a", uid);
        let scope = authorize_worker_self_scope(
            &s,
            WorkerSelfOperation::Heartbeat,
            &WorkerIdentityAssertion {
                path_node_name: Some("worker-a".to_owned()),
                claimed_node_name: Some("worker-a".to_owned()),
                claimed_node_uid: Some(uid),
            },
        )
        .expect("allow");
        assert_eq!(scope.node_uid(), uid);
        assert_eq!(scope.node_name(), "worker-a");
    }

    #[test]
    fn denies_cross_node_path_and_uid() {
        let a = session("worker-a", Uuid::new_v4());
        let b_uid = Uuid::new_v4();
        assert!(
            authorize_worker_self_scope(
                &a,
                WorkerSelfOperation::Register,
                &WorkerIdentityAssertion {
                    path_node_name: Some("worker-b".to_owned()),
                    claimed_node_name: None,
                    claimed_node_uid: None,
                },
            )
            .is_err()
        );
        assert!(
            authorize_worker_self_scope(
                &a,
                WorkerSelfOperation::Register,
                &WorkerIdentityAssertion {
                    path_node_name: Some("worker-a".to_owned()),
                    claimed_node_name: None,
                    claimed_node_uid: Some(b_uid),
                },
            )
            .is_err()
        );
    }

    #[test]
    fn denies_missing_path_scope_and_missing_ownership_metadata() {
        let uid = Uuid::new_v4();
        let s = session("worker-a", uid);
        assert!(
            authorize_worker_self_scope(
                &s,
                WorkerSelfOperation::ListWorkloads,
                &WorkerIdentityAssertion::default(),
            )
            .is_err()
        );
        assert!(assert_resource_owned_by_session(&s, None).is_err());
        assert!(assert_resource_owned_by_session(&s, Some(uid)).is_ok());
    }

    #[test]
    fn rejects_admin_group_escalation_on_worker_principal() {
        let uid = Uuid::new_v4();
        let mut s = session("worker-a", uid);
        // Simulate a poisoned principal carrying an admin group (must never grant).
        let mut p = Principal::new("system:node:worker-a", PrincipalKind::WorkerNode);
        p.groups.push("system:masters".to_owned());
        s.set_principal_for_tests(p);
        assert!(reject_worker_privilege_escalation(&s).is_err());
    }

    #[test]
    fn wrong_principal_kind_denied() {
        let uid = Uuid::new_v4();
        let mut s = session("worker-a", uid);
        s.set_principal_for_tests(Principal::new("admin@rustora.io", PrincipalKind::HumanOidc));
        assert!(require_worker_session(&s).is_err());
    }

    #[test]
    fn approved_self_operations_are_closed_allow_list() {
        for operation in [
            WorkerSelfOperation::Register,
            WorkerSelfOperation::Heartbeat,
            WorkerSelfOperation::ListWorkloads,
            WorkerSelfOperation::WatchWorkloads,
            WorkerSelfOperation::UpdateWorkloadStatus,
            WorkerSelfOperation::RenewCredentials,
            WorkerSelfOperation::GetCredentials,
        ] {
            assert!(operation.is_approved());
        }
        assert_eq!(
            WorkerSelfOperation::UpdateWorkloadStatus.resource_plural(),
            "nodeworkloadstatus"
        );
        assert_eq!(
            WorkerSelfOperation::ListWorkloads.resource_plural(),
            "nodeworkloads"
        );
    }
}
