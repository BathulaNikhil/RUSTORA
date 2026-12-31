//! Deny-by-default RBAC authorization engine (`ADR-020`).

use std::collections::HashMap;
use std::sync::RwLock;

use rustora_core::Result;
use serde::{Deserialize, Serialize};

use crate::authz::{AccessRequest, Action, Authorizer, AuthzDecision};
use crate::identity::{Principal, PrincipalKind};

/// A single allow rule inside a [`Role`] or [`ClusterRole`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Allowed API groups (e.g., `"platform.rustora.io"` or `"*"`).
    pub api_groups: Vec<String>,
    /// Allowed resource plurals (e.g., `"workloads"`, `"leadership"`, or `"*"`).
    pub resources: Vec<String>,
    /// Allowed verbs.
    pub verbs: Vec<Action>,
}

impl PolicyRule {
    fn matches(&self, api_group: &str, resource: &str, action: Action) -> bool {
        let group_ok = self.api_groups.iter().any(|g| g == "*" || g == api_group);
        let resource_ok = self.resources.iter().any(|r| r == "*" || r == resource);
        let verb_ok = self.verbs.contains(&action);
        group_ok && resource_ok && verb_ok
    }
}

/// Namespace-scoped role definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub name: String,
    pub namespace: String,
    pub rules: Vec<PolicyRule>,
}

/// Cluster-wide role definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRole {
    pub name: String,
    pub rules: Vec<PolicyRule>,
}

/// Category of RBAC binding subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    User,
    ServiceAccount,
    WorkerNode,
    Group,
}

/// Subject referenced by a [`RoleBinding`] or [`ClusterRoleBinding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub kind: SubjectKind,
    pub name: String,
}

impl Subject {
    pub fn user(name: impl Into<String>) -> Self {
        Self {
            kind: SubjectKind::User,
            name: name.into(),
        }
    }

    pub fn group(name: impl Into<String>) -> Self {
        Self {
            kind: SubjectKind::Group,
            name: name.into(),
        }
    }

    pub fn service_account(name: impl Into<String>) -> Self {
        Self {
            kind: SubjectKind::ServiceAccount,
            name: name.into(),
        }
    }

    fn matches(&self, principal: &Principal) -> bool {
        match self.kind {
            SubjectKind::User => {
                principal.kind == PrincipalKind::HumanOidc && principal.subject == self.name
            }
            SubjectKind::ServiceAccount => {
                principal.kind == PrincipalKind::ServiceAccount && principal.subject == self.name
            }
            SubjectKind::WorkerNode => {
                principal.kind == PrincipalKind::WorkerNode && principal.subject == self.name
            }
            SubjectKind::Group => principal.groups.iter().any(|g| g == &self.name),
        }
    }
}

/// Explicit target role kind referenced by a [`RoleBinding`].
///
/// Prevents privilege escalation by ensuring a binding targeting a namespaced [`Role`]
/// can never silently fall through to a [`ClusterRole`] sharing the same name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleRefKind {
    #[default]
    Role,
    ClusterRole,
}

/// Grants a namespaced [`Role`] (or explicitly referenced [`ClusterRole`]) to subjects
/// strictly within a single namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBinding {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub role_kind: RoleRefKind,
    pub role_name: String,
    pub subjects: Vec<Subject>,
}

/// Grants a [`ClusterRole`] to subjects across the entire cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRoleBinding {
    pub name: String,
    pub cluster_role_name: String,
    pub subjects: Vec<Subject>,
}

/// Immutable RBAC policy bundle evaluated by [`RbacAuthorizer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RbacPolicy {
    pub roles: Vec<Role>,
    pub cluster_roles: Vec<ClusterRole>,
    pub role_bindings: Vec<RoleBinding>,
    pub cluster_role_bindings: Vec<ClusterRoleBinding>,
}

/// Production RBAC authorizer enforcing strict deny-by-default access control (`ADR-020`).
#[derive(Debug)]
pub struct RbacAuthorizer {
    policy: RwLock<CompiledPolicy>,
}

#[derive(Debug, Default)]
struct CompiledPolicy {
    roles: HashMap<(String, String), Role>,
    cluster_roles: HashMap<String, ClusterRole>,
    role_bindings: Vec<RoleBinding>,
    cluster_role_bindings: Vec<ClusterRoleBinding>,
}

impl CompiledPolicy {
    fn from_policy(policy: RbacPolicy) -> Self {
        let roles = policy
            .roles
            .into_iter()
            .map(|r| ((r.namespace.clone(), r.name.clone()), r))
            .collect();
        let cluster_roles = policy
            .cluster_roles
            .into_iter()
            .map(|cr| (cr.name.clone(), cr))
            .collect();
        Self {
            roles,
            cluster_roles,
            role_bindings: policy.role_bindings,
            cluster_role_bindings: policy.cluster_role_bindings,
        }
    }
}

impl RbacAuthorizer {
    pub fn new(policy: RbacPolicy) -> Self {
        Self {
            policy: RwLock::new(CompiledPolicy::from_policy(policy)),
        }
    }

    pub fn replace_policy(&self, policy: RbacPolicy) -> Result<()> {
        let mut guard = self
            .policy
            .write()
            .map_err(|_| rustora_core::RustoraError::internal("RBAC policy lock poisoned"))?;
        *guard = CompiledPolicy::from_policy(policy);
        Ok(())
    }
}

/// Native Phase 3 catalog RBAC resource strings. Presence here is not a grant.
pub const PHASE3_CATALOG_RBAC_RESOURCES: &[(&str, &str)] = &[
    ("workloads.rustora.io", "workloads"),
    ("nodes.rustora.io", "nodes"),
    ("nodes.rustora.io", "nodeworkloads"),
    ("nodes.rustora.io", "nodeworkloadstatus"),
    ("config.rustora.io", "configmaps"),
    ("apps.rustora.io", "replicasets"),
    ("apps.rustora.io", "deployments"),
    ("apps.rustora.io", "statefulsets"),
    ("apps.rustora.io", "daemonsets"),
    ("batch.rustora.io", "jobs"),
    ("batch.rustora.io", "cronjobs"),
];

impl Authorizer for RbacAuthorizer {
    fn authorize(&self, request: &AccessRequest) -> Result<AuthzDecision> {
        if request.principal.kind == PrincipalKind::WorkerNode {
            return Ok(AuthzDecision::Deny {
                reason: "worker principals cannot use operator RBAC".to_owned(),
            });
        }
        let guard = self
            .policy
            .read()
            .map_err(|_| rustora_core::RustoraError::internal("RBAC policy lock poisoned"))?;

        // 1. Evaluate cluster-wide bindings.
        for binding in &guard.cluster_role_bindings {
            if !binding
                .subjects
                .iter()
                .any(|s| s.matches(&request.principal))
            {
                continue;
            }
            if let Some(role) = guard.cluster_roles.get(&binding.cluster_role_name)
                && role.rules.iter().any(|rule| {
                    rule.matches(
                        &request.resource.api_group,
                        &request.resource.resource,
                        request.action,
                    )
                })
            {
                return Ok(AuthzDecision::Allow {
                    matched_policy: format!(
                        "ClusterRoleBinding/{} -> ClusterRole/{}",
                        binding.name, role.name
                    ),
                });
            }
        }

        // 2. Evaluate namespace-scoped bindings only when the request targets a namespace.
        if let Some(ref req_ns) = request.resource.namespace {
            for binding in &guard.role_bindings {
                if &binding.namespace != req_ns {
                    continue;
                }
                if !binding
                    .subjects
                    .iter()
                    .any(|s| s.matches(&request.principal))
                {
                    continue;
                }

                // Strictly evaluate only the declared RoleRefKind; never fall through
                // from a namespaced Role to a ClusterRole of the same name.
                match binding.role_kind {
                    RoleRefKind::Role => {
                        if let Some(role) = guard
                            .roles
                            .get(&(binding.namespace.clone(), binding.role_name.clone()))
                            && role.rules.iter().any(|rule| {
                                rule.matches(
                                    &request.resource.api_group,
                                    &request.resource.resource,
                                    request.action,
                                )
                            })
                        {
                            return Ok(AuthzDecision::Allow {
                                matched_policy: format!(
                                    "RoleBinding/{}/{} -> Role/{}",
                                    binding.namespace, binding.name, role.name
                                ),
                            });
                        }
                    }
                    RoleRefKind::ClusterRole => {
                        if let Some(cluster_role) = guard.cluster_roles.get(&binding.role_name)
                            && cluster_role.rules.iter().any(|rule| {
                                rule.matches(
                                    &request.resource.api_group,
                                    &request.resource.resource,
                                    request.action,
                                )
                            })
                        {
                            return Ok(AuthzDecision::Allow {
                                matched_policy: format!(
                                    "RoleBinding/{}/{} -> ClusterRole/{}",
                                    binding.namespace, binding.name, cluster_role.name
                                ),
                            });
                        }
                    }
                }
            }
        }

        // 3. Strictly deny-by-default.
        Ok(AuthzDecision::Deny {
            reason: format!(
                "no RBAC binding grants {:?} on '{}/{}' (namespace={:?}) to subject '{}'",
                request.action,
                request.resource.api_group,
                request.resource.resource,
                request.resource.namespace,
                request.principal.subject
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::ResourceRef;

    fn sample_policy() -> RbacPolicy {
        RbacPolicy {
            roles: vec![Role {
                name: "dev-reader".to_owned(),
                namespace: "team-a".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["platform.rustora.io".to_owned()],
                    resources: vec!["workloads".to_owned()],
                    verbs: vec![Action::Get, Action::List, Action::Watch],
                }],
            }],
            cluster_roles: vec![ClusterRole {
                name: "platform-admin".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["*".to_owned()],
                    resources: vec!["*".to_owned()],
                    verbs: vec![
                        Action::Get,
                        Action::List,
                        Action::Watch,
                        Action::Create,
                        Action::Update,
                        Action::Patch,
                        Action::Delete,
                        Action::Approve,
                        // Note: Action::Revoke is intentionally omitted here so tests prove
                        // Delete does not imply Revoke (`ADR-028`).
                    ],
                }],
            }],
            role_bindings: vec![RoleBinding {
                name: "team-a-devs".to_owned(),
                namespace: "team-a".to_owned(),
                role_kind: RoleRefKind::Role,
                role_name: "dev-reader".to_owned(),
                subjects: vec![Subject::user("bob@rustora.io")],
            }],
            cluster_role_bindings: vec![ClusterRoleBinding {
                name: "admins".to_owned(),
                cluster_role_name: "platform-admin".to_owned(),
                subjects: vec![Subject::group("platform-admins")],
            }],
        }
    }

    #[test]
    fn delete_permission_does_not_imply_revoke() -> Result<()> {
        let authz = RbacAuthorizer::new(sample_policy());
        let mut admin = Principal::new("alice@rustora.io", PrincipalKind::HumanOidc);
        admin.groups = vec!["platform-admins".to_owned()];
        let delete_ok = authz.authorize(&AccessRequest {
            principal: admin.clone(),
            action: Action::Delete,
            resource: ResourceRef {
                api_group: "security.rustora.io".to_owned(),
                resource: "nodecredentials".to_owned(),
                namespace: None,
                name: Some("worker-01".to_owned()),
            },
        })?;
        assert!(delete_ok.is_allowed());
        let revoke_denied = authz.authorize(&AccessRequest {
            principal: admin,
            action: Action::Revoke,
            resource: ResourceRef {
                api_group: "security.rustora.io".to_owned(),
                resource: "nodecredentials".to_owned(),
                namespace: None,
                name: Some("worker-01".to_owned()),
            },
        })?;
        assert!(!revoke_denied.is_allowed());
        Ok(())
    }

    #[test]
    fn explicit_revoke_verb_allows_nodecredentials() -> Result<()> {
        let policy = RbacPolicy {
            roles: vec![],
            cluster_roles: vec![ClusterRole {
                name: "cert-revoker".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["security.rustora.io".to_owned()],
                    resources: vec!["nodecredentials".to_owned()],
                    verbs: vec![Action::Revoke],
                }],
            }],
            role_bindings: vec![],
            cluster_role_bindings: vec![ClusterRoleBinding {
                name: "revokers".to_owned(),
                cluster_role_name: "cert-revoker".to_owned(),
                subjects: vec![Subject::user("revoker@rustora.io")],
            }],
        };
        let authz = RbacAuthorizer::new(policy);
        let actor = Principal::new("revoker@rustora.io", PrincipalKind::HumanOidc);
        let allowed = authz.authorize(&AccessRequest {
            principal: actor.clone(),
            action: Action::Revoke,
            resource: ResourceRef {
                api_group: "security.rustora.io".to_owned(),
                resource: "nodecredentials".to_owned(),
                namespace: None,
                name: Some("worker-01".to_owned()),
            },
        })?;
        assert!(allowed.is_allowed());
        let cross_resource = authz.authorize(&AccessRequest {
            principal: actor,
            action: Action::Revoke,
            resource: ResourceRef {
                api_group: "security.rustora.io".to_owned(),
                resource: "enrollments".to_owned(),
                namespace: None,
                name: None,
            },
        })?;
        assert!(!cross_resource.is_allowed());
        Ok(())
    }

    #[test]
    fn enforces_namespace_isolation_and_verb_boundaries() -> Result<()> {
        let authz = RbacAuthorizer::new(sample_policy());
        let bob = Principal::new("bob@rustora.io", PrincipalKind::HumanOidc);

        // Allowed: GET workloads in team-a
        let ok_req = AccessRequest {
            principal: bob.clone(),
            action: Action::Get,
            resource: ResourceRef {
                api_group: "platform.rustora.io".to_owned(),
                resource: "workloads".to_owned(),
                namespace: Some("team-a".to_owned()),
                name: Some("web".to_owned()),
            },
        };
        assert!(authz.authorize(&ok_req)?.is_allowed());

        // Denied: DELETE workloads in team-a (verb not granted)
        let denied_verb = AccessRequest {
            action: Action::Delete,
            ..ok_req.clone()
        };
        assert!(!authz.authorize(&denied_verb)?.is_allowed());

        // Denied: GET workloads in team-b (cross-namespace isolation)
        let denied_ns = AccessRequest {
            principal: bob,
            action: Action::Get,
            resource: ResourceRef {
                api_group: "platform.rustora.io".to_owned(),
                resource: "workloads".to_owned(),
                namespace: Some("team-b".to_owned()),
                name: Some("web".to_owned()),
            },
        };
        assert!(!authz.authorize(&denied_ns)?.is_allowed());
        Ok(())
    }

    #[test]
    fn grants_group_cluster_admin_and_denies_unknown_principals() -> Result<()> {
        let authz = RbacAuthorizer::new(sample_policy());

        let mut admin = Principal::new("alice@rustora.io", PrincipalKind::HumanOidc);
        admin.groups.push("platform-admins".to_owned());

        let req = AccessRequest {
            principal: admin,
            action: Action::Delete,
            resource: ResourceRef {
                api_group: "platform.rustora.io".to_owned(),
                resource: "clusters".to_owned(),
                namespace: None,
                name: Some("prod-1".to_owned()),
            },
        };
        assert!(authz.authorize(&req)?.is_allowed());

        let stranger = Principal::new("stranger@external.example", PrincipalKind::HumanOidc);
        let denied = AccessRequest {
            principal: stranger,
            ..req
        };
        assert!(!authz.authorize(&denied)?.is_allowed());
        Ok(())
    }

    #[test]
    fn role_binding_never_escalates_to_same_named_cluster_role() -> Result<()> {
        // Security regression test: a restricted namespaced Role named "admin" MUST NEVER
        // inherit wildcard permissions from a ClusterRole also named "admin".
        let policy = RbacPolicy {
            roles: vec![Role {
                name: "admin".to_owned(),
                namespace: "team-a".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["platform.rustora.io".to_owned()],
                    resources: vec!["workloads".to_owned()],
                    verbs: vec![Action::Get],
                }],
            }],
            cluster_roles: vec![ClusterRole {
                name: "admin".to_owned(),
                rules: vec![PolicyRule {
                    api_groups: vec!["*".to_owned()],
                    resources: vec!["*".to_owned()],
                    verbs: vec![Action::Delete, Action::Create, Action::Get],
                }],
            }],
            role_bindings: vec![RoleBinding {
                name: "bind-local-admin".to_owned(),
                namespace: "team-a".to_owned(),
                role_kind: RoleRefKind::Role,
                role_name: "admin".to_owned(),
                subjects: vec![Subject::user("carol@rustora.io")],
            }],
            cluster_role_bindings: Vec::new(),
        };

        let authz = RbacAuthorizer::new(policy);
        let carol = Principal::new("carol@rustora.io", PrincipalKind::HumanOidc);

        // Allowed by namespaced Role/admin
        let get_req = AccessRequest {
            principal: carol.clone(),
            action: Action::Get,
            resource: ResourceRef {
                api_group: "platform.rustora.io".to_owned(),
                resource: "workloads".to_owned(),
                namespace: Some("team-a".to_owned()),
                name: Some("app".to_owned()),
            },
        };
        assert!(authz.authorize(&get_req)?.is_allowed());

        // MUST BE DENIED despite ClusterRole/admin granting Delete on *
        let del_req = AccessRequest {
            principal: carol,
            action: Action::Delete,
            resource: ResourceRef {
                api_group: "platform.rustora.io".to_owned(),
                resource: "secrets".to_owned(),
                namespace: Some("team-a".to_owned()),
                name: Some("db-creds".to_owned()),
            },
        };
        assert!(!authz.authorize(&del_req)?.is_allowed());
        Ok(())
    }

    #[test]
    fn worker_principals_and_ungranted_catalog_resources_are_denied() -> Result<()> {
        let authz = RbacAuthorizer::new(sample_policy());
        let worker = Principal::new("system:node:worker-a", PrincipalKind::WorkerNode);
        let worker_req = AccessRequest {
            principal: worker,
            action: Action::List,
            resource: ResourceRef {
                api_group: "nodes.rustora.io".to_owned(),
                resource: "nodeworkloads".to_owned(),
                namespace: Some("prod".to_owned()),
                name: None,
            },
        };
        assert!(!authz.authorize(&worker_req)?.is_allowed());

        let user = Principal::new("bob@rustora.io", PrincipalKind::HumanOidc);
        for (group, plural) in PHASE3_CATALOG_RBAC_RESOURCES {
            let req = AccessRequest {
                principal: user.clone(),
                action: Action::Get,
                resource: ResourceRef {
                    api_group: (*group).to_owned(),
                    resource: (*plural).to_owned(),
                    namespace: Some("team-a".to_owned()),
                    name: Some("web".to_owned()),
                },
            };
            assert!(
                !authz.authorize(&req)?.is_allowed(),
                "catalog resource {group}/{plural} must not be granted by default"
            );
        }
        Ok(())
    }
}
