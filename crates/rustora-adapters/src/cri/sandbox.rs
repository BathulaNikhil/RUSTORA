//! Creating, stopping and removing pod sandboxes (`G2E-DEC-12`, `G2E-DEC-16`, `G2E-DEC-17`).
//!
//! A create is sent once. Before it is sent, the adapter validates the spec, checks the runtime
//! handler and the network, looks the identity up, and prepares the log directory. While that
//! runs, a second create of the same identity is refused. After a definite failure the adapter
//! removes one partial sandbox, and only when that sandbox is proven to be ours and `NotReady`.
//! An unknown outcome is never cleaned up.

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::time::Instant;

use super::audit::{AuditRecord, NewObject, SandboxChange};
use super::client::CriClient;
use super::inspect::{AnyContainer, Matches};
use super::logs::prepare_log_dir;
use super::operation::RuntimeOperation;
use super::ownership::labels_for_sandbox;
use super::proto;
use super::security::{AppArmor, SecuritySupport, sandbox_config_base};
use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::{ContainerState, SandboxState};
use crate::spec::{PodSandboxSpec, SandboxId, SandboxIdentity, SandboxNetwork};

/// The configuration that `RunPodSandbox` sends. The caller supplies the log directory that
/// [`prepare_log_dir`] built.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidSpec`] when the spec is invalid.
pub(super) fn pod_sandbox_config(
    spec: &PodSandboxSpec,
    node: &str,
    support: SecuritySupport,
    log_directory: &str,
) -> RuntimeResult<proto::PodSandboxConfig> {
    let mut config = sandbox_config_base(spec, support)?;
    let identity = &spec.identity;
    config.metadata = Some(proto::PodSandboxMetadata {
        name: identity.name.clone(),
        uid: identity.uid.clone(),
        namespace: identity.namespace.clone(),
        attempt: identity.attempt,
    });
    log_directory.clone_into(&mut config.log_directory);
    config.dns_config = spec.dns.as_ref().map(|dns| proto::DnsConfig {
        servers: dns.servers.iter().map(ToString::to_string).collect(),
        searches: dns.searches.clone(),
        options: dns.options.clone(),
    });
    config.labels = labels_for_sandbox(node, spec);
    Ok(config)
}

/// Identities whose create is still running. Dropping the guard releases the identity, also
/// when the caller drops the future.
#[derive(Debug, Default)]
pub(super) struct Creating(Mutex<HashSet<SandboxIdentity>>);

impl Creating {
    fn lock(&self) -> MutexGuard<'_, HashSet<SandboxIdentity>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reserve(&self, identity: &SandboxIdentity) -> RuntimeResult<Reservation<'_>> {
        if !self.lock().insert(identity.clone()) {
            return Err(RuntimeError::FailedPrecondition {
                detail: "a sandbox with this identity is already being created".to_owned(),
            });
        }
        Ok(Reservation {
            creating: self,
            identity: identity.clone(),
        })
    }
}

struct Reservation<'a> {
    creating: &'a Creating,
    identity: SandboxIdentity,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.creating.lock().remove(&self.identity);
    }
}

impl CriClient {
    pub(crate) async fn run_pod_sandbox(&self, spec: &PodSandboxSpec) -> RuntimeResult<SandboxId> {
        spec.validate()?;
        let deadline = self.operation_deadline();
        let status = self.status_by(deadline).await?;
        let handler = spec.runtime_handler.clone().unwrap_or_default();
        if !handler.is_empty() && !status.handlers.iter().any(|name| name == &handler) {
            return Err(RuntimeError::InvalidSpec {
                detail: "runtime_handler is not one that the runtime reports".to_owned(),
            });
        }
        if matches!(spec.network, SandboxNetwork::PodNetwork { .. }) && !status.network_ready {
            return Err(RuntimeError::NetworkNotReady {
                detail: "a sandbox with its own network needs a ready network".to_owned(),
            });
        }
        match self.find_sandbox_by(&spec.identity, deadline).await? {
            Matches::None => {}
            Matches::One(found) => {
                return Err(RuntimeError::AlreadyExists {
                    object: "pod sandbox".to_owned(),
                    existing_id: Some(found.id.to_string()),
                });
            }
            Matches::Several(_) => {
                return Err(RuntimeError::FailedPrecondition {
                    detail: "several sandboxes have this identity; none was created".to_owned(),
                });
            }
        }

        let _reservation = self.creating.reserve(&spec.identity)?;
        if matches!(spec.network, SandboxNetwork::HostNetwork) {
            tracing::warn!(
                namespace = %spec.identity.namespace,
                name = %spec.identity.name,
                uid = %spec.identity.uid,
                attempt = spec.identity.attempt,
                "sandbox uses the host network, including the node's loopback services"
            );
        }
        let support = SecuritySupport::new(
            self.armor.is_enabled().await,
            status.supplemental_groups_policy,
        );
        let log_dir = prepare_log_dir(&self.config.log_root, &spec.identity)?;
        let log_directory = log_dir
            .to_str()
            .ok_or_else(|| RuntimeError::InvalidSpec {
                detail: "the log directory must be valid UTF-8".to_owned(),
            })?
            .to_owned();
        let config = pod_sandbox_config(spec, &self.config.node_name, support, &log_directory)?;
        let subject = format!("{}/{}", spec.identity.uid, spec.identity.attempt);

        let result = AuditRecord::run_sandbox(spec)
            .run(self.send_run(config, handler, subject, deadline), |id| {
                NewObject::Sandbox(id.clone())
            })
            .await;
        match result {
            Ok(id) => Ok(id),
            Err(error) if matches!(error, RuntimeError::OutcomeUnknown { .. }) => Err(error),
            Err(error) => {
                self.clean_partial(&spec.identity, deadline).await;
                Err(error)
            }
        }
    }

    async fn send_run(
        &self,
        config: proto::PodSandboxConfig,
        handler: String,
        subject: String,
        deadline: Instant,
    ) -> RuntimeResult<SandboxId> {
        let reply = self
            .executor
            .run(
                RuntimeOperation::RunPodSandbox,
                &subject,
                deadline,
                move |mut attempt| {
                    let config = config.clone();
                    let handler = handler.clone();
                    async move {
                        let request = attempt.request(proto::RunPodSandboxRequest {
                            config: Some(config),
                            runtime_handler: handler,
                        })?;
                        attempt.clients.runtime.run_pod_sandbox(request).await
                    }
                },
            )
            .await?;
        SandboxId::new(reply.pod_sandbox_id).map_err(|_| RuntimeError::Internal {
            detail: "the runtime returned a sandbox ID that is not usable".to_owned(),
        })
    }

    /// After a definite failure: one lookup, and a removal only for exactly one `NotReady`
    /// match. A cleanup failure is logged and never replaces the create error.
    async fn clean_partial(&self, identity: &SandboxIdentity, deadline: Instant) {
        let found = match self.find_sandbox_by(identity, deadline).await {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(
                    category = error.category(),
                    "could not look up a sandbox after a failed create"
                );
                return;
            }
        };
        let Matches::One(found) = found else {
            return;
        };
        if found.state != Some(SandboxState::NotReady) {
            return;
        }
        if self.refuse_busy_sandbox(&found.id, deadline).await.is_err() {
            tracing::warn!("a partial sandbox still has containers and was left in place");
            return;
        }
        if let Err(error) = self.stop_owned(&found.id, deadline).await {
            tracing::warn!(
                category = error.category(),
                "could not stop a partial sandbox after a failed create"
            );
            return;
        }
        if let Err(error) = self.remove_owned(&found.id, deadline).await {
            tracing::warn!(
                category = error.category(),
                "could not remove a partial sandbox after a failed create"
            );
        }
    }

    pub(crate) async fn stop_pod_sandbox(&self, id: &SandboxId) -> RuntimeResult<()> {
        let deadline = self.operation_deadline();
        let Some(inspected) = self.sandbox_for_change(id, deadline).await? else {
            return Ok(());
        };
        AuditRecord::change_sandbox(
            SandboxChange::Stop,
            id,
            Some(&inspected.status.identity),
            inspected.network,
        )
        .run(self.stop_after_check(id, deadline), |()| NewObject::None)
        .await
    }

    pub(crate) async fn remove_pod_sandbox(&self, id: &SandboxId) -> RuntimeResult<()> {
        let deadline = self.operation_deadline();
        let Some(inspected) = self.sandbox_for_change(id, deadline).await? else {
            return Ok(());
        };
        AuditRecord::change_sandbox(
            SandboxChange::Remove,
            id,
            Some(&inspected.status.identity),
            inspected.network,
        )
        .run(self.remove_after_check(id, deadline), |()| NewObject::None)
        .await
    }

    /// `None` means the sandbox is already absent. A sandbox that is not ours is an error and
    /// is not touched.
    async fn sandbox_for_change(
        &self,
        id: &SandboxId,
        deadline: Instant,
    ) -> RuntimeResult<Option<super::inspect::InspectedSandbox>> {
        match self.inspect_sandbox_by(id, deadline).await {
            Ok(inspected) => {
                self.refuse_busy_sandbox(id, deadline).await?;
                Ok(Some(inspected))
            }
            Err(RuntimeError::NotFound { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Lists every container of the sandbox, also those that are not ours.
    async fn refuse_busy_sandbox(&self, id: &SandboxId, deadline: Instant) -> RuntimeResult<()> {
        let containers = self.any_containers_by(Some(id), deadline).await?;
        if containers.iter().any(blocks_sandbox_change) {
            return Err(RuntimeError::FailedPrecondition {
                detail: "the sandbox still has a running, unknown or foreign container".to_owned(),
            });
        }
        Ok(())
    }

    async fn stop_after_check(&self, id: &SandboxId, deadline: Instant) -> RuntimeResult<()> {
        self.refuse_busy_sandbox(id, deadline).await?;
        self.stop_owned(id, deadline).await
    }

    async fn remove_after_check(&self, id: &SandboxId, deadline: Instant) -> RuntimeResult<()> {
        self.refuse_busy_sandbox(id, deadline).await?;
        self.remove_owned(id, deadline).await
    }

    async fn stop_owned(&self, id: &SandboxId, deadline: Instant) -> RuntimeResult<()> {
        let id_text = id.to_string();
        match self
            .executor
            .run(
                RuntimeOperation::StopPodSandbox,
                id.as_str(),
                deadline,
                move |mut attempt| {
                    let id_text = id_text.clone();
                    async move {
                        let request = attempt.request(proto::StopPodSandboxRequest {
                            pod_sandbox_id: id_text,
                        })?;
                        attempt.clients.runtime.stop_pod_sandbox(request).await
                    }
                },
            )
            .await
        {
            Ok(_) | Err(RuntimeError::NotFound { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn remove_owned(&self, id: &SandboxId, deadline: Instant) -> RuntimeResult<()> {
        let id_text = id.to_string();
        match self
            .executor
            .run(
                RuntimeOperation::RemovePodSandbox,
                id.as_str(),
                deadline,
                move |mut attempt| {
                    let id_text = id_text.clone();
                    async move {
                        let request = attempt.request(proto::RemovePodSandboxRequest {
                            pod_sandbox_id: id_text,
                        })?;
                        attempt.clients.runtime.remove_pod_sandbox(request).await
                    }
                },
            )
            .await
        {
            Ok(_) | Err(RuntimeError::NotFound { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn blocks_sandbox_change(container: &AnyContainer) -> bool {
    container.ours.is_none()
        || matches!(
            container.state,
            ContainerState::Running | ContainerState::Unknown
        )
}

// Used by the client constructor.
impl CriClient {
    pub(super) fn new_lifecycle() -> (Creating, AppArmor) {
        (Creating::default(), AppArmor::of_this_node())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{DnsConfig, SandboxIdentity};

    fn spec() -> PodSandboxSpec {
        let identity = SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            attempt: 1,
        };
        let mut spec = PodSandboxSpec::new(identity, 7, "web-0");
        spec.dns = Some(DnsConfig {
            servers: vec![std::net::IpAddr::from([10, 0, 0, 1])],
            searches: vec!["default.svc".to_owned()],
            options: vec!["ndots:5".to_owned()],
        });
        spec
    }

    #[test]
    fn sandbox_config_matches_expected_message() -> RuntimeResult<()> {
        let support = SecuritySupport::new(false, false);
        let config = pod_sandbox_config(
            &spec(),
            "worker-01",
            support,
            "/var/log/rustora/pods/0f8fad5b-d9cb-469f-a165-70867728950e/1",
        )?;
        let metadata = config
            .metadata
            .clone()
            .ok_or_else(|| RuntimeError::Internal {
                detail: "metadata".to_owned(),
            })?;
        assert_eq!(metadata.name, "web");
        assert_eq!(metadata.namespace, "default");
        assert_eq!(metadata.uid, "0f8fad5b-d9cb-469f-a165-70867728950e");
        assert_eq!(metadata.attempt, 1);
        assert_eq!(config.hostname, "web-0");
        assert_eq!(
            config.log_directory,
            "/var/log/rustora/pods/0f8fad5b-d9cb-469f-a165-70867728950e/1"
        );
        assert_eq!(config.port_mappings, Vec::new());
        assert_eq!(config.annotations, std::collections::HashMap::new());
        assert!(config.windows.is_none());
        let dns = config.dns_config.ok_or_else(|| RuntimeError::Internal {
            detail: "dns".to_owned(),
        })?;
        assert_eq!(dns.servers, ["10.0.0.1"]);
        assert_eq!(dns.searches, ["default.svc"]);
        assert_eq!(dns.options, ["ndots:5"]);
        let mut labels: Vec<_> = config.labels.into_iter().collect();
        labels.sort();
        assert_eq!(
            labels,
            [
                ("io.rustora.managed", "true"),
                ("io.rustora.namespace", "default"),
                ("io.rustora.node", "worker-01"),
                ("io.rustora.workload.generation", "7"),
                ("io.rustora.workload.name", "web"),
                (
                    "io.rustora.workload.uid",
                    "0f8fad5b-d9cb-469f-a165-70867728950e"
                ),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
        );
        let linux = config.linux.ok_or_else(|| RuntimeError::Internal {
            detail: "linux".to_owned(),
        })?;
        assert_eq!(linux.cgroup_parent, "");
        assert!(linux.sysctls.is_empty());
        assert!(linux.overhead.is_none());
        assert!(linux.resources.is_none());
        let security = linux
            .security_context
            .ok_or_else(|| RuntimeError::Internal {
                detail: "security".to_owned(),
            })?;
        assert!(!security.privileged);
        assert!(security.readonly_rootfs);
        Ok(())
    }
}
