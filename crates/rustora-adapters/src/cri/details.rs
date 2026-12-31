//! Combined inspection and filtered lists, built on the inspection of `inspect.rs`.

use std::net::IpAddr;

use tokio::time::Instant;

use super::client::CriClient;
use super::inspect::{self, InspectedSandbox};
use super::ownership::{scope_selector, workload_of};
use super::proto;
use super::security::NetworkMode;
use crate::error::{RuntimeError, RuntimeResult};
use crate::inspection::{
    ContainerDetails, ContainerFilter, ReportedNetwork, SandboxDetails, SandboxFilter,
};
use crate::runtime::{
    ContainerState, ContainerStatus, ContainerSummary, SandboxState, SandboxStatus,
    WorkloadIdentity,
};
use crate::spec::{ContainerId, SandboxId, is_runtime_handler};

/// CRI expects one address per IP family. A few more are tolerated.
const MAX_ADDRESSES: usize = 8;

impl CriClient {
    pub(crate) async fn sandbox_details(&self, id: &SandboxId) -> RuntimeResult<SandboxDetails> {
        self.sandbox_details_by(id, self.operation_deadline()).await
    }

    async fn sandbox_details_by(
        &self,
        id: &SandboxId,
        deadline: Instant,
    ) -> RuntimeResult<SandboxDetails> {
        let reply = self.sandbox_reply_by(id, deadline).await?;
        sandbox_details(&self.config.node_name, id, reply)
    }

    pub(crate) async fn container_details(
        &self,
        id: &ContainerId,
    ) -> RuntimeResult<ContainerDetails> {
        let deadline = self.operation_deadline();
        let node = &self.config.node_name;
        // Only a list entry names the sandbox of a container.
        let filter = proto::ContainerFilter {
            id: id.to_string(),
            label_selector: scope_selector(node, None, None, None),
            ..proto::ContainerFilter::default()
        };
        let items = self.filtered_containers_by(filter, deadline).await?;
        let mut found: Vec<_> = inspect::container_list(node, None, &items)
            .into_iter()
            .filter(|entry| entry.id == *id)
            .collect();
        let Some(entry) = found.pop() else {
            // The status tells a missing container from a foreign one.
            self.inspect_container_by(id, deadline).await?;
            return Err(broken("the runtime did not list a container that exists"));
        };
        if !found.is_empty() {
            return Err(broken("the runtime listed one container twice"));
        }
        let sandbox = self.sandbox_details_by(&entry.sandbox_id, deadline).await?;
        let status = self.inspect_container_by(id, deadline).await?;
        container_details(entry, sandbox, status)
    }

    pub(crate) async fn list_sandboxes_where(
        &self,
        filter: &SandboxFilter,
    ) -> RuntimeResult<Vec<SandboxStatus>> {
        filter.validate()?;
        let node = &self.config.node_name;
        let request = proto::PodSandboxFilter {
            id: filter.id.as_ref().map_or_default(SandboxId::to_string),
            state: filter.state.map(sandbox_state_filter),
            label_selector: scope_selector(
                node,
                filter.namespace.as_deref(),
                filter.workload.as_ref(),
                None,
            ),
        };
        let items = self
            .filtered_sandboxes_by(request, self.operation_deadline())
            .await?;
        Ok(select_sandboxes(
            inspect::sandbox_list(node, &items),
            filter,
            &items,
        ))
    }

    pub(crate) async fn list_containers_where(
        &self,
        filter: &ContainerFilter,
    ) -> RuntimeResult<Vec<ContainerSummary>> {
        filter.validate()?;
        let deadline = self.operation_deadline();
        let node = &self.config.node_name;
        let sandbox = match &filter.sandbox {
            Some(id) => Some(self.inspect_sandbox_by(id, deadline).await?.status),
            None => None,
        };
        let request = proto::ContainerFilter {
            id: filter.id.as_ref().map_or_default(ContainerId::to_string),
            state: filter.state.and_then(container_state_filter),
            pod_sandbox_id: filter.sandbox.as_ref().map_or_default(SandboxId::to_string),
            label_selector: scope_selector(
                node,
                filter.namespace.as_deref(),
                filter.workload.as_ref(),
                filter.name.as_deref(),
            ),
        };
        let items = self.filtered_containers_by(request, deadline).await?;
        let mut ours = inspect::container_list(node, filter.sandbox.as_ref(), &items);
        if let Some(sandbox) = &sandbox
            && !ours
                .iter()
                .all(|entry| belongs_to(sandbox, &entry.workload, entry.generation))
        {
            return Err(mismatch());
        }
        if sandbox.is_none() {
            ours = self
                .containers_in_owned_sandboxes(node, ours, deadline)
                .await?;
        }
        Ok(select_containers(ours, filter, &items))
    }

    /// An unscoped list keeps a container only when its sandbox is also ours.
    async fn containers_in_owned_sandboxes(
        &self,
        node: &str,
        containers: Vec<ContainerSummary>,
        deadline: Instant,
    ) -> RuntimeResult<Vec<ContainerSummary>> {
        let request = proto::PodSandboxFilter {
            label_selector: scope_selector(node, None, None, None),
            ..proto::PodSandboxFilter::default()
        };
        let items = self.filtered_sandboxes_by(request, deadline).await?;
        let owned: Vec<_> = inspect::sandbox_list(node, &items)
            .into_iter()
            .map(|entry| entry.id)
            .collect();
        Ok(containers
            .into_iter()
            .filter(|entry| owned.contains(&entry.sandbox_id))
            .collect())
    }
}

fn sandbox_details(
    node: &str,
    id: &SandboxId,
    reply: proto::PodSandboxStatusResponse,
) -> RuntimeResult<SandboxDetails> {
    let network = reply
        .status
        .as_ref()
        .and_then(|status| status.network.clone());
    let InspectedSandbox {
        status,
        network: mode,
        runtime_handler,
    } = inspect::sandbox_status(node, id, reply)?;
    let runtime_handler = match runtime_handler.as_str() {
        "" => None,
        handler if is_runtime_handler(handler) => Some(runtime_handler),
        _ => return Err(broken("the runtime reported an invalid runtime handler")),
    };
    Ok(SandboxDetails {
        status,
        runtime_handler,
        network: mode.map(|mode| match mode {
            NetworkMode::Pod => ReportedNetwork::Pod,
            NetworkMode::Host => ReportedNetwork::Host,
        }),
        addresses: addresses(network.as_ref())?,
    })
}

fn addresses(network: Option<&proto::PodSandboxNetworkStatus>) -> RuntimeResult<Vec<IpAddr>> {
    let Some(network) = network else {
        return Ok(Vec::new());
    };
    if network.additional_ips.len() >= MAX_ADDRESSES {
        return Err(broken("the runtime reported too many addresses"));
    }
    let mut found = Vec::new();
    let all = std::iter::once(&network.ip).chain(network.additional_ips.iter().map(|ip| &ip.ip));
    for text in all.filter(|text| !text.is_empty()) {
        let address: IpAddr = text
            .parse()
            .map_err(|_| broken("the runtime reported an invalid address"))?;
        if !found.contains(&address) {
            found.push(address);
        }
    }
    Ok(found)
}

fn container_details(
    entry: ContainerSummary,
    sandbox: SandboxDetails,
    status: ContainerStatus,
) -> RuntimeResult<ContainerDetails> {
    let same = entry.id == status.id
        && entry.workload == status.workload
        && entry.generation == status.generation
        && entry.name == status.name
        && entry.attempt == status.attempt;
    if !same {
        return Err(broken(
            "the list and the status of the container contradict each other",
        ));
    }
    if !belongs_to(&sandbox.status, &status.workload, status.generation) {
        return Err(mismatch());
    }
    if let (Some(listed), Some(reported)) = (&entry.image_id, &status.image_id)
        && listed != reported
    {
        return Err(broken(
            "the list and the status of the container name different images",
        ));
    }
    Ok(ContainerDetails {
        image_id: status.image_id.clone().or(entry.image_id),
        sandbox: sandbox.status,
        runtime_handler: sandbox.runtime_handler,
        status,
    })
}

fn belongs_to(sandbox: &SandboxStatus, workload: &WorkloadIdentity, generation: u64) -> bool {
    sandbox.generation == generation && workload_of(&sandbox.identity) == *workload
}

fn sandbox_state_filter(state: SandboxState) -> proto::PodSandboxStateValue {
    let state = match state {
        SandboxState::Ready => proto::PodSandboxState::SandboxReady,
        SandboxState::NotReady => proto::PodSandboxState::SandboxNotready,
    };
    proto::PodSandboxStateValue {
        state: state.into(),
    }
}

/// An undefined number is `Unknown` too, so `Unknown` is selected here after the list.
fn container_state_filter(state: ContainerState) -> Option<proto::ContainerStateValue> {
    let state = match state {
        ContainerState::Created => proto::ContainerState::ContainerCreated,
        ContainerState::Running => proto::ContainerState::ContainerRunning,
        ContainerState::Exited => proto::ContainerState::ContainerExited,
        ContainerState::Unknown => return None,
    };
    Some(proto::ContainerStateValue {
        state: state.into(),
    })
}

fn in_scope(
    namespace: Option<&str>,
    workload: Option<&WorkloadIdentity>,
    found: &WorkloadIdentity,
) -> bool {
    namespace.is_none_or(|namespace| namespace == found.namespace)
        && workload.is_none_or(|workload| workload == found)
}

/// Runtime nanoseconds of a listed sandbox. Windows `SystemTime` cannot keep every nanosecond.
fn sandbox_created(items: &[proto::PodSandbox], id: &SandboxId) -> i64 {
    items
        .iter()
        .find(|item| item.id == id.as_str())
        .map_or(0, |item| item.created_at)
}

/// Runtime nanoseconds of a listed container.
fn container_created(items: &[proto::Container], id: &ContainerId) -> i64 {
    items
        .iter()
        .find(|item| item.id == id.as_str())
        .map_or(0, |item| item.created_at)
}

/// Checks every part of the filter again and orders by creation time, then ID.
fn select_sandboxes(
    mut all: Vec<SandboxStatus>,
    filter: &SandboxFilter,
    items: &[proto::PodSandbox],
) -> Vec<SandboxStatus> {
    all.retain(|entry| {
        filter.id.as_ref().is_none_or(|id| *id == entry.id)
            && filter.state.is_none_or(|state| entry.state == Some(state))
            && in_scope(
                filter.namespace.as_deref(),
                filter.workload.as_ref(),
                &workload_of(&entry.identity),
            )
    });
    all.sort_by(|a, b| {
        (sandbox_created(items, &a.id), &a.id).cmp(&(sandbox_created(items, &b.id), &b.id))
    });
    all
}

fn select_containers(
    mut all: Vec<ContainerSummary>,
    filter: &ContainerFilter,
    items: &[proto::Container],
) -> Vec<ContainerSummary> {
    all.retain(|entry| {
        filter.id.as_ref().is_none_or(|id| *id == entry.id)
            && filter
                .sandbox
                .as_ref()
                .is_none_or(|id| *id == entry.sandbox_id)
            && filter.state.is_none_or(|state| state == entry.state)
            && filter.name.as_ref().is_none_or(|name| *name == entry.name)
            && in_scope(
                filter.namespace.as_deref(),
                filter.workload.as_ref(),
                &entry.workload,
            )
    });
    all.sort_by(|a, b| {
        (container_created(items, &a.id), &a.id).cmp(&(container_created(items, &b.id), &b.id))
    });
    all
}

fn mismatch() -> RuntimeError {
    RuntimeError::FailedPrecondition {
        detail: "a container and its sandbox belong to different workloads or generations"
            .to_owned(),
    }
}

fn broken(detail: &str) -> RuntimeError {
    RuntimeError::Internal {
        detail: detail.to_owned(),
    }
}
