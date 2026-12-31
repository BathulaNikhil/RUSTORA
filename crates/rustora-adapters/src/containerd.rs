//! Production `containerd` runtime adapter over CRI v1 (`ADR-024`).

use crate::AdapterFuture;
use crate::cri::client::CriClient;
use crate::cri::config::RuntimeConfig;
use crate::error::RuntimeResult;
use crate::runtime::{
    ContainerRuntimeAdapter, ContainerStatus, ContainerSummary, ImageFilesystemInfo, ImageInfo,
    ImageRemovalAuthorization, ImageSpec, RuntimeCapabilities, RuntimeProbe, RuntimeStatusInfo,
    RuntimeVersionInfo, SandboxStatus,
};
use crate::spec::{ContainerId, PodSandboxSpec, SandboxId};

/// Real CRI/`containerd` adapter.
#[derive(Debug)]
pub struct ContainerdRuntimeAdapter {
    client: CriClient,
}

impl ContainerdRuntimeAdapter {
    /// Builds an adapter from validated runtime configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidConfiguration`](crate::RuntimeError) when a setting is invalid.
    pub fn connect(config: RuntimeConfig) -> RuntimeResult<Self> {
        Ok(Self {
            client: CriClient::new(config)?,
        })
    }
}

impl ContainerRuntimeAdapter for ContainerdRuntimeAdapter {
    fn adapter_name(&self) -> &'static str {
        "containerd-cri-v1"
    }

    fn version(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeVersionInfo>> {
        Box::pin(self.client.version())
    }

    fn runtime_status(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeStatusInfo>> {
        Box::pin(self.client.runtime_status())
    }

    fn probe(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeProbe>> {
        Box::pin(self.client.probe())
    }

    fn capabilities(&self) -> AdapterFuture<'_, RuntimeResult<RuntimeCapabilities>> {
        Box::pin(self.client.capabilities())
    }

    fn list_images(&self) -> AdapterFuture<'_, RuntimeResult<Vec<ImageInfo>>> {
        Box::pin(self.client.list_images())
    }

    fn inspect_image<'a>(
        &'a self,
        image: &'a ImageSpec,
    ) -> AdapterFuture<'a, RuntimeResult<ImageInfo>> {
        Box::pin(self.client.inspect_image(image))
    }

    fn pull_image<'a>(
        &'a self,
        image: &'a ImageSpec,
    ) -> AdapterFuture<'a, RuntimeResult<crate::runtime::PulledImage>> {
        Box::pin(self.client.pull_image(image))
    }

    fn remove_image<'a>(
        &'a self,
        image: &'a ImageSpec,
        authorization: ImageRemovalAuthorization,
    ) -> AdapterFuture<'a, RuntimeResult<()>> {
        Box::pin(self.client.remove_image(image, authorization))
    }

    fn image_fs_info(&self) -> AdapterFuture<'_, RuntimeResult<Vec<ImageFilesystemInfo>>> {
        Box::pin(self.client.image_fs_info())
    }

    fn pod_sandbox_status<'a>(
        &'a self,
        id: &'a SandboxId,
    ) -> AdapterFuture<'a, RuntimeResult<SandboxStatus>> {
        Box::pin(self.client.pod_sandbox_status(id))
    }

    fn list_pod_sandboxes(&self) -> AdapterFuture<'_, RuntimeResult<Vec<SandboxStatus>>> {
        Box::pin(self.client.list_pod_sandboxes())
    }

    fn container_status<'a>(
        &'a self,
        id: &'a ContainerId,
    ) -> AdapterFuture<'a, RuntimeResult<ContainerStatus>> {
        Box::pin(self.client.container_status(id))
    }

    fn list_containers<'a>(
        &'a self,
        sandbox: Option<&'a SandboxId>,
    ) -> AdapterFuture<'a, RuntimeResult<Vec<ContainerSummary>>> {
        Box::pin(self.client.list_containers(sandbox))
    }

    fn sandbox_details<'a>(
        &'a self,
        id: &'a SandboxId,
    ) -> AdapterFuture<'a, RuntimeResult<crate::inspection::SandboxDetails>> {
        Box::pin(self.client.sandbox_details(id))
    }

    fn container_details<'a>(
        &'a self,
        id: &'a ContainerId,
    ) -> AdapterFuture<'a, RuntimeResult<crate::inspection::ContainerDetails>> {
        Box::pin(self.client.container_details(id))
    }

    fn list_sandboxes_where<'a>(
        &'a self,
        filter: &'a crate::inspection::SandboxFilter,
    ) -> AdapterFuture<'a, RuntimeResult<Vec<SandboxStatus>>> {
        Box::pin(self.client.list_sandboxes_where(filter))
    }

    fn list_containers_where<'a>(
        &'a self,
        filter: &'a crate::inspection::ContainerFilter,
    ) -> AdapterFuture<'a, RuntimeResult<Vec<ContainerSummary>>> {
        Box::pin(self.client.list_containers_where(filter))
    }

    fn run_pod_sandbox<'a>(
        &'a self,
        spec: &'a PodSandboxSpec,
    ) -> AdapterFuture<'a, RuntimeResult<SandboxId>> {
        Box::pin(self.client.run_pod_sandbox(spec))
    }

    fn stop_pod_sandbox<'a>(&'a self, id: &'a SandboxId) -> AdapterFuture<'a, RuntimeResult<()>> {
        Box::pin(self.client.stop_pod_sandbox(id))
    }

    fn remove_pod_sandbox<'a>(&'a self, id: &'a SandboxId) -> AdapterFuture<'a, RuntimeResult<()>> {
        Box::pin(self.client.remove_pod_sandbox(id))
    }

    fn create_container<'a>(
        &'a self,
        sandbox_id: &'a SandboxId,
        sandbox: &'a PodSandboxSpec,
        spec: &'a crate::spec::ContainerSpec,
    ) -> AdapterFuture<'a, RuntimeResult<ContainerId>> {
        Box::pin(self.client.create_container(sandbox_id, sandbox, spec))
    }

    fn start_container<'a>(&'a self, id: &'a ContainerId) -> AdapterFuture<'a, RuntimeResult<()>> {
        Box::pin(self.client.start_container(id))
    }

    fn stop_container<'a>(
        &'a self,
        id: &'a ContainerId,
        grace: std::time::Duration,
    ) -> AdapterFuture<'a, RuntimeResult<()>> {
        Box::pin(self.client.stop_container(id, grace))
    }

    fn remove_container<'a>(&'a self, id: &'a ContainerId) -> AdapterFuture<'a, RuntimeResult<()>> {
        Box::pin(self.client.remove_container(id))
    }

    fn shutdown(&self) -> AdapterFuture<'_, RuntimeResult<()>> {
        Box::pin(async {
            self.client.shutdown();
            Ok(())
        })
    }
}
