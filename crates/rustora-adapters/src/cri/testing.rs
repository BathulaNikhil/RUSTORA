//! Mock CRI runtime and in-memory network for unit tests. They prove how the client behaves,
//! not how real containerd behaves.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncWriteExt, DuplexStream, copy_bidirectional, duplex};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::task::AbortHandle;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::body::Body;
use tonic::codec::{BufferSettings, Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::codegen::http;
use tonic::server::NamedService;
use tonic::transport::Server;
use tonic::{Request, Response, Status};
use tracing::field::{Field, Visit};
use tracing::span;
use tracing::{Event, Level, Metadata, Subscriber};

use super::operation::RuntimeOperation;
use super::proto;
use super::proto::image_service_server::{ImageService, ImageServiceServer};
use super::proto::runtime_service_server::{RuntimeService, RuntimeServiceServer};
use super::transport::CriStream;
use crate::error::{RuntimeError, RuntimeResult};

const PIPE_BYTES: usize = 64 * 1024;

type Incoming = UnboundedSender<io::Result<DuplexStream>>;

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An in-memory replacement for the socket. Connections fail until a server runs.
#[derive(Clone, Default)]
pub(crate) struct MockNetwork(Arc<Network>);

#[derive(Default)]
struct Network {
    server: Mutex<Option<Incoming>>,
    relays: Mutex<Vec<AbortHandle>>,
    open_failures: Mutex<VecDeque<RuntimeError>>,
    open_delay: Mutex<Duration>,
    opened: AtomicU64,
}

impl fmt::Debug for MockNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockNetwork").finish_non_exhaustive()
    }
}

impl MockNetwork {
    /// The in-memory counterpart of opening the socket.
    pub(super) async fn open(&self) -> RuntimeResult<CriStream> {
        self.0.opened.fetch_add(1, Ordering::SeqCst);
        let delay = *lock(&self.0.open_delay);
        tokio::time::sleep(delay).await;
        if let Some(error) = lock(&self.0.open_failures).pop_front() {
            return Err(error);
        }
        let refused = || RuntimeError::RuntimeUnavailable {
            detail: "connection refused".to_owned(),
        };
        let server = lock(&self.0.server).clone().ok_or_else(refused)?;
        let (client_side, mut client_relay) = duplex(PIPE_BYTES);
        let (mut server_relay, server_side) = duplex(PIPE_BYTES);
        server.send(Ok(server_side)).map_err(|_| refused())?;
        // Going through a task allows a test to cut the connection.
        let relay = tokio::spawn(async move {
            let _ = copy_bidirectional(&mut client_relay, &mut server_relay).await;
        });
        lock(&self.0.relays).push(relay.abort_handle());
        Ok(Box::new(client_side))
    }

    /// How many connections were tried.
    pub(super) fn opened(&self) -> u64 {
        self.0.opened.load(Ordering::SeqCst)
    }

    pub(super) fn set_open_delay(&self, delay: Duration) {
        *lock(&self.0.open_delay) = delay;
    }

    /// The next connections fail with these errors, one each.
    pub(super) fn fail_open(&self, errors: impl IntoIterator<Item = RuntimeError>) {
        lock(&self.0.open_failures).extend(errors);
    }

    pub(super) fn drop_connections(&self) {
        for relay in lock(&self.0.relays).drain(..) {
            relay.abort();
        }
    }

    pub(super) fn drop_newest_connection(&self) {
        if let Some(relay) = lock(&self.0.relays).pop() {
            relay.abort();
        }
    }

    pub(super) fn stop_server(&self) {
        *lock(&self.0.server) = None;
        self.drop_connections();
    }

    /// Runs a server with the chosen services.
    pub(super) fn serve(&self, mock: &MockCri, runtime: bool, image: bool) {
        let (sender, incoming) = unbounded_channel();
        let server = Server::builder()
            .add_optional_service(runtime.then(|| RuntimeServiceServer::new(mock.clone())))
            .add_optional_service(image.then(|| ImageServiceServer::new(mock.clone())))
            .serve_with_incoming(UnboundedReceiverStream::new(incoming));
        tokio::spawn(server);
        *lock(&self.0.server) = Some(sender);
    }

    /// Runs a server whose image service answers every call with `reply` as the message.
    pub(super) fn serve_raw_images(&self, reply: &'static [u8]) {
        let (sender, incoming) = unbounded_channel();
        let server = Server::builder()
            .add_service(RawImageService(reply))
            .serve_with_incoming(UnboundedReceiverStream::new(incoming));
        tokio::spawn(server);
        *lock(&self.0.server) = Some(sender);
    }

    /// Runs a server that does not speak HTTP/2.
    pub(super) fn serve_garbage(&self) {
        let (sender, mut incoming) = unbounded_channel::<io::Result<DuplexStream>>();
        tokio::spawn(async move {
            while let Some(Ok(mut stream)) = incoming.recv().await {
                let _ = stream.write_all(&[0xff; 256]).await;
            }
        });
        *lock(&self.0.server) = Some(sender);
    }
}

/// What the mock does with one call instead of just answering it.
#[derive(Debug, Clone)]
pub(super) enum Fault {
    /// Answers later.
    Delay(Duration),
    Fail(Status),
    /// Does the work, then cuts the connection instead of answering.
    CommitThenDrop,
}

impl Fault {
    /// Longer than every timeout.
    pub(super) const HANG: Self = Self::Delay(Duration::from_hours(24));

    pub(super) fn unavailable() -> Self {
        Self::Fail(Status::unavailable("mock is unavailable"))
    }
}

struct MockState {
    version: proto::VersionResponse,
    status: proto::StatusResponse,
    calls: HashMap<RuntimeOperation, usize>,
    faults: HashMap<RuntimeOperation, VecDeque<Fault>>,
    /// By image ID.
    images: BTreeMap<String, proto::Image>,
    /// What each pull request asked for.
    pull_references: Vec<String>,
    /// The reply and the stored image of the next pulls, one each.
    pull_results: VecDeque<(String, Option<proto::Image>)>,
    status_replies: VecDeque<Option<proto::Image>>,
    status_references: Vec<String>,
    /// By the ID that a request must have, which can differ from the one in the entry.
    sandboxes: BTreeMap<String, proto::PodSandbox>,
    containers: BTreeMap<String, proto::Container>,
    ignore_filters: bool,
    sandbox_filters: Vec<proto::PodSandboxFilter>,
    container_filters: Vec<proto::ContainerFilter>,
    pull_auth: Vec<Option<proto::AuthConfig>>,
    /// Every sandbox create request, in order.
    sandbox_runs: Vec<proto::RunPodSandboxRequest>,
    next_sandbox: u64,
    /// The next creates store this many sandboxes in this state, then fail.
    run_failures: VecDeque<(Status, i32, usize)>,
    /// Network mode reported for each sandbox. `2` is the node network.
    sandbox_networks: HashMap<String, i32>,
    next_container: u64,
    /// The next creates store one container in this state, then fail.
    create_failures: VecDeque<(Status, i32)>,
    /// Grace seconds of every stop request.
    stop_timeouts: Vec<i64>,
    sandbox_handlers: HashMap<String, String>,
    /// Every container create request, in order.
    container_creates: Vec<proto::CreateContainerRequest>,
    /// Answers next creates with these IDs and stores nothing.
    create_replies: VecDeque<String>,
    /// Replaces the next container status replies.
    container_status_replies: VecDeque<Option<proto::ContainerStatus>>,
    /// Timing of the containers that were created through `CreateContainer`.
    lifecycles: HashMap<String, Lifecycle>,
    sandbox_ips: HashMap<String, proto::PodSandboxNetworkStatus>,
    /// Replaces the next sandbox status replies.
    sandbox_status_replies: VecDeque<Option<proto::PodSandboxStatus>>,
}

/// A fixed time on which the mock bases the times of created containers.
pub(super) const MOCK_EPOCH: i64 = 1_766_000_000_000_000_000;

#[derive(Default, Clone, Copy)]
struct Lifecycle {
    started_at: i64,
    finished_at: i64,
    exit_code: i32,
}

#[derive(Clone)]
pub(super) struct MockCri {
    network: MockNetwork,
    state: Arc<Mutex<MockState>>,
}

impl MockCri {
    pub(super) fn new(network: &MockNetwork) -> Self {
        Self {
            network: network.clone(),
            state: Arc::new(Mutex::new(MockState {
                version: version("1.7.24"),
                status: status(&[("RuntimeReady", true), ("NetworkReady", true)]),
                calls: HashMap::new(),
                faults: HashMap::new(),
                images: BTreeMap::new(),
                sandboxes: BTreeMap::new(),
                containers: BTreeMap::new(),
                ignore_filters: false,
                sandbox_filters: Vec::new(),
                container_filters: Vec::new(),
                pull_auth: Vec::new(),
                sandbox_runs: Vec::new(),
                next_sandbox: 1,
                run_failures: VecDeque::new(),
                sandbox_networks: HashMap::new(),
                next_container: 1,
                create_failures: VecDeque::new(),
                stop_timeouts: Vec::new(),
                sandbox_handlers: HashMap::new(),
                container_creates: Vec::new(),
                create_replies: VecDeque::new(),
                container_status_replies: VecDeque::new(),
                lifecycles: HashMap::new(),
                sandbox_ips: HashMap::new(),
                sandbox_status_replies: VecDeque::new(),
                pull_references: Vec::new(),
                pull_results: VecDeque::new(),
                status_replies: VecDeque::new(),
                status_references: Vec::new(),
            })),
        }
    }

    /// What the mock answers to `Version` from now on.
    pub(super) fn set_version(&self, reply: proto::VersionResponse) {
        lock(&self.state).version = reply;
    }

    /// What the mock answers to `Status` from now on.
    pub(super) fn set_status(&self, reply: proto::StatusResponse) {
        lock(&self.state).status = reply;
    }

    /// How many requests of this kind arrived.
    pub(super) fn calls(&self, operation: RuntimeOperation) -> usize {
        lock(&self.state)
            .calls
            .get(&operation)
            .copied()
            .unwrap_or(0)
    }

    /// The next calls get these faults, one each. Later calls succeed.
    pub(super) fn script(
        &self,
        operation: RuntimeOperation,
        faults: impl IntoIterator<Item = Fault>,
    ) {
        lock(&self.state)
            .faults
            .entry(operation)
            .or_default()
            .extend(faults);
    }

    /// Stores an image whose only name is the tag `reference`.
    pub(super) fn add_image(&self, reference: &str, id: String) {
        self.put_image(proto::Image {
            id,
            repo_tags: vec![reference.to_owned()],
            size: 42,
            ..proto::Image::default()
        });
    }

    pub(super) fn put_image(&self, image: proto::Image) {
        lock(&self.state).images.insert(image.id.clone(), image);
    }

    /// True when an image has the tag, the repository digest or the ID `reference`.
    pub(super) fn has_image(&self, reference: &str) -> bool {
        find_image(&lock(&self.state), reference).is_some()
    }

    /// The references of every pull request that arrived.
    pub(super) fn pull_references(&self) -> Vec<String> {
        lock(&self.state).pull_references.clone()
    }

    /// The next pull answers `image_ref` and stores `image`, which may be `None`.
    pub(super) fn script_pull(&self, image_ref: &str, image: Option<proto::Image>) {
        lock(&self.state)
            .pull_results
            .push_back((image_ref.to_owned(), image));
    }

    /// The next `ImageStatus` answers with this image, whatever was asked. `None` means absent.
    pub(super) fn script_status(&self, image: Option<proto::Image>) {
        lock(&self.state).status_replies.push_back(image);
    }

    /// The references of every `ImageStatus` request that arrived.
    pub(super) fn status_references(&self) -> Vec<String> {
        lock(&self.state).status_references.clone()
    }

    /// The credentials of every pull request that arrived.
    pub(super) fn pull_auth(&self) -> Vec<Option<proto::AuthConfig>> {
        lock(&self.state).pull_auth.clone()
    }

    pub(super) fn add_sandbox(&self, id: &str, sandbox: proto::PodSandbox) {
        lock(&self.state).sandboxes.insert(id.to_owned(), sandbox);
    }

    /// The next create stores `copies` sandboxes in `state` and then answers `status`.
    pub(super) fn fail_run_after_commit(&self, status: Status, state: i32, copies: usize) {
        lock(&self.state)
            .run_failures
            .push_back((status, state, copies));
    }

    /// The sandbox create requests that arrived.
    pub(super) fn sandbox_runs(&self) -> Vec<proto::RunPodSandboxRequest> {
        lock(&self.state).sandbox_runs.clone()
    }

    /// IDs of the sandboxes that the mock still has.
    pub(super) fn sandbox_ids(&self) -> Vec<String> {
        lock(&self.state).sandboxes.keys().cloned().collect()
    }

    pub(super) fn has_sandbox(&self, id: &str) -> bool {
        lock(&self.state).sandboxes.contains_key(id)
    }

    /// The next create stores a container in `state` and then answers `status`.
    pub(super) fn fail_create_after_commit(&self, status: Status, state: i32) {
        lock(&self.state).create_failures.push_back((status, state));
    }

    pub(super) fn container_ids(&self) -> Vec<String> {
        lock(&self.state).containers.keys().cloned().collect()
    }

    pub(super) fn has_container(&self, id: &str) -> bool {
        lock(&self.state).containers.contains_key(id)
    }

    /// Grace seconds sent with each `StopContainer`.
    pub(super) fn stop_timeouts(&self) -> Vec<i64> {
        lock(&self.state).stop_timeouts.clone()
    }

    /// The container create requests that arrived.
    pub(super) fn container_creates(&self) -> Vec<proto::CreateContainerRequest> {
        lock(&self.state).container_creates.clone()
    }

    /// The next create answers this ID and stores nothing.
    pub(super) fn reply_create_with(&self, id: &str) {
        lock(&self.state).create_replies.push_back(id.to_owned());
    }

    /// The next `ContainerStatus` answers this. `None` is a reply without a status.
    pub(super) fn script_container_status(&self, status: Option<proto::ContainerStatus>) {
        lock(&self.state).container_status_replies.push_back(status);
    }

    /// Changes a stored container as the runtime might.
    pub(super) fn change_container(&self, id: &str, change: impl FnOnce(&mut proto::Container)) {
        if let Some(container) = lock(&self.state).containers.get_mut(id) {
            change(container);
        }
    }

    /// The network mode that a sandbox reports from now on.
    pub(super) fn set_sandbox_network(&self, id: &str, network: i32) {
        lock(&self.state)
            .sandbox_networks
            .insert(id.to_owned(), network);
    }

    /// The runtime handler that a sandbox reports from now on.
    pub(super) fn set_sandbox_handler(&self, id: &str, handler: &str) {
        lock(&self.state)
            .sandbox_handlers
            .insert(id.to_owned(), handler.to_owned());
    }

    /// The addresses that a sandbox reports from now on.
    pub(super) fn set_sandbox_ips(&self, id: &str, ips: &[&str]) {
        let mut all = ips.iter().map(|ip| (*ip).to_owned());
        let network = proto::PodSandboxNetworkStatus {
            ip: all.next().unwrap_or_default(),
            additional_ips: all.map(|ip| proto::PodIp { ip }).collect(),
        };
        lock(&self.state).sandbox_ips.insert(id.to_owned(), network);
    }

    /// The next `PodSandboxStatus` answers this. `None` is a reply without a status.
    pub(super) fn script_sandbox_status(&self, status: Option<proto::PodSandboxStatus>) {
        lock(&self.state).sandbox_status_replies.push_back(status);
    }

    pub(super) fn add_container(&self, id: &str, container: proto::Container) {
        lock(&self.state)
            .containers
            .insert(id.to_owned(), container);
    }

    /// Lists contain everything from now on.
    pub(super) fn ignore_filters(&self) {
        lock(&self.state).ignore_filters = true;
    }

    /// Returns the filters of the sandbox lists since the last time.
    pub(super) fn take_sandbox_filters(&self) -> Vec<proto::PodSandboxFilter> {
        std::mem::take(&mut lock(&self.state).sandbox_filters)
    }

    /// Returns the filters of the container lists since the last time.
    pub(super) fn take_container_filters(&self) -> Vec<proto::ContainerFilter> {
        std::mem::take(&mut lock(&self.state).container_filters)
    }

    async fn answer<T>(
        &self,
        operation: RuntimeOperation,
        work: impl FnOnce(&mut MockState) -> T + Send,
    ) -> Result<Response<T>, Status> {
        let fault = {
            let mut state = lock(&self.state);
            *state.calls.entry(operation).or_default() += 1;
            state
                .faults
                .get_mut(&operation)
                .and_then(VecDeque::pop_front)
        };
        match &fault {
            Some(Fault::Delay(delay)) => tokio::time::sleep(*delay).await,
            Some(Fault::Fail(status)) => return Err(status.clone()),
            Some(Fault::CommitThenDrop) | None => {}
        }
        let reply = work(&mut lock(&self.state));
        if matches!(fault, Some(Fault::CommitThenDrop)) {
            self.network.drop_connections();
            std::future::pending::<()>().await;
        }
        Ok(Response::new(reply))
    }
}

/// The `Version` reply of a supported containerd.
pub(super) fn version(runtime_version: &str) -> proto::VersionResponse {
    proto::VersionResponse {
        version: "0.1.0".to_owned(),
        runtime_name: "containerd".to_owned(),
        runtime_version: runtime_version.to_owned(),
        runtime_api_version: "v1".to_owned(),
    }
}

/// A `Status` reply with these conditions.
pub(super) fn status(conditions: &[(&str, bool)]) -> proto::StatusResponse {
    let conditions = conditions
        .iter()
        .map(|(name, status)| proto::RuntimeCondition {
            r#type: (*name).to_owned(),
            status: *status,
            ..proto::RuntimeCondition::default()
        })
        .collect();
    proto::StatusResponse {
        status: Some(proto::RuntimeStatus { conditions }),
        ..proto::StatusResponse::default()
    }
}

fn reference(image: Option<proto::ImageSpec>) -> String {
    image.map_or_default(|spec| spec.image)
}

/// Like containerd, the mock finds an image by its ID or by one of its names.
fn find_image(state: &MockState, reference: &str) -> Option<proto::Image> {
    state
        .images
        .get(reference)
        .or_else(|| {
            // Like containerd, a name is compared in its normalized form.
            let asked = normalized(reference);
            state.images.values().find(|image| {
                image
                    .repo_tags
                    .iter()
                    .chain(&image.repo_digests)
                    .any(|name| normalized(name) == asked)
            })
        })
        .cloned()
}

/// The reference as a pull sends it. A name that the parser refuses stays as it is.
fn normalized(reference: &str) -> String {
    super::image::parse_image_spec(&crate::runtime::ImageSpec::new(reference))
        .map_or_else(|_| reference.to_owned(), |image| image.pull_reference())
}

/// An image ID that depends only on the reference.
fn mock_image_id(reference: &str) -> String {
    use std::fmt::Write as _;
    let mut hex = String::new();
    for byte in reference.bytes() {
        // Writing to a String cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex.truncate(64);
    format!("sha256:{hex:0<64}")
}

/// What a registry would store for a pull of `reference`.
fn pulled_image(reference: &str) -> proto::Image {
    let image = proto::Image {
        id: mock_image_id(reference),
        size: 42,
        ..proto::Image::default()
    };
    match reference.split_once('@') {
        Some(_) => proto::Image {
            repo_digests: vec![reference.to_owned()],
            ..image
        },
        None => proto::Image {
            repo_tags: vec![reference.to_owned()],
            ..image
        },
    }
}

/// containerd selects by equal labels, all of them.
fn selected(selector: &HashMap<String, String>, labels: &HashMap<String, String>) -> bool {
    selector
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
}

/// The details of a verbose reply contain environment variables.
fn refuse_verbose(verbose: bool) -> Result<(), Status> {
    if verbose {
        Err(Status::invalid_argument("the client must not ask for this"))
    } else {
        Ok(())
    }
}

#[tonic::async_trait]
impl RuntimeService for MockCri {
    async fn pod_sandbox_status(
        &self,
        request: Request<proto::PodSandboxStatusRequest>,
    ) -> Result<Response<proto::PodSandboxStatusResponse>, Status> {
        let request = request.into_inner();
        refuse_verbose(request.verbose)?;
        let found = self
            .answer(RuntimeOperation::PodSandboxStatus, |state| {
                (
                    state.sandbox_status_replies.pop_front(),
                    state.sandboxes.get(&request.pod_sandbox_id).cloned(),
                )
            })
            .await?;
        let (scripted, found) = found.into_inner();
        if let Some(status) = scripted {
            return Ok(Response::new(proto::PodSandboxStatusResponse {
                status,
                ..proto::PodSandboxStatusResponse::default()
            }));
        }
        let sandbox = found.ok_or_else(|| {
            Status::not_found("an error occurred when try to find sandbox: not found")
        })?;
        let ips = lock(&self.state).sandbox_ips.get(&sandbox.id).cloned();
        let (network, runtime_handler) = {
            let state = lock(&self.state);
            let network = state.sandbox_networks.get(&sandbox.id).copied();
            let handler = state.sandbox_handlers.get(&sandbox.id).cloned();
            (network.unwrap_or(0), handler.unwrap_or_default())
        };
        Ok(Response::new(proto::PodSandboxStatusResponse {
            status: Some(proto::PodSandboxStatus {
                id: sandbox.id,
                metadata: sandbox.metadata,
                state: sandbox.state,
                created_at: sandbox.created_at,
                labels: sandbox.labels,
                annotations: sandbox.annotations,
                runtime_handler,
                network: ips,
                linux: Some(proto::LinuxPodSandboxStatus {
                    namespaces: Some(proto::Namespace {
                        options: Some(proto::NamespaceOption {
                            network,
                            ..proto::NamespaceOption::default()
                        }),
                    }),
                }),
            }),
            ..proto::PodSandboxStatusResponse::default()
        }))
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<proto::ListPodSandboxRequest>,
    ) -> Result<Response<proto::ListPodSandboxResponse>, Status> {
        let filter = request.into_inner().filter.unwrap_or_default();
        self.answer(RuntimeOperation::ListPodSandbox, |state| {
            let items = state
                .sandboxes
                .values()
                .filter(|item| {
                    state.ignore_filters
                        || (selected(&filter.label_selector, &item.labels)
                            && (filter.id.is_empty() || filter.id == item.id)
                            && filter.state.is_none_or(|state| state.state == item.state))
                })
                .cloned()
                .collect();
            state.sandbox_filters.push(filter);
            proto::ListPodSandboxResponse { items }
        })
        .await
    }

    async fn container_status(
        &self,
        request: Request<proto::ContainerStatusRequest>,
    ) -> Result<Response<proto::ContainerStatusResponse>, Status> {
        let request = request.into_inner();
        refuse_verbose(request.verbose)?;
        let found = self
            .answer(RuntimeOperation::ContainerStatus, |state| {
                let times = state.lifecycles.get(&request.container_id).copied();
                let container = state.containers.get(&request.container_id).cloned();
                (
                    state.container_status_replies.pop_front(),
                    container,
                    times.unwrap_or_default(),
                )
            })
            .await?;
        let (scripted, container, times) = found.into_inner();
        if let Some(status) = scripted {
            return Ok(Response::new(proto::ContainerStatusResponse {
                status,
                ..proto::ContainerStatusResponse::default()
            }));
        }
        let container = container.ok_or_else(|| {
            Status::not_found("an error occurred when try to find container: not found")
        })?;
        Ok(Response::new(proto::ContainerStatusResponse {
            status: Some(proto::ContainerStatus {
                id: container.id,
                metadata: container.metadata,
                state: container.state,
                created_at: container.created_at,
                started_at: times.started_at,
                finished_at: times.finished_at,
                exit_code: times.exit_code,
                image_id: container.image_id,
                image_ref: container.image_ref,
                labels: container.labels,
                annotations: container.annotations,
                ..proto::ContainerStatus::default()
            }),
            ..proto::ContainerStatusResponse::default()
        }))
    }

    async fn list_containers(
        &self,
        request: Request<proto::ListContainersRequest>,
    ) -> Result<Response<proto::ListContainersResponse>, Status> {
        let filter = request.into_inner().filter.unwrap_or_default();
        self.answer(RuntimeOperation::ListContainers, |state| {
            let sandbox = &filter.pod_sandbox_id;
            let containers = state
                .containers
                .values()
                .filter(|item| {
                    state.ignore_filters
                        || (selected(&filter.label_selector, &item.labels)
                            && (sandbox.is_empty() || *sandbox == item.pod_sandbox_id)
                            && (filter.id.is_empty() || filter.id == item.id)
                            && filter.state.is_none_or(|state| state.state == item.state))
                })
                .cloned()
                .collect();
            state.container_filters.push(filter);
            proto::ListContainersResponse { containers }
        })
        .await
    }
    async fn version(
        &self,
        _request: Request<proto::VersionRequest>,
    ) -> Result<Response<proto::VersionResponse>, Status> {
        self.answer(RuntimeOperation::Version, |state| state.version.clone())
            .await
    }

    async fn status(
        &self,
        _request: Request<proto::StatusRequest>,
    ) -> Result<Response<proto::StatusResponse>, Status> {
        self.answer(RuntimeOperation::Status, |state| state.status.clone())
            .await
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<proto::RunPodSandboxRequest>,
    ) -> Result<Response<proto::RunPodSandboxResponse>, Status> {
        let request = request.into_inner();
        lock(&self.state).sandbox_runs.push(request.clone());
        let failure = lock(&self.state).run_failures.pop_front();
        let state = failure.as_ref().map_or(0, |(_, state, _)| *state);
        let copies = failure.as_ref().map_or(1, |(_, _, copies)| *copies);
        let reply = self
            .answer(RuntimeOperation::RunPodSandbox, |mock| {
                let mut id = String::new();
                for _ in 0..copies {
                    id = format!("{:064x}", mock.next_sandbox);
                    mock.next_sandbox += 1;
                    let config = request.config.clone().unwrap_or_default();
                    let network = config
                        .linux
                        .as_ref()
                        .and_then(|linux| linux.security_context.as_ref())
                        .and_then(|security| security.namespace_options.as_ref())
                        .map_or(0, |options| options.network);
                    mock.sandbox_networks.insert(id.clone(), network);
                    mock.sandbox_handlers
                        .insert(id.clone(), request.runtime_handler.clone());
                    mock.sandboxes.insert(
                        id.clone(),
                        proto::PodSandbox {
                            id: id.clone(),
                            metadata: config.metadata,
                            state,
                            labels: config.labels,
                            annotations: config.annotations,
                            ..proto::PodSandbox::default()
                        },
                    );
                }
                proto::RunPodSandboxResponse { pod_sandbox_id: id }
            })
            .await?;
        match failure {
            Some((status, _, _)) => Err(status),
            None => Ok(reply),
        }
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<proto::StopPodSandboxRequest>,
    ) -> Result<Response<proto::StopPodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        self.answer(RuntimeOperation::StopPodSandbox, |state| {
            if let Some(sandbox) = state.sandboxes.get_mut(&id) {
                sandbox.state = 1;
            }
            proto::StopPodSandboxResponse {}
        })
        .await
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<proto::RemovePodSandboxRequest>,
    ) -> Result<Response<proto::RemovePodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        self.answer(RuntimeOperation::RemovePodSandbox, |state| {
            state.sandboxes.remove(&id);
            state.sandbox_networks.remove(&id);
            proto::RemovePodSandboxResponse {}
        })
        .await
    }

    async fn create_container(
        &self,
        request: Request<proto::CreateContainerRequest>,
    ) -> Result<Response<proto::CreateContainerResponse>, Status> {
        let request = request.into_inner();
        lock(&self.state).container_creates.push(request.clone());
        let failure = lock(&self.state).create_failures.pop_front();
        let state = failure.as_ref().map_or(0, |(_, state)| *state);
        let reply = self
            .answer(RuntimeOperation::CreateContainer, |mock| {
                if let Some(container_id) = mock.create_replies.pop_front() {
                    return proto::CreateContainerResponse { container_id };
                }
                let id = format!("{:064x}", mock.next_container);
                mock.next_container += 1;
                mock.lifecycles.insert(id.clone(), Lifecycle::default());
                let config = request.config.clone().unwrap_or_default();
                mock.containers.insert(
                    id.clone(),
                    proto::Container {
                        id: id.clone(),
                        pod_sandbox_id: request.pod_sandbox_id.clone(),
                        metadata: config.metadata,
                        image: config.image.clone(),
                        image_ref: config
                            .image
                            .as_ref()
                            .map_or_else(String::new, |image| image.image.clone()),
                        image_id: reference(config.image),
                        created_at: MOCK_EPOCH,
                        state,
                        labels: config.labels,
                        annotations: config.annotations,
                    },
                );
                proto::CreateContainerResponse { container_id: id }
            })
            .await?;
        match failure {
            Some((status, _)) => Err(status),
            None => Ok(reply),
        }
    }

    async fn start_container(
        &self,
        request: Request<proto::StartContainerRequest>,
    ) -> Result<Response<proto::StartContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        self.answer(RuntimeOperation::StartContainer, |state| {
            if let Some(container) = state.containers.get_mut(&id) {
                container.state = 1;
            }
            if let Some(times) = state.lifecycles.get_mut(&id) {
                times.started_at = MOCK_EPOCH + 1_000_000_000;
            }
            proto::StartContainerResponse {}
        })
        .await
    }

    async fn stop_container(
        &self,
        request: Request<proto::StopContainerRequest>,
    ) -> Result<Response<proto::StopContainerResponse>, Status> {
        let request = request.into_inner();
        lock(&self.state).stop_timeouts.push(request.timeout);
        let id = request.container_id;
        self.answer(RuntimeOperation::StopContainer, |state| {
            if let Some(container) = state.containers.get_mut(&id)
                && container.state != 2
            {
                container.state = 2;
                if let Some(times) = state.lifecycles.get_mut(&id) {
                    times.finished_at = MOCK_EPOCH + 2_000_000_000;
                    times.exit_code = 143;
                }
            }
            proto::StopContainerResponse {}
        })
        .await
    }

    async fn remove_container(
        &self,
        request: Request<proto::RemoveContainerRequest>,
    ) -> Result<Response<proto::RemoveContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        self.answer(RuntimeOperation::RemoveContainer, |state| {
            state.containers.remove(&id);
            state.lifecycles.remove(&id);
            proto::RemoveContainerResponse {}
        })
        .await
    }
}

#[tonic::async_trait]
impl ImageService for MockCri {
    async fn list_images(
        &self,
        _request: Request<proto::ListImagesRequest>,
    ) -> Result<Response<proto::ListImagesResponse>, Status> {
        self.answer(RuntimeOperation::ListImages, |state| {
            proto::ListImagesResponse {
                images: state.images.values().cloned().collect(),
            }
        })
        .await
    }

    async fn image_status(
        &self,
        request: Request<proto::ImageStatusRequest>,
    ) -> Result<Response<proto::ImageStatusResponse>, Status> {
        let reference = reference(request.into_inner().image);
        lock(&self.state).status_references.push(reference.clone());
        self.answer(RuntimeOperation::ImageStatus, |state| {
            let image = match state.status_replies.pop_front() {
                Some(scripted) => scripted,
                None => find_image(state, &reference),
            };
            proto::ImageStatusResponse {
                image,
                info: HashMap::new(),
            }
        })
        .await
    }

    async fn pull_image(
        &self,
        request: Request<proto::PullImageRequest>,
    ) -> Result<Response<proto::PullImageResponse>, Status> {
        let request = request.into_inner();
        {
            let mut state = lock(&self.state);
            state.pull_auth.push(request.auth);
            state.pull_references.push(reference(request.image.clone()));
        }
        let reference = reference(request.image);
        self.answer(RuntimeOperation::PullImage, |state| {
            let (image_ref, image) = state
                .pull_results
                .pop_front()
                .unwrap_or_else(|| (mock_image_id(&reference), Some(pulled_image(&reference))));
            if let Some(image) = image {
                state.images.insert(image.id.clone(), image);
            }
            proto::PullImageResponse { image_ref }
        })
        .await
    }

    async fn remove_image(
        &self,
        request: Request<proto::RemoveImageRequest>,
    ) -> Result<Response<proto::RemoveImageResponse>, Status> {
        let reference = reference(request.into_inner().image);
        self.answer(RuntimeOperation::RemoveImage, |state| {
            if let Some(image) = find_image(state, &reference) {
                state.images.remove(&image.id);
            }
            proto::RemoveImageResponse {}
        })
        .await
    }

    async fn image_fs_info(
        &self,
        _request: Request<proto::ImageFsInfoRequest>,
    ) -> Result<Response<proto::ImageFsInfoResponse>, Status> {
        self.answer(RuntimeOperation::ImageFsInfo, |_| {
            proto::ImageFsInfoResponse::default()
        })
        .await
    }
}

/// Keeps callsites enabled when a test thread has no subscriber of its own.
struct EnableTracing;

impl Subscriber for EnableTracing {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _attributes: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, _event: &Event<'_>) {}

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

/// A parallel test with no subscriber must not disable a warning that another test captures.
pub(crate) fn keep_tracing_enabled() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(EnableTracing);
    });
}

/// Everything that was logged while this was the subscriber, from every library and at every
/// level.
#[derive(Debug, Clone, Default)]
pub(crate) struct LogCapture(Arc<Mutex<Vec<LogEvent>>>);

/// One event, or the fields of one span.
#[derive(Debug, Clone)]
pub(crate) struct LogEvent {
    pub(crate) target: String,
    pub(crate) level: Level,
    pub(crate) fields: BTreeMap<String, String>,
}

impl LogEvent {
    fn new(metadata: &Metadata<'_>) -> Self {
        Self {
            target: metadata.target().to_owned(),
            level: *metadata.level(),
            fields: BTreeMap::new(),
        }
    }

    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

impl Visit for LogEvent {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_str(field, &format!("{value:?}"));
    }
}

impl LogCapture {
    /// Returns what was logged since the last time.
    pub(crate) fn take(&self) -> Vec<LogEvent> {
        std::mem::take(&mut lock(&self.0))
    }
}

impl Subscriber for LogCapture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
        let mut event = LogEvent::new(attributes.metadata());
        attributes.record(&mut event);
        lock(&self.0).push(event);
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, values: &span::Record<'_>) {
        let mut event = LogEvent {
            target: "span".to_owned(),
            level: Level::TRACE,
            fields: BTreeMap::new(),
        };
        values.record(&mut event);
        lock(&self.0).push(event);
    }

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut captured = LogEvent::new(event.metadata());
        event.record(&mut captured);
        lock(&self.0).push(captured);
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

#[derive(Clone)]
struct RawImageService(&'static [u8]);

impl NamedService for RawImageService {
    const NAME: &'static str = "runtime.v1.ImageService";
}

impl tower::Service<http::Request<Body>> for RawImageService {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let reply = self.0;
        let respond = tower::service_fn(move |_: Request<()>| async move {
            Ok::<_, Status>(Response::new(reply))
        });
        Box::pin(async move {
            Ok(tonic::server::Grpc::new(RawCodec)
                .unary(respond, request)
                .await)
        })
    }
}

/// Ignores the request and sends the given bytes as the message.
struct RawCodec;

impl Codec for RawCodec {
    type Encode = &'static [u8];
    type Decode = ();
    type Encoder = Self;
    type Decoder = Self;

    fn encoder(&mut self) -> Self {
        Self
    }

    fn decoder(&mut self) -> Self {
        Self
    }
}

impl Encoder for RawCodec {
    type Item = &'static [u8];
    type Error = Status;

    fn encode(&mut self, item: &'static [u8], buffer: &mut EncodeBuf<'_>) -> Result<(), Status> {
        bytes_mut(buffer, item);
        Ok(())
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

impl Decoder for RawCodec {
    type Item = ();
    type Error = Status;

    fn decode(&mut self, buffer: &mut DecodeBuf<'_>) -> Result<Option<()>, Status> {
        use prost::bytes::Buf;
        buffer.advance(buffer.remaining());
        Ok(Some(()))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

fn bytes_mut(buffer: &mut EncodeBuf<'_>, item: &[u8]) {
    use prost::bytes::BufMut;
    buffer.put_slice(item);
}
