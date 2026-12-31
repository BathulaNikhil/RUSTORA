//! Typed native catalog REST handlers for `Workload`, operator `NodeWorkload` reads,
//! `ReplicaSet`, and later mounted controller kinds (`ADR-032`, `ADR-035`).
//!
//! Worker register/heartbeat live on the mTLS nest. Workload list/watch/status stay HTTP 501.
//! Unmounted catalog kinds remain HTTP 501 until their work packages mount them.

use std::convert::Infallible;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use futures_util::{Stream, StreamExt};
use jiff::Timestamp;
use rustora_core::resource::{
    next_generation, reject_client_deletion_timestamp, validate_deletion_timestamp_transition,
    validate_finalizer_update, validate_owner_reference_update,
};
use rustora_core::{
    CatalogEntry, CatalogListRequest, CatalogListResponse, NODE_WORKLOAD_KIND, NodeWorkload,
    NodeWorkloadStatusUpdateRequest, REPLICASET_KIND, ReplicaSet, ReplicaSetCreateRequest,
    ReplicaSetStatusUpdateRequest, ReplicaSetUpdateRequest, ResourceVersion, Result, RustoraError,
    WORKLOAD_KIND, Workload, WorkloadCreateRequest, WorkloadStatusUpdateRequest,
    WorkloadUpdateRequest, catalog_by_kind, replicaset_type_meta, validate_catalog_delete,
    validate_catalog_list_request, validate_dns_label, validate_node_workload_status_update,
    validate_node_workload_stored, validate_replicaset_create, validate_replicaset_status_update,
    validate_replicaset_stored, validate_replicaset_update, validate_resource_version_input,
    validate_workload, validate_workload_create, validate_workload_status_update,
    validate_workload_stored, validate_workload_update, workload_type_meta,
};
use rustora_events::{DomainEvent, EventType};
use rustora_security::{Action, ResourceRef};
use rustora_state::{CompareAndSwap, Keyspace, ListOptions};
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::rest::{
    ApiErrorResponse, ApiState, enforce_authn_authz, error_response, extract_request_id,
    record_response_metrics, require_state_store,
};

const WORKLOAD_COLLECTION_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/workloads";
const WORKLOAD_ITEM_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/workloads/:name";
const WORKLOAD_STATUS_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/workloads/:name/status";
const WORKLOAD_WATCH_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/workloads/watch";
const NODE_WORKLOAD_COLLECTION_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/nodeworkloads";
const NODE_WORKLOAD_ITEM_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/nodeworkloads/:name";
const NODE_WORKLOAD_STATUS_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/nodeworkloads/:name/status";
const NODE_WORKLOAD_WATCH_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/nodeworkloads/watch";
const REPLICASET_COLLECTION_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/replicasets";
const REPLICASET_ITEM_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/replicasets/:name";
const REPLICASET_STATUS_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/replicasets/:name/status";
const REPLICASET_WATCH_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/replicasets/watch";
const CATALOG_DISCOVERY_ROUTE: &str = "/api/v1alpha1/catalog";
const UNMOUNTED_CATALOG_MESSAGE: &str = "typed catalog handler is not mounted in this work package";

/// Mounts the approved typed Workload APIs and operator `NodeWorkload` reads.
pub fn catalog_routes() -> Router<ApiState> {
    let router = Router::new()
        .route(
            "/api/v1alpha1/namespaces/{namespace}/workloads",
            get(list_workloads).post(create_workload),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/workloads/watch",
            get(watch_workloads),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/workloads/{name}",
            get(get_workload)
                .put(update_workload)
                .delete(delete_workload),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/workloads/{name}/status",
            put(update_workload_status),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/nodeworkloads",
            get(list_node_workloads).post(unimplemented_node_workload_collection),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/nodeworkloads/watch",
            get(watch_node_workloads),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/nodeworkloads/{name}",
            get(get_node_workload)
                .put(unimplemented_node_workload_item)
                .delete(unimplemented_node_workload_item),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/nodeworkloads/{name}/status",
            put(update_node_workload_status),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/replicasets",
            get(list_replicasets).post(create_replicaset),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/replicasets/watch",
            get(watch_replicasets),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/replicasets/{name}",
            get(get_replicaset)
                .put(update_replicaset)
                .delete(delete_replicaset),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/replicasets/{name}/status",
            put(update_replicaset_status),
        )
        .route(
            CATALOG_DISCOVERY_ROUTE,
            get(unimplemented_catalog_discovery),
        );

    let router = crate::catalog_deployment::mount_deployment_routes(router);
    crate::catalog_named::mount_named_catalog_routes(router)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogListQuery {
    pub(crate) limit: Option<usize>,
    pub(crate) continue_token: Option<String>,
    pub(crate) resource_version: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogDeleteQuery {
    pub(crate) resource_version: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogWatchQuery {
    pub(crate) resource_version: Option<u64>,
}

pub(crate) fn catalog_entry(kind: &str) -> Result<&'static CatalogEntry> {
    catalog_by_kind(kind).ok_or_else(|| RustoraError::internal("catalog kind is not registered"))
}

fn catalog_resource_ref(entry: CatalogEntry, namespace: &str, name: Option<String>) -> ResourceRef {
    ResourceRef {
        api_group: entry.group.to_owned(),
        resource: entry.plural.to_owned(),
        namespace: Some(namespace.to_owned()),
        name,
    }
}

pub(crate) fn reject_reserved_catalog_name(name: &str) -> Result<()> {
    if name == "watch" || name == "status" {
        return Err(
            RustoraError::invalid_argument("reserved catalog name").with_detail(
                "metadata.name",
                "watch and status are reserved path segments",
            ),
        );
    }
    Ok(())
}

pub(crate) fn require_path_namespace(
    namespace: &str,
    metadata_namespace: Option<&str>,
) -> Result<()> {
    validate_dns_label(namespace, "namespace")?;
    match metadata_namespace {
        Some(ns) if ns == namespace => Ok(()),
        Some(_) => Err(RustoraError::invalid_argument(
            "metadata.namespace must match the request path",
        )
        .with_detail("metadata.namespace", "path and body namespaces differ")),
        None => Err(RustoraError::invalid_argument(
            "namespaced resource requires metadata.namespace",
        )
        .with_detail("metadata.namespace", "required")),
    }
}

pub(crate) fn sanitize_store_error(err: RustoraError) -> RustoraError {
    match err.code() {
        rustora_core::ErrorCode::Internal => {
            RustoraError::internal("authoritative catalog persistence failed")
        }
        _ => err,
    }
}

pub(crate) async fn authorize(
    state: &ApiState,
    headers: &HeaderMap,
    request_id: &str,
    action: Action,
    entry: CatalogEntry,
    namespace: &str,
    name: Option<String>,
) -> Result<()> {
    enforce_authn_authz(
        state,
        headers,
        request_id,
        action,
        catalog_resource_ref(entry, namespace, name),
    )
    .await
    .map(|_| ())
}

fn decode_object<T: DeserializeOwned>(payload: &[u8]) -> Result<T> {
    serde_json::from_slice(payload)
        .map_err(|_| RustoraError::internal("failed to decode stored catalog resource"))
}

pub(crate) fn decode_stamped<T: DeserializeOwned>(
    payload: &[u8],
    rv: ResourceVersion,
) -> Result<T> {
    let mut value: serde_json::Value = decode_object(payload)?;
    if let Some(metadata) = value.get_mut("metadata") {
        metadata["resourceVersion"] = serde_json::json!(rv.as_u64());
    }
    serde_json::from_value(value)
        .map_err(|_| RustoraError::internal("failed to decode stored catalog resource"))
}

pub(crate) fn encode_object<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|_| RustoraError::internal("failed to serialize catalog resource"))
}

async fn create_workload(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    headers: HeaderMap,
    Json(request): Json<WorkloadCreateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match create_workload_inner(&state, &namespace, &headers, &request_id, request).await {
        Ok(workload) => {
            record_response_metrics(
                &state,
                "POST",
                WORKLOAD_COLLECTION_ROUTE,
                StatusCode::CREATED,
                started,
                None,
            );
            (StatusCode::CREATED, Json(workload)).into_response()
        }
        Err(err) => error_response(
            &state,
            "POST",
            WORKLOAD_COLLECTION_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn create_workload_inner(
    state: &ApiState,
    namespace: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: WorkloadCreateRequest,
) -> Result<Workload> {
    let entry = *catalog_entry(WORKLOAD_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Create,
        entry,
        namespace,
        Some(request.metadata.name.clone()),
    )
    .await?;
    validate_workload_create(&request)?;
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;
    reject_reserved_catalog_name(&request.metadata.name)?;
    reject_client_deletion_timestamp(request.metadata.deletion_timestamp)?;

    let mut metadata =
        rustora_core::ObjectMeta::new(request.metadata.name.clone(), Some(namespace.to_owned()))?;
    metadata.labels = request.metadata.labels;
    metadata.annotations = request.metadata.annotations;
    metadata.finalizers = request.metadata.finalizers;
    metadata.owner_references = request.metadata.owner_references;
    metadata.validate_write()?;

    let mut workload = Workload {
        type_meta: workload_type_meta(),
        metadata,
        spec: request.spec,
        status: None,
    };
    validate_workload(&workload)?;

    let store = require_state_store(state)?;
    let key = state.keyspace.catalog_resource_key(
        WORKLOAD_KIND,
        Some(namespace),
        &workload.metadata.name,
    )?;
    let payload = encode_object(&workload)?;
    let rv = store
        .put(&key, payload, CompareAndSwap::MustNotExist)
        .await?;
    workload.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceCreated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name: &workload.metadata.name,
        },
    )
    .await;
    Ok(workload)
}

async fn get_workload(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    get_catalog_object::<Workload>(
        state,
        namespace,
        name,
        headers,
        WORKLOAD_KIND,
        WORKLOAD_ITEM_ROUTE,
        validate_workload_stored,
    )
    .await
}

async fn get_node_workload(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    get_catalog_object::<NodeWorkload>(
        state,
        namespace,
        name,
        headers,
        NODE_WORKLOAD_KIND,
        NODE_WORKLOAD_ITEM_ROUTE,
        validate_node_workload_stored,
    )
    .await
}

pub(crate) async fn get_catalog_object<T>(
    state: ApiState,
    namespace: String,
    name: String,
    headers: HeaderMap,
    kind: &str,
    route: &str,
    validate: fn(&T) -> Result<()>,
) -> Response
where
    T: DeserializeOwned + Serialize,
{
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match get_catalog_object_inner::<T>(
        &state,
        &namespace,
        &name,
        &headers,
        &request_id,
        kind,
        validate,
    )
    .await
    {
        Ok(object) => {
            record_response_metrics(&state, "GET", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(object)).into_response()
        }
        Err(err) => error_response(
            &state,
            "GET",
            route,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn get_catalog_object_inner<T>(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    kind: &str,
    validate: fn(&T) -> Result<()>,
) -> Result<T>
where
    T: DeserializeOwned,
{
    validate_dns_label(namespace, "namespace")?;
    let entry = *catalog_entry(kind)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Get,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(kind, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("{kind} '{name}' not found")))?;
    let object: T = decode_stamped(&stored.payload, stored.resource_version)?;
    validate(&object)?;
    Ok(object)
}

async fn list_workloads(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogListQuery>,
    headers: HeaderMap,
) -> Response {
    list_catalog_objects::<Workload>(
        state,
        namespace,
        query,
        headers,
        WORKLOAD_KIND,
        WORKLOAD_COLLECTION_ROUTE,
        validate_workload_stored,
    )
    .await
}

async fn list_node_workloads(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogListQuery>,
    headers: HeaderMap,
) -> Response {
    list_catalog_objects::<NodeWorkload>(
        state,
        namespace,
        query,
        headers,
        NODE_WORKLOAD_KIND,
        NODE_WORKLOAD_COLLECTION_ROUTE,
        validate_node_workload_stored,
    )
    .await
}

pub(crate) async fn list_catalog_objects<T>(
    state: ApiState,
    namespace: String,
    query: CatalogListQuery,
    headers: HeaderMap,
    kind: &str,
    route: &str,
    validate: fn(&T) -> Result<()>,
) -> Response
where
    T: DeserializeOwned + Serialize,
{
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match list_catalog_objects_inner::<T>(
        &state,
        &namespace,
        query,
        &headers,
        &request_id,
        kind,
        validate,
    )
    .await
    {
        Ok(list) => {
            record_response_metrics(&state, "GET", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(list)).into_response()
        }
        Err(err) => error_response(
            &state,
            "GET",
            route,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

/// Accepts a continuation token only if it is an object key of the authorized collection.
///
/// The token is client input that becomes the start of an etcd range. Anything outside the
/// kind and namespace that were just authorized would widen the read past that authorization.
/// The error is the same for every rejected token, so it reveals nothing about other namespaces.
fn validate_continue_token(
    keyspace: &Keyspace,
    kind: &str,
    namespace: &str,
    prefix: &str,
    token: &str,
) -> Result<()> {
    let names_collection_object = token.strip_prefix(prefix).is_some_and(|name| {
        keyspace
            .catalog_resource_key(kind, Some(namespace), name)
            .is_ok()
    });
    if names_collection_object {
        return Ok(());
    }
    Err(
        RustoraError::invalid_argument("invalid continue token").with_detail(
            "continueToken",
            "must be a token returned by this collection",
        ),
    )
}

async fn list_catalog_objects_inner<T>(
    state: &ApiState,
    namespace: &str,
    query: CatalogListQuery,
    headers: &HeaderMap,
    request_id: &str,
    kind: &str,
    validate: fn(&T) -> Result<()>,
) -> Result<CatalogListResponse<T>>
where
    T: DeserializeOwned,
{
    validate_dns_label(namespace, "namespace")?;
    let entry = *catalog_entry(kind)?;
    authorize(
        state,
        headers,
        request_id,
        Action::List,
        entry,
        namespace,
        None,
    )
    .await?;
    let limit = validate_catalog_list_request(&CatalogListRequest {
        limit: query.limit,
        continue_token: query.continue_token.clone(),
        resource_version: query.resource_version,
    })?;
    let prefix = state.keyspace.catalog_collection_prefix(entry, namespace)?;
    if let Some(token) = query.continue_token.as_deref() {
        validate_continue_token(&state.keyspace, kind, namespace, &prefix, token)?;
    }
    let store = require_state_store(state)?;
    let page = store
        .list_page(
            &prefix,
            ListOptions {
                limit,
                revision: query.resource_version.map(ResourceVersion),
                continue_after_key: query.continue_token.clone(),
            },
        )
        .await?;
    let mut items = Vec::with_capacity(page.objects.len());
    let mut last_key = None;
    for object in page.objects {
        let decoded: T = decode_stamped(&object.payload, object.resource_version)?;
        validate(&decoded)?;
        last_key = Some(object.key);
        items.push(decoded);
    }
    Ok(CatalogListResponse {
        resource_version: page.revision,
        items,
        continue_token: if page.more { last_key } else { None },
    })
}

async fn update_workload(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<WorkloadUpdateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match update_workload_inner(&state, &namespace, &name, &headers, &request_id, request).await {
        Ok(workload) => {
            record_response_metrics(
                &state,
                "PUT",
                WORKLOAD_ITEM_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(workload)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            WORKLOAD_ITEM_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

#[allow(clippy::too_many_lines)]
async fn update_workload_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: WorkloadUpdateRequest,
) -> Result<Workload> {
    let entry = *catalog_entry(WORKLOAD_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Update,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    validate_workload_update(&request)?;
    if request.metadata.name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(WORKLOAD_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("Workload '{name}' not found")))?;
    let current: Workload = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_workload_stored(&current)?;
    if current.metadata.resource_version.as_u64() != request.metadata.resource_version.as_u64() {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored Workload",
        ));
    }
    validate_deletion_timestamp_transition(
        current.metadata.deletion_timestamp,
        request.metadata.deletion_timestamp,
    )?;
    if request.metadata.uid != current.metadata.uid {
        return Err(RustoraError::invalid_argument("metadata.uid is immutable")
            .with_detail("metadata.uid", "uid cannot change after create"));
    }
    let deleting = current.metadata.deletion_timestamp.is_some();
    if deleting && current.spec != request.spec {
        return Err(RustoraError::failed_precondition(
            "spec is frozen after deletion begins",
        ));
    }
    validate_owner_reference_update(
        &current.metadata.owner_references,
        &request.metadata.owner_references,
        deleting,
    )?;
    validate_finalizer_update(
        &current.metadata.finalizers,
        &request.metadata.finalizers,
        deleting,
    )?;

    let spec_changed = current.spec != request.spec;
    let mut next = current.clone();
    next.metadata.labels = request.metadata.labels;
    next.metadata.annotations = request.metadata.annotations;
    next.metadata.finalizers = request.metadata.finalizers.clone();
    next.metadata.owner_references = request.metadata.owner_references;
    next.spec = request.spec;
    next.metadata.generation = next_generation(current.metadata.generation, spec_changed)?;
    next.status = current.status;
    validate_workload_stored(&next)?;

    if deleting && next.metadata.finalizers.is_empty() {
        reject_blocking_dependents(state, namespace, current.metadata.uid).await?;
        let rv = store
            .delete(&key, current.metadata.resource_version)
            .await?;
        next.metadata.resource_version = rv;
        publish_catalog_event(
            state,
            CatalogEvent {
                request_id,
                event_type: EventType::ResourceDeleted,
                key: key.as_str(),
                rv,
                entry,
                namespace,
                name,
            },
        )
        .await;
        return Ok(next);
    }

    let payload = encode_object(&next)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(current.metadata.resource_version),
        )
        .await?;
    next.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceUpdated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name,
        },
    )
    .await;
    Ok(next)
}

async fn update_workload_status(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<WorkloadStatusUpdateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match update_workload_status_inner(&state, &namespace, &name, &headers, &request_id, request)
        .await
    {
        Ok(workload) => {
            record_response_metrics(
                &state,
                "PUT",
                WORKLOAD_STATUS_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(workload)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            WORKLOAD_STATUS_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn update_workload_status_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: WorkloadStatusUpdateRequest,
) -> Result<Workload> {
    let entry = *catalog_entry(WORKLOAD_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Update,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    validate_workload_status_update(&request)?;
    if request.metadata.name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(WORKLOAD_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("Workload '{name}' not found")))?;
    let current: Workload = decode_stamped(&stored.payload, stored.resource_version)?;
    if current.metadata.resource_version.as_u64() != request.metadata.resource_version.as_u64() {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored Workload",
        ));
    }
    request
        .status
        .validate_against_generation(current.metadata.generation)?;
    let mut next = current.clone();
    next.status = Some(request.status);
    validate_workload_stored(&next)?;
    let payload = encode_object(&next)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(current.metadata.resource_version),
        )
        .await?;
    next.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceUpdated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name,
        },
    )
    .await;
    Ok(next)
}

async fn update_node_workload_status(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<NodeWorkloadStatusUpdateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match update_node_workload_status_inner(
        &state,
        &namespace,
        &name,
        &headers,
        &request_id,
        request,
    )
    .await
    {
        Ok(object) => {
            record_response_metrics(
                &state,
                "PUT",
                NODE_WORKLOAD_STATUS_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(object)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            NODE_WORKLOAD_STATUS_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn update_node_workload_status_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: NodeWorkloadStatusUpdateRequest,
) -> Result<NodeWorkload> {
    let entry = *catalog_entry(NODE_WORKLOAD_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Update,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    validate_node_workload_status_update(&request)?;
    if request.metadata.name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(NODE_WORKLOAD_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("NodeWorkload '{name}' not found")))?;
    let current: NodeWorkload = decode_stamped(&stored.payload, stored.resource_version)?;
    if current.metadata.resource_version.as_u64() != request.metadata.resource_version.as_u64() {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored NodeWorkload",
        ));
    }
    rustora_core::resource::validate_observed_generation(
        request.status.observed_generation,
        current.metadata.generation,
    )?;
    let mut next = current.clone();
    next.status = Some(request.status);
    validate_node_workload_stored(&next)?;
    let payload = encode_object(&next)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(current.metadata.resource_version),
        )
        .await?;
    next.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceUpdated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name,
        },
    )
    .await;
    Ok(next)
}

async fn delete_workload(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    Query(query): Query<CatalogDeleteQuery>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match delete_workload_inner(&state, &namespace, &name, query, &headers, &request_id).await {
        Ok((status, body)) => {
            record_response_metrics(&state, "DELETE", WORKLOAD_ITEM_ROUTE, status, started, None);
            (status, Json(body)).into_response()
        }
        Err(err) => error_response(
            &state,
            "DELETE",
            WORKLOAD_ITEM_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn delete_workload_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    query: CatalogDeleteQuery,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<(StatusCode, Workload)> {
    let entry = *catalog_entry(WORKLOAD_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Delete,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    let resource_version = query.resource_version.ok_or_else(|| {
        RustoraError::invalid_argument("resourceVersion is required for catalog delete")
            .with_detail("resourceVersion", "required")
    })?;
    validate_catalog_delete(&rustora_core::CatalogDeleteRequest { resource_version })?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(WORKLOAD_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("Workload '{name}' not found")))?;
    let mut current: Workload = decode_stamped(&stored.payload, stored.resource_version)?;
    if current.metadata.resource_version.as_u64() != resource_version {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored Workload",
        ));
    }

    if current.metadata.finalizers.is_empty() {
        reject_blocking_dependents(state, namespace, current.metadata.uid).await?;
        let rv = store
            .delete(&key, current.metadata.resource_version)
            .await?;
        current.metadata.resource_version = rv;
        publish_catalog_event(
            state,
            CatalogEvent {
                request_id,
                event_type: EventType::ResourceDeleted,
                key: key.as_str(),
                rv,
                entry,
                namespace,
                name,
            },
        )
        .await;
        return Ok((StatusCode::OK, current));
    }

    if current.metadata.deletion_timestamp.is_some() {
        return Err(RustoraError::failed_precondition(
            "resource is deleting and finalizers remain",
        ));
    }

    current.metadata.deletion_timestamp = Some(Timestamp::now());
    let payload = encode_object(&current)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(current.metadata.resource_version),
        )
        .await?;
    current.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceUpdated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name,
        },
    )
    .await;
    Ok((StatusCode::OK, current))
}

async fn watch_workloads(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogWatchQuery>,
    headers: HeaderMap,
) -> Response {
    watch_catalog(
        state,
        namespace,
        query,
        headers,
        WORKLOAD_KIND,
        WORKLOAD_WATCH_ROUTE,
    )
    .await
}

async fn watch_node_workloads(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogWatchQuery>,
    headers: HeaderMap,
) -> Response {
    watch_catalog(
        state,
        namespace,
        query,
        headers,
        NODE_WORKLOAD_KIND,
        NODE_WORKLOAD_WATCH_ROUTE,
    )
    .await
}

pub(crate) async fn watch_catalog(
    state: ApiState,
    namespace: String,
    query: CatalogWatchQuery,
    headers: HeaderMap,
    kind: &str,
    route: &str,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let result = async {
        validate_dns_label(&namespace, "namespace")?;
        let entry = *catalog_entry(kind)?;
        authorize(
            &state,
            &headers,
            &request_id,
            Action::Watch,
            entry,
            &namespace,
            None,
        )
        .await?;
        validate_resource_version_input(query.resource_version)?;
        let store = require_state_store(&state)?;
        let prefix = state
            .keyspace
            .catalog_collection_prefix(entry, &namespace)?;
        store
            .watch(&prefix, query.resource_version.map(ResourceVersion))
            .await
    }
    .await;

    let watch_stream = match result {
        Ok(stream) => stream,
        Err(err) => {
            return error_response(
                &state,
                "GET",
                route,
                started,
                request_id,
                &sanitize_store_error(err),
            );
        }
    };

    let shutdown_rx = state.shutdown_rx.clone();
    let sse_stream = futures_util::stream::unfold(
        (watch_stream, shutdown_rx),
        |(mut stream, mut shutdown)| async move {
            let next_item = if let Some(ref mut rx) = shutdown {
                if *rx.borrow() {
                    return None;
                }
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return None;
                        }
                        stream.next().await
                    }
                    item = stream.next() => item,
                }
            } else {
                stream.next().await
            };
            let item = next_item?;
            let sse_event = match item {
                Ok(ev) => {
                    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                    Ok::<SseEvent, Infallible>(SseEvent::default().event("watch").data(data))
                }
                Err(err) => {
                    let payload = serde_json::to_string(&ApiErrorResponse::from_error(&err, None))
                        .unwrap_or_else(|_| "{}".to_owned());
                    Ok::<SseEvent, Infallible>(SseEvent::default().event("error").data(payload))
                }
            };
            Some((sse_event, (stream, shutdown)))
        },
    );
    let boxed: std::pin::Pin<
        Box<dyn Stream<Item = std::result::Result<SseEvent, Infallible>> + Send>,
    > = Box::pin(sse_stream);
    record_response_metrics(&state, "GET", route, StatusCode::OK, started, None);
    Sse::new(boxed)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

pub(crate) struct CatalogEvent<'a> {
    pub(crate) request_id: &'a str,
    pub(crate) event_type: EventType,
    pub(crate) key: &'a str,
    pub(crate) rv: ResourceVersion,
    pub(crate) entry: CatalogEntry,
    pub(crate) namespace: &'a str,
    pub(crate) name: &'a str,
}

pub(crate) async fn publish_catalog_event(state: &ApiState, event: CatalogEvent<'_>) {
    let _ = state
        .events
        .publish(DomainEvent::resource_change(
            event.request_id,
            state.service_name.as_ref(),
            event.event_type,
            event.key,
            event.rv,
            event.entry.group,
            event.entry.plural,
            Some(event.namespace.to_owned()),
            event.name,
        ))
        .await;
}

async fn unimplemented_node_workload_collection(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    unimplemented_catalog_inner(
        &state,
        &headers,
        UnmountedCatalogRequest {
            namespace: Some(&namespace),
            name: None,
            kind: NODE_WORKLOAD_KIND,
            action: action_for_method(&method, false),
            route: "/api/v1alpha1/namespaces/:ns/nodeworkloads",
            method: method.as_str(),
        },
    )
    .await
}

async fn unimplemented_node_workload_item(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    unimplemented_catalog_inner(
        &state,
        &headers,
        UnmountedCatalogRequest {
            namespace: Some(&namespace),
            name: Some(name),
            kind: NODE_WORKLOAD_KIND,
            action: action_for_method(&method, true),
            route: "/api/v1alpha1/namespaces/:ns/nodeworkloads/:name",
            method: method.as_str(),
        },
    )
    .await
}

async fn unimplemented_catalog_discovery(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let result = enforce_authn_authz(
        &state,
        &headers,
        &request_id,
        Action::Get,
        ResourceRef {
            api_group: "workloads.rustora.io".to_owned(),
            resource: "catalog".to_owned(),
            namespace: None,
            name: None,
        },
    )
    .await
    .and_then(|_| {
        Err(RustoraError::unimplemented(
            "native catalog discovery is deferred to a later work package",
        ))
    });
    match result {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => error_response(
            &state,
            "GET",
            CATALOG_DISCOVERY_ROUTE,
            started,
            request_id,
            &err,
        ),
    }
}

struct UnmountedCatalogRequest<'a> {
    namespace: Option<&'a str>,
    name: Option<String>,
    kind: &'a str,
    action: Action,
    route: &'a str,
    method: &'a str,
}

async fn unimplemented_catalog_inner(
    state: &ApiState,
    headers: &HeaderMap,
    request: UnmountedCatalogRequest<'_>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(headers);
    let result = async {
        let ns = request.namespace.unwrap_or_default();
        validate_dns_label(ns, "namespace")?;
        let entry = *catalog_entry(request.kind)?;
        authorize(
            state,
            headers,
            &request_id,
            request.action,
            entry,
            ns,
            request.name,
        )
        .await?;
        Err::<(), _>(RustoraError::unimplemented(UNMOUNTED_CATALOG_MESSAGE))
    }
    .await;
    match result {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => error_response(
            state,
            request.method,
            request.route,
            started,
            request_id,
            &err,
        ),
    }
}

fn action_for_method(method: &Method, named: bool) -> Action {
    match *method {
        Method::POST => Action::Create,
        Method::PUT => Action::Update,
        Method::DELETE => Action::Delete,
        _ if named => Action::Get,
        _ => Action::List,
    }
}

pub(crate) async fn reject_blocking_dependents(
    state: &ApiState,
    namespace: &str,
    owner_uid: uuid::Uuid,
) -> Result<()> {
    let store = require_state_store(state)?;
    for kind in [
        WORKLOAD_KIND,
        NODE_WORKLOAD_KIND,
        REPLICASET_KIND,
        rustora_core::DEPLOYMENT_KIND,
        rustora_core::JOB_KIND,
        rustora_core::CRONJOB_KIND,
        rustora_core::DAEMONSET_KIND,
        rustora_core::STATEFULSET_KIND,
        rustora_core::CONFIGMAP_KIND,
    ] {
        let entry = *catalog_entry(kind)?;
        let prefix = state.keyspace.catalog_collection_prefix(entry, namespace)?;
        let (objects, _) = store.list(&prefix, 1000).await?;
        for object in objects {
            let value: serde_json::Value = decode_object(&object.payload)?;
            let Some(refs) = value
                .get("metadata")
                .and_then(|metadata| metadata.get("ownerReferences"))
                .and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            for owner in refs {
                let uid = owner.get("uid").and_then(serde_json::Value::as_str);
                let blocking = owner
                    .get("blockOwnerDeletion")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if blocking && uid == Some(owner_uid.to_string().as_str()) {
                    return Err(RustoraError::failed_precondition(
                        "owner deletion is blocked by a dependent resource",
                    ));
                }
            }
        }
    }
    Ok(())
}

async fn create_replicaset(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    headers: HeaderMap,
    Json(request): Json<ReplicaSetCreateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match create_replicaset_inner(&state, &namespace, &headers, &request_id, request).await {
        Ok(replicaset) => {
            record_response_metrics(
                &state,
                "POST",
                REPLICASET_COLLECTION_ROUTE,
                StatusCode::CREATED,
                started,
                None,
            );
            (StatusCode::CREATED, Json(replicaset)).into_response()
        }
        Err(err) => error_response(
            &state,
            "POST",
            REPLICASET_COLLECTION_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn create_replicaset_inner(
    state: &ApiState,
    namespace: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: ReplicaSetCreateRequest,
) -> Result<ReplicaSet> {
    let entry = *catalog_entry(REPLICASET_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Create,
        entry,
        namespace,
        Some(request.metadata.name.clone()),
    )
    .await?;
    validate_replicaset_create(&request)?;
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;
    reject_reserved_catalog_name(&request.metadata.name)?;
    reject_client_deletion_timestamp(request.metadata.deletion_timestamp)?;

    let mut metadata =
        rustora_core::ObjectMeta::new(request.metadata.name.clone(), Some(namespace.to_owned()))?;
    metadata.labels = request.metadata.labels;
    metadata.annotations = request.metadata.annotations;
    metadata.finalizers = request.metadata.finalizers;
    if !metadata
        .finalizers
        .iter()
        .any(|finalizer| finalizer == rustora_core::REPLICASET_FINALIZER)
    {
        metadata
            .finalizers
            .push(rustora_core::REPLICASET_FINALIZER.to_owned());
    }
    metadata.owner_references = request.metadata.owner_references;
    metadata.validate_write()?;

    let mut replicaset = ReplicaSet {
        type_meta: replicaset_type_meta(),
        metadata,
        spec: request.spec,
        status: None,
    };
    rustora_core::validate_replicaset(&replicaset)?;

    let store = require_state_store(state)?;
    let key = state.keyspace.catalog_resource_key(
        REPLICASET_KIND,
        Some(namespace),
        &replicaset.metadata.name,
    )?;
    let payload = encode_object(&replicaset)?;
    let rv = store
        .put(&key, payload, CompareAndSwap::MustNotExist)
        .await?;
    replicaset.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceCreated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name: &replicaset.metadata.name,
        },
    )
    .await;
    Ok(replicaset)
}

async fn get_replicaset(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    get_catalog_object::<ReplicaSet>(
        state,
        namespace,
        name,
        headers,
        REPLICASET_KIND,
        REPLICASET_ITEM_ROUTE,
        validate_replicaset_stored,
    )
    .await
}

async fn list_replicasets(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogListQuery>,
    headers: HeaderMap,
) -> Response {
    list_catalog_objects::<ReplicaSet>(
        state,
        namespace,
        query,
        headers,
        REPLICASET_KIND,
        REPLICASET_COLLECTION_ROUTE,
        validate_replicaset_stored,
    )
    .await
}

async fn watch_replicasets(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogWatchQuery>,
    headers: HeaderMap,
) -> Response {
    watch_catalog(
        state,
        namespace,
        query,
        headers,
        REPLICASET_KIND,
        REPLICASET_WATCH_ROUTE,
    )
    .await
}

async fn update_replicaset(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<ReplicaSetUpdateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match update_replicaset_inner(&state, &namespace, &name, &headers, &request_id, request).await {
        Ok(replicaset) => {
            record_response_metrics(
                &state,
                "PUT",
                REPLICASET_ITEM_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(replicaset)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            REPLICASET_ITEM_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

#[allow(clippy::too_many_lines)]
async fn update_replicaset_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: ReplicaSetUpdateRequest,
) -> Result<ReplicaSet> {
    let entry = *catalog_entry(REPLICASET_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Update,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    validate_replicaset_update(&request)?;
    if request.metadata.name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(REPLICASET_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("ReplicaSet '{name}' not found")))?;
    let current: ReplicaSet = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_replicaset_stored(&current)?;
    if current.metadata.resource_version.as_u64() != request.metadata.resource_version.as_u64() {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored ReplicaSet",
        ));
    }
    validate_deletion_timestamp_transition(
        current.metadata.deletion_timestamp,
        request.metadata.deletion_timestamp,
    )?;
    if request.metadata.uid != current.metadata.uid {
        return Err(RustoraError::invalid_argument("metadata.uid is immutable")
            .with_detail("metadata.uid", "uid cannot change after create"));
    }
    let deleting = current.metadata.deletion_timestamp.is_some();
    if deleting && current.spec != request.spec {
        return Err(RustoraError::failed_precondition(
            "spec is frozen after deletion begins",
        ));
    }
    validate_owner_reference_update(
        &current.metadata.owner_references,
        &request.metadata.owner_references,
        deleting,
    )?;
    validate_finalizer_update(
        &current.metadata.finalizers,
        &request.metadata.finalizers,
        deleting,
    )?;

    let spec_changed = current.spec != request.spec;
    let mut next = current.clone();
    next.metadata.labels = request.metadata.labels;
    next.metadata.annotations = request.metadata.annotations;
    next.metadata.finalizers = request.metadata.finalizers.clone();
    next.metadata.owner_references = request.metadata.owner_references;
    next.spec = request.spec;
    next.metadata.generation = next_generation(current.metadata.generation, spec_changed)?;
    next.status = current.status;
    validate_replicaset_stored(&next)?;

    if deleting && next.metadata.finalizers.is_empty() {
        reject_blocking_dependents(state, namespace, current.metadata.uid).await?;
        let rv = store
            .delete(&key, current.metadata.resource_version)
            .await?;
        next.metadata.resource_version = rv;
        publish_catalog_event(
            state,
            CatalogEvent {
                request_id,
                event_type: EventType::ResourceDeleted,
                key: key.as_str(),
                rv,
                entry,
                namespace,
                name,
            },
        )
        .await;
        return Ok(next);
    }

    let payload = encode_object(&next)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(current.metadata.resource_version),
        )
        .await?;
    next.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceUpdated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name,
        },
    )
    .await;
    Ok(next)
}

async fn update_replicaset_status(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<ReplicaSetStatusUpdateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match update_replicaset_status_inner(&state, &namespace, &name, &headers, &request_id, request)
        .await
    {
        Ok(replicaset) => {
            record_response_metrics(
                &state,
                "PUT",
                REPLICASET_STATUS_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(replicaset)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            REPLICASET_STATUS_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn update_replicaset_status_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: ReplicaSetStatusUpdateRequest,
) -> Result<ReplicaSet> {
    let entry = *catalog_entry(REPLICASET_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Update,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    validate_replicaset_status_update(&request)?;
    if request.metadata.name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(REPLICASET_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("ReplicaSet '{name}' not found")))?;
    let current: ReplicaSet = decode_stamped(&stored.payload, stored.resource_version)?;
    if current.metadata.resource_version.as_u64() != request.metadata.resource_version.as_u64() {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored ReplicaSet",
        ));
    }
    request
        .status
        .validate_against_generation(current.metadata.generation)?;
    let mut next = current.clone();
    next.status = Some(request.status);
    validate_replicaset_stored(&next)?;
    let payload = encode_object(&next)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(current.metadata.resource_version),
        )
        .await?;
    next.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceUpdated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name,
        },
    )
    .await;
    Ok(next)
}

async fn delete_replicaset(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    Query(query): Query<CatalogDeleteQuery>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match delete_replicaset_inner(&state, &namespace, &name, query, &headers, &request_id).await {
        Ok((status, body)) => {
            record_response_metrics(
                &state,
                "DELETE",
                REPLICASET_ITEM_ROUTE,
                status,
                started,
                None,
            );
            (status, Json(body)).into_response()
        }
        Err(err) => error_response(
            &state,
            "DELETE",
            REPLICASET_ITEM_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn delete_replicaset_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    query: CatalogDeleteQuery,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<(StatusCode, ReplicaSet)> {
    let entry = *catalog_entry(REPLICASET_KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Delete,
        entry,
        namespace,
        Some(name.to_owned()),
    )
    .await?;
    let resource_version = query.resource_version.ok_or_else(|| {
        RustoraError::invalid_argument("resourceVersion is required for catalog delete")
            .with_detail("resourceVersion", "required")
    })?;
    validate_catalog_delete(&rustora_core::CatalogDeleteRequest { resource_version })?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(REPLICASET_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("ReplicaSet '{name}' not found")))?;
    let mut current: ReplicaSet = decode_stamped(&stored.payload, stored.resource_version)?;
    if current.metadata.resource_version.as_u64() != resource_version {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored ReplicaSet",
        ));
    }

    if current.metadata.finalizers.is_empty() {
        reject_blocking_dependents(state, namespace, current.metadata.uid).await?;
        let rv = store
            .delete(&key, current.metadata.resource_version)
            .await?;
        current.metadata.resource_version = rv;
        publish_catalog_event(
            state,
            CatalogEvent {
                request_id,
                event_type: EventType::ResourceDeleted,
                key: key.as_str(),
                rv,
                entry,
                namespace,
                name,
            },
        )
        .await;
        return Ok((StatusCode::OK, current));
    }

    if current.metadata.deletion_timestamp.is_some() {
        return Err(RustoraError::failed_precondition(
            "resource is deleting and finalizers remain",
        ));
    }

    current.metadata.deletion_timestamp = Some(Timestamp::now());
    let payload = encode_object(&current)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(current.metadata.resource_version),
        )
        .await?;
    current.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceUpdated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name,
        },
    )
    .await;
    Ok((StatusCode::OK, current))
}
