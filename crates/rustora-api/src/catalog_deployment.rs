//! Typed native `Deployment` REST handlers (`ADR-032`, `ADR-035`).

use std::time::Instant;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use jiff::Timestamp;
use rustora_core::resource::{
    next_generation, reject_client_deletion_timestamp, validate_deletion_timestamp_transition,
    validate_finalizer_update, validate_owner_reference_update,
};
use rustora_core::{
    DEPLOYMENT_FINALIZER, DEPLOYMENT_KIND, Deployment, DeploymentCreateRequest,
    DeploymentStatusUpdateRequest, DeploymentUpdateRequest, Result, RustoraError,
    deployment_type_meta, validate_catalog_delete, validate_deployment, validate_deployment_create,
    validate_deployment_status_update, validate_deployment_stored, validate_deployment_update,
    validate_resource_version_input,
};
use rustora_events::EventType;
use rustora_security::Action;
use rustora_state::CompareAndSwap;

use crate::catalog_routes::{
    CatalogDeleteQuery, CatalogEvent, CatalogListQuery, CatalogWatchQuery, authorize,
    catalog_entry, decode_stamped, encode_object, get_catalog_object, list_catalog_objects,
    publish_catalog_event, reject_blocking_dependents, reject_reserved_catalog_name,
    require_path_namespace, sanitize_store_error, watch_catalog,
};
use crate::rest::{
    ApiState, error_response, extract_request_id, record_response_metrics, require_state_store,
};

const DEPLOYMENT_COLLECTION_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/deployments";
const DEPLOYMENT_ITEM_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/deployments/:name";
const DEPLOYMENT_STATUS_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/deployments/:name/status";
const DEPLOYMENT_WATCH_ROUTE: &str = "/api/v1alpha1/namespaces/:ns/deployments/watch";

/// Mounts live typed Deployment collection, item, watch, and status routes.
pub fn mount_deployment_routes(router: Router<ApiState>) -> Router<ApiState> {
    router
        .route(
            "/api/v1alpha1/namespaces/{namespace}/deployments",
            get(list_deployments).post(create_deployment),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/deployments/watch",
            get(watch_deployments),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/deployments/{name}",
            get(get_deployment)
                .put(update_deployment)
                .delete(delete_deployment),
        )
        .route(
            "/api/v1alpha1/namespaces/{namespace}/deployments/{name}/status",
            put(update_deployment_status),
        )
}

async fn create_deployment(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    headers: HeaderMap,
    Json(request): Json<DeploymentCreateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match create_deployment_inner(&state, &namespace, &headers, &request_id, request).await {
        Ok(deployment) => {
            record_response_metrics(
                &state,
                "POST",
                DEPLOYMENT_COLLECTION_ROUTE,
                StatusCode::CREATED,
                started,
                None,
            );
            (StatusCode::CREATED, Json(deployment)).into_response()
        }
        Err(err) => error_response(
            &state,
            "POST",
            DEPLOYMENT_COLLECTION_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn create_deployment_inner(
    state: &ApiState,
    namespace: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: DeploymentCreateRequest,
) -> Result<Deployment> {
    let entry = *catalog_entry(DEPLOYMENT_KIND)?;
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
    validate_deployment_create(&request)?;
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
        .any(|finalizer| finalizer == DEPLOYMENT_FINALIZER)
    {
        metadata.finalizers.push(DEPLOYMENT_FINALIZER.to_owned());
    }
    metadata.owner_references = request.metadata.owner_references;
    metadata.validate_write()?;

    let mut deployment = Deployment {
        type_meta: deployment_type_meta(),
        metadata,
        spec: request.spec,
        status: None,
    };
    validate_deployment(&deployment)?;

    let store = require_state_store(state)?;
    let key = state.keyspace.catalog_resource_key(
        DEPLOYMENT_KIND,
        Some(namespace),
        &deployment.metadata.name,
    )?;
    let payload = encode_object(&deployment)?;
    let rv = store
        .put(&key, payload, CompareAndSwap::MustNotExist)
        .await?;
    deployment.metadata.resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceCreated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name: &deployment.metadata.name,
        },
    )
    .await;
    Ok(deployment)
}

async fn get_deployment(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    get_catalog_object::<Deployment>(
        state,
        namespace,
        name,
        headers,
        DEPLOYMENT_KIND,
        DEPLOYMENT_ITEM_ROUTE,
        validate_deployment_stored,
    )
    .await
}

async fn list_deployments(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogListQuery>,
    headers: HeaderMap,
) -> Response {
    list_catalog_objects::<Deployment>(
        state,
        namespace,
        query,
        headers,
        DEPLOYMENT_KIND,
        DEPLOYMENT_COLLECTION_ROUTE,
        validate_deployment_stored,
    )
    .await
}

async fn watch_deployments(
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
        DEPLOYMENT_KIND,
        DEPLOYMENT_WATCH_ROUTE,
    )
    .await
}

async fn update_deployment(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<DeploymentUpdateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match update_deployment_inner(&state, &namespace, &name, &headers, &request_id, request).await {
        Ok(deployment) => {
            record_response_metrics(
                &state,
                "PUT",
                DEPLOYMENT_ITEM_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(deployment)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            DEPLOYMENT_ITEM_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

#[allow(clippy::too_many_lines)]
async fn update_deployment_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: DeploymentUpdateRequest,
) -> Result<Deployment> {
    let entry = *catalog_entry(DEPLOYMENT_KIND)?;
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
    validate_deployment_update(&request)?;
    if request.metadata.name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, request.metadata.namespace.as_deref())?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(DEPLOYMENT_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("Deployment '{name}' not found")))?;
    let current: Deployment = decode_stamped(&stored.payload, stored.resource_version)?;
    validate_deployment_stored(&current)?;
    if current.metadata.resource_version.as_u64() != request.metadata.resource_version.as_u64() {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored Deployment",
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
    validate_deployment_stored(&next)?;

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

async fn update_deployment_status(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<DeploymentStatusUpdateRequest>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match update_deployment_status_inner(&state, &namespace, &name, &headers, &request_id, request)
        .await
    {
        Ok(deployment) => {
            record_response_metrics(
                &state,
                "PUT",
                DEPLOYMENT_STATUS_ROUTE,
                StatusCode::OK,
                started,
                None,
            );
            (StatusCode::OK, Json(deployment)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            DEPLOYMENT_STATUS_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn update_deployment_status_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: DeploymentStatusUpdateRequest,
) -> Result<Deployment> {
    let entry = *catalog_entry(DEPLOYMENT_KIND)?;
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
    validate_deployment_status_update(&request)?;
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
        .catalog_resource_key(DEPLOYMENT_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("Deployment '{name}' not found")))?;
    let current: Deployment = decode_stamped(&stored.payload, stored.resource_version)?;
    if current.metadata.resource_version.as_u64() != request.metadata.resource_version.as_u64() {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored Deployment",
        ));
    }
    request
        .status
        .validate_against_generation(current.metadata.generation)?;
    let mut next = current.clone();
    next.status = Some(request.status);
    validate_deployment_stored(&next)?;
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

async fn delete_deployment(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    Query(query): Query<CatalogDeleteQuery>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    match delete_deployment_inner(&state, &namespace, &name, query, &headers, &request_id).await {
        Ok((status, body)) => {
            record_response_metrics(
                &state,
                "DELETE",
                DEPLOYMENT_ITEM_ROUTE,
                status,
                started,
                None,
            );
            (status, Json(body)).into_response()
        }
        Err(err) => error_response(
            &state,
            "DELETE",
            DEPLOYMENT_ITEM_ROUTE,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn delete_deployment_inner(
    state: &ApiState,
    namespace: &str,
    name: &str,
    query: CatalogDeleteQuery,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<(StatusCode, Deployment)> {
    let entry = *catalog_entry(DEPLOYMENT_KIND)?;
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
        .catalog_resource_key(DEPLOYMENT_KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("Deployment '{name}' not found")))?;
    let mut current: Deployment = decode_stamped(&stored.payload, stored.resource_version)?;
    if current.metadata.resource_version.as_u64() != resource_version {
        return Err(RustoraError::conflict(
            "resourceVersion does not match the stored Deployment",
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
