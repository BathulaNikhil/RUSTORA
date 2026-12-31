//! Shared typed namespaced catalog handlers for later Phase 3 kinds.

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
    CONFIGMAP_KIND, CRONJOB_FINALIZER, CRONJOB_KIND, ConfigMap, ConfigMapCreateRequest,
    ConfigMapSpec, ConfigMapStatus, ConfigMapStatusUpdateRequest, ConfigMapUpdateRequest, CronJob,
    CronJobCreateRequest, CronJobSpec, CronJobStatus, CronJobStatusUpdateRequest,
    CronJobUpdateRequest, DAEMONSET_FINALIZER, DAEMONSET_KIND, DaemonSet, DaemonSetCreateRequest,
    DaemonSetSpec, DaemonSetStatus, DaemonSetStatusUpdateRequest, DaemonSetUpdateRequest,
    JOB_FINALIZER, JOB_KIND, Job, JobCreateRequest, JobSpec, JobStatus, JobStatusUpdateRequest,
    JobUpdateRequest, ObjectEnvelope, ObjectMeta, Result, RustoraError, STATEFULSET_FINALIZER,
    STATEFULSET_KIND, StatefulSet, StatefulSetCreateRequest, StatefulSetSpec, StatefulSetStatus,
    StatefulSetStatusUpdateRequest, StatefulSetUpdateRequest, TypeMeta, configmap_type_meta,
    cronjob_type_meta, daemonset_type_meta, job_type_meta, statefulset_type_meta,
    validate_catalog_delete, validate_configmap, validate_configmap_create,
    validate_configmap_status_update, validate_configmap_stored, validate_configmap_update,
    validate_cronjob, validate_cronjob_create, validate_cronjob_status_update,
    validate_cronjob_stored, validate_cronjob_update, validate_daemonset,
    validate_daemonset_create, validate_daemonset_status_update, validate_daemonset_stored,
    validate_daemonset_update, validate_job, validate_job_create, validate_job_status_update,
    validate_job_stored, validate_job_update, validate_resource_version_input,
    validate_statefulset, validate_statefulset_create, validate_statefulset_status_update,
    validate_statefulset_stored, validate_statefulset_update,
};
use rustora_events::EventType;
use rustora_security::Action;
use rustora_state::CompareAndSwap;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::catalog_routes::{
    CatalogDeleteQuery, CatalogEvent, CatalogListQuery, CatalogWatchQuery, authorize,
    catalog_entry, decode_stamped, encode_object, get_catalog_object, list_catalog_objects,
    publish_catalog_event, reject_blocking_dependents, reject_reserved_catalog_name,
    require_path_namespace, sanitize_store_error, watch_catalog,
};
use crate::rest::{
    ApiState, error_response, extract_request_id, record_response_metrics, require_state_store,
};

trait NamedCatalog: Clone + Serialize + DeserializeOwned + Send + Sync + 'static {
    type Spec: Clone + PartialEq + Serialize + Send;
    type Status: Clone + Send;
    type Create: DeserializeOwned + Send;
    type Update: DeserializeOwned + Send;
    type StatusUpdate: DeserializeOwned + Send;

    const KIND: &'static str;
    const FINALIZER: Option<&'static str>;

    fn type_meta() -> TypeMeta;
    fn from_parts(metadata: ObjectMeta, spec: Self::Spec, status: Option<Self::Status>) -> Self;
    fn metadata(value: &Self) -> &ObjectMeta;
    fn metadata_mut(value: &mut Self) -> &mut ObjectMeta;
    fn spec(value: &Self) -> &Self::Spec;
    fn set_spec(value: &mut Self, spec: Self::Spec);
    fn status(value: &Self) -> Option<Self::Status>;
    fn set_status(value: &mut Self, status: Option<Self::Status>);
    fn create_metadata(request: &Self::Create) -> &ObjectMeta;
    fn create_spec(request: Self::Create) -> Self::Spec;
    fn update_metadata(request: &Self::Update) -> &ObjectMeta;
    fn update_spec(request: &Self::Update) -> &Self::Spec;
    fn status_metadata(request: &Self::StatusUpdate) -> &ObjectMeta;
    fn status_value(request: Self::StatusUpdate) -> Self::Status;
    fn validate_create(request: &Self::Create) -> Result<()>;
    fn validate_update(request: &Self::Update) -> Result<()>;
    fn validate_status_update(request: &Self::StatusUpdate) -> Result<()>;
    fn validate_object(value: &Self) -> Result<()>;
    fn validate_stored(value: &Self) -> Result<()>;
    fn validate_status(status: &Self::Status, generation: u64) -> Result<()>;
    fn extra_update_check(_current: &Self, _request: &Self::Update) -> Result<()> {
        Ok(())
    }
}

macro_rules! impl_named_catalog {
    (
        $resource:ty,
        $spec:ty,
        $status:ty,
        $create:ty,
        $update:ty,
        $status_update:ty,
        $kind:expr,
        $finalizer:expr,
        $type_meta:expr,
        $validate_create:expr,
        $validate_update:expr,
        $validate_status:expr,
        $validate_object:expr,
        $validate_stored:expr
    ) => {
        impl NamedCatalog for $resource {
            type Spec = $spec;
            type Status = $status;
            type Create = $create;
            type Update = $update;
            type StatusUpdate = $status_update;
            const KIND: &'static str = $kind;
            const FINALIZER: Option<&'static str> = $finalizer;

            fn type_meta() -> TypeMeta {
                $type_meta()
            }
            fn from_parts(
                metadata: ObjectMeta,
                spec: Self::Spec,
                status: Option<Self::Status>,
            ) -> Self {
                ObjectEnvelope {
                    type_meta: Self::type_meta(),
                    metadata,
                    spec,
                    status,
                }
            }
            fn metadata(value: &Self) -> &ObjectMeta {
                &value.metadata
            }
            fn metadata_mut(value: &mut Self) -> &mut ObjectMeta {
                &mut value.metadata
            }
            fn spec(value: &Self) -> &Self::Spec {
                &value.spec
            }
            fn set_spec(value: &mut Self, spec: Self::Spec) {
                value.spec = spec;
            }
            fn status(value: &Self) -> Option<Self::Status> {
                value.status.clone()
            }
            fn set_status(value: &mut Self, status: Option<Self::Status>) {
                value.status = status;
            }
            fn create_metadata(request: &Self::Create) -> &ObjectMeta {
                &request.metadata
            }
            fn create_spec(request: Self::Create) -> Self::Spec {
                request.spec
            }
            fn update_metadata(request: &Self::Update) -> &ObjectMeta {
                &request.metadata
            }
            fn update_spec(request: &Self::Update) -> &Self::Spec {
                &request.spec
            }
            fn status_metadata(request: &Self::StatusUpdate) -> &ObjectMeta {
                &request.metadata
            }
            fn status_value(request: Self::StatusUpdate) -> Self::Status {
                request.status
            }
            fn validate_create(request: &Self::Create) -> Result<()> {
                $validate_create(request)
            }
            fn validate_update(request: &Self::Update) -> Result<()> {
                $validate_update(request)
            }
            fn validate_status_update(request: &Self::StatusUpdate) -> Result<()> {
                $validate_status(request)
            }
            fn validate_object(value: &Self) -> Result<()> {
                $validate_object(value)
            }
            fn validate_stored(value: &Self) -> Result<()> {
                $validate_stored(value)
            }
            fn validate_status(status: &Self::Status, generation: u64) -> Result<()> {
                status.validate_against_generation(generation)
            }
        }
    };
}

impl_named_catalog!(
    Job,
    JobSpec,
    JobStatus,
    JobCreateRequest,
    JobUpdateRequest,
    JobStatusUpdateRequest,
    JOB_KIND,
    Some(JOB_FINALIZER),
    job_type_meta,
    validate_job_create,
    validate_job_update,
    validate_job_status_update,
    validate_job,
    validate_job_stored
);
impl_named_catalog!(
    CronJob,
    CronJobSpec,
    CronJobStatus,
    CronJobCreateRequest,
    CronJobUpdateRequest,
    CronJobStatusUpdateRequest,
    CRONJOB_KIND,
    Some(CRONJOB_FINALIZER),
    cronjob_type_meta,
    validate_cronjob_create,
    validate_cronjob_update,
    validate_cronjob_status_update,
    validate_cronjob,
    validate_cronjob_stored
);
impl_named_catalog!(
    DaemonSet,
    DaemonSetSpec,
    DaemonSetStatus,
    DaemonSetCreateRequest,
    DaemonSetUpdateRequest,
    DaemonSetStatusUpdateRequest,
    DAEMONSET_KIND,
    Some(DAEMONSET_FINALIZER),
    daemonset_type_meta,
    validate_daemonset_create,
    validate_daemonset_update,
    validate_daemonset_status_update,
    validate_daemonset,
    validate_daemonset_stored
);
impl_named_catalog!(
    StatefulSet,
    StatefulSetSpec,
    StatefulSetStatus,
    StatefulSetCreateRequest,
    StatefulSetUpdateRequest,
    StatefulSetStatusUpdateRequest,
    STATEFULSET_KIND,
    Some(STATEFULSET_FINALIZER),
    statefulset_type_meta,
    validate_statefulset_create,
    validate_statefulset_update,
    validate_statefulset_status_update,
    validate_statefulset,
    validate_statefulset_stored
);
impl_named_catalog!(
    ConfigMap,
    ConfigMapSpec,
    ConfigMapStatus,
    ConfigMapCreateRequest,
    ConfigMapUpdateRequest,
    ConfigMapStatusUpdateRequest,
    CONFIGMAP_KIND,
    None,
    configmap_type_meta,
    validate_configmap_create,
    validate_configmap_update,
    validate_configmap_status_update,
    validate_configmap,
    validate_configmap_stored
);

/// Mounts `Job`, `CronJob`, `DaemonSet`, `StatefulSet`, and `ConfigMap` typed routes.
pub fn mount_named_catalog_routes(router: Router<ApiState>) -> Router<ApiState> {
    let router = mount_kind::<Job>(router, "jobs");
    let router = mount_kind::<CronJob>(router, "cronjobs");
    let router = mount_kind::<DaemonSet>(router, "daemonsets");
    let router = mount_kind::<StatefulSet>(router, "statefulsets");
    mount_kind::<ConfigMap>(router, "configmaps")
}

fn mount_kind<T: NamedCatalog>(router: Router<ApiState>, plural: &str) -> Router<ApiState> {
    let collection = format!("/api/v1alpha1/namespaces/{{namespace}}/{plural}");
    let watch = format!("/api/v1alpha1/namespaces/{{namespace}}/{plural}/watch");
    let item = format!("/api/v1alpha1/namespaces/{{namespace}}/{plural}/{{name}}");
    let status = format!("/api/v1alpha1/namespaces/{{namespace}}/{plural}/{{name}}/status");
    router
        .route(&collection, get(list_named::<T>).post(create_named::<T>))
        .route(&watch, get(watch_named::<T>))
        .route(
            &item,
            get(get_named::<T>)
                .put(update_named::<T>)
                .delete(delete_named::<T>),
        )
        .route(&status, put(update_named_status::<T>))
}

fn collection_route(kind: &str) -> &'static str {
    match kind {
        JOB_KIND => "/api/v1alpha1/namespaces/:ns/jobs",
        CRONJOB_KIND => "/api/v1alpha1/namespaces/:ns/cronjobs",
        DAEMONSET_KIND => "/api/v1alpha1/namespaces/:ns/daemonsets",
        STATEFULSET_KIND => "/api/v1alpha1/namespaces/:ns/statefulsets",
        CONFIGMAP_KIND => "/api/v1alpha1/namespaces/:ns/configmaps",
        _ => "/api/v1alpha1/namespaces/:ns/:plural",
    }
}

fn item_route(kind: &str) -> &'static str {
    match kind {
        JOB_KIND => "/api/v1alpha1/namespaces/:ns/jobs/:name",
        CRONJOB_KIND => "/api/v1alpha1/namespaces/:ns/cronjobs/:name",
        DAEMONSET_KIND => "/api/v1alpha1/namespaces/:ns/daemonsets/:name",
        STATEFULSET_KIND => "/api/v1alpha1/namespaces/:ns/statefulsets/:name",
        CONFIGMAP_KIND => "/api/v1alpha1/namespaces/:ns/configmaps/:name",
        _ => "/api/v1alpha1/namespaces/:ns/:plural/:name",
    }
}

fn status_route(kind: &str) -> &'static str {
    match kind {
        JOB_KIND => "/api/v1alpha1/namespaces/:ns/jobs/:name/status",
        CRONJOB_KIND => "/api/v1alpha1/namespaces/:ns/cronjobs/:name/status",
        DAEMONSET_KIND => "/api/v1alpha1/namespaces/:ns/daemonsets/:name/status",
        STATEFULSET_KIND => "/api/v1alpha1/namespaces/:ns/statefulsets/:name/status",
        CONFIGMAP_KIND => "/api/v1alpha1/namespaces/:ns/configmaps/:name/status",
        _ => "/api/v1alpha1/namespaces/:ns/:plural/:name/status",
    }
}

fn watch_route(kind: &str) -> &'static str {
    match kind {
        JOB_KIND => "/api/v1alpha1/namespaces/:ns/jobs/watch",
        CRONJOB_KIND => "/api/v1alpha1/namespaces/:ns/cronjobs/watch",
        DAEMONSET_KIND => "/api/v1alpha1/namespaces/:ns/daemonsets/watch",
        STATEFULSET_KIND => "/api/v1alpha1/namespaces/:ns/statefulsets/watch",
        CONFIGMAP_KIND => "/api/v1alpha1/namespaces/:ns/configmaps/watch",
        _ => "/api/v1alpha1/namespaces/:ns/:plural/watch",
    }
}

async fn create_named<T: NamedCatalog>(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    headers: HeaderMap,
    Json(request): Json<T::Create>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = collection_route(T::KIND);
    match create_named_inner::<T>(&state, &namespace, &headers, &request_id, request).await {
        Ok(object) => {
            record_response_metrics(&state, "POST", route, StatusCode::CREATED, started, None);
            (StatusCode::CREATED, Json(object)).into_response()
        }
        Err(err) => error_response(
            &state,
            "POST",
            route,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn create_named_inner<T: NamedCatalog>(
    state: &ApiState,
    namespace: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: T::Create,
) -> Result<T> {
    let entry = *catalog_entry(T::KIND)?;
    authorize(
        state,
        headers,
        request_id,
        Action::Create,
        entry,
        namespace,
        Some(T::create_metadata(&request).name.clone()),
    )
    .await?;
    T::validate_create(&request)?;
    require_path_namespace(namespace, T::create_metadata(&request).namespace.as_deref())?;
    reject_reserved_catalog_name(&T::create_metadata(&request).name)?;
    reject_client_deletion_timestamp(T::create_metadata(&request).deletion_timestamp)?;

    let mut metadata = ObjectMeta::new(
        T::create_metadata(&request).name.clone(),
        Some(namespace.to_owned()),
    )?;
    metadata.labels = T::create_metadata(&request).labels.clone();
    metadata.annotations = T::create_metadata(&request).annotations.clone();
    metadata.finalizers = T::create_metadata(&request).finalizers.clone();
    if let Some(finalizer) = T::FINALIZER
        && !metadata.finalizers.iter().any(|item| item == finalizer)
    {
        metadata.finalizers.push(finalizer.to_owned());
    }
    metadata.owner_references = T::create_metadata(&request).owner_references.clone();
    metadata.validate_write()?;

    let mut object = T::from_parts(metadata, T::create_spec(request), None);
    T::validate_object(&object)?;

    let store = require_state_store(state)?;
    let key = state.keyspace.catalog_resource_key(
        T::KIND,
        Some(namespace),
        &T::metadata(&object).name,
    )?;
    let payload = encode_object(&object)?;
    let rv = store
        .put(&key, payload, CompareAndSwap::MustNotExist)
        .await?;
    T::metadata_mut(&mut object).resource_version = rv;
    publish_catalog_event(
        state,
        CatalogEvent {
            request_id,
            event_type: EventType::ResourceCreated,
            key: key.as_str(),
            rv,
            entry,
            namespace,
            name: &T::metadata(&object).name,
        },
    )
    .await;
    Ok(object)
}

async fn get_named<T: NamedCatalog>(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    get_catalog_object::<T>(
        state,
        namespace,
        name,
        headers,
        T::KIND,
        item_route(T::KIND),
        T::validate_stored,
    )
    .await
}

async fn list_named<T: NamedCatalog>(
    State(state): State<ApiState>,
    Path(namespace): Path<String>,
    Query(query): Query<CatalogListQuery>,
    headers: HeaderMap,
) -> Response {
    list_catalog_objects::<T>(
        state,
        namespace,
        query,
        headers,
        T::KIND,
        collection_route(T::KIND),
        T::validate_stored,
    )
    .await
}

async fn watch_named<T: NamedCatalog>(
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
        T::KIND,
        watch_route(T::KIND),
    )
    .await
}

async fn update_named<T: NamedCatalog>(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<T::Update>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = item_route(T::KIND);
    match update_named_inner::<T>(&state, &namespace, &name, &headers, &request_id, request).await {
        Ok(object) => {
            record_response_metrics(&state, "PUT", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(object)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            route,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

fn validate_named_update_request<T: NamedCatalog>(
    namespace: &str,
    name: &str,
    request: &T::Update,
) -> Result<()> {
    if T::update_metadata(request).name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, T::update_metadata(request).namespace.as_deref())
}

fn validate_named_update_preconditions<T: NamedCatalog>(
    current: &T,
    request: &T::Update,
) -> Result<bool> {
    if T::metadata(current).resource_version.as_u64()
        != T::update_metadata(request).resource_version.as_u64()
    {
        return Err(RustoraError::conflict(format!(
            "resourceVersion does not match the stored {}",
            T::KIND
        )));
    }
    validate_deletion_timestamp_transition(
        T::metadata(current).deletion_timestamp,
        T::update_metadata(request).deletion_timestamp,
    )?;
    if T::update_metadata(request).uid != T::metadata(current).uid {
        return Err(RustoraError::invalid_argument("metadata.uid is immutable")
            .with_detail("metadata.uid", "uid cannot change after create"));
    }
    let deleting = T::metadata(current).deletion_timestamp.is_some();
    if deleting && T::spec(current) != T::update_spec(request) {
        return Err(RustoraError::failed_precondition(
            "spec is frozen after deletion begins",
        ));
    }
    T::extra_update_check(current, request)?;
    reject_immutable_configmap_change::<T>(current, request)?;
    validate_owner_reference_update(
        &T::metadata(current).owner_references,
        &T::update_metadata(request).owner_references,
        deleting,
    )?;
    validate_finalizer_update(
        &T::metadata(current).finalizers,
        &T::update_metadata(request).finalizers,
        deleting,
    )?;
    Ok(deleting)
}

fn apply_named_spec_update<T: NamedCatalog>(mut next: T, request: &T::Update) -> Result<T> {
    let spec_changed = T::spec(&next) != T::update_spec(request);
    let generation = T::metadata(&next).generation;
    T::metadata_mut(&mut next).labels = T::update_metadata(request).labels.clone();
    T::metadata_mut(&mut next).annotations = T::update_metadata(request).annotations.clone();
    T::metadata_mut(&mut next)
        .finalizers
        .clone_from(&T::update_metadata(request).finalizers);
    T::metadata_mut(&mut next)
        .owner_references
        .clone_from(&T::update_metadata(request).owner_references);
    T::set_spec(&mut next, T::update_spec(request).clone());
    T::metadata_mut(&mut next).generation = next_generation(generation, spec_changed)?;
    let status = T::status(&next);
    T::set_status(&mut next, status);
    Ok(next)
}

fn reject_immutable_configmap_change<T: NamedCatalog>(
    current: &T,
    request: &T::Update,
) -> Result<()> {
    if T::KIND != CONFIGMAP_KIND {
        return Ok(());
    }
    let current_value = serde_json::to_value(current)
        .map_err(|_| RustoraError::internal("failed to inspect ConfigMap"))?;
    let next_spec = serde_json::to_value(T::update_spec(request))
        .map_err(|_| RustoraError::internal("failed to inspect ConfigMap spec"))?;
    let immutable = current_value
        .get("spec")
        .and_then(|spec| spec.get("immutable"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if immutable && current_value.get("spec") != Some(&next_spec) {
        return Err(RustoraError::failed_precondition(
            "immutable ConfigMap spec cannot change",
        ));
    }
    Ok(())
}

async fn update_named_inner<T: NamedCatalog>(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: T::Update,
) -> Result<T> {
    let entry = *catalog_entry(T::KIND)?;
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
    T::validate_update(&request)?;
    validate_named_update_request::<T>(namespace, name, &request)?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(T::KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("{} '{name}' not found", T::KIND)))?;
    let current: T = decode_stamped(&stored.payload, stored.resource_version)?;
    T::validate_stored(&current)?;
    let deleting = validate_named_update_preconditions::<T>(&current, &request)?;
    let mut next = apply_named_spec_update::<T>(current.clone(), &request)?;
    T::validate_stored(&next)?;

    if deleting && T::metadata(&next).finalizers.is_empty() {
        reject_blocking_dependents(state, namespace, T::metadata(&current).uid).await?;
        let rv = store
            .delete(&key, T::metadata(&current).resource_version)
            .await?;
        T::metadata_mut(&mut next).resource_version = rv;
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
            CompareAndSwap::ExpectedVersion(T::metadata(&current).resource_version),
        )
        .await?;
    T::metadata_mut(&mut next).resource_version = rv;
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

async fn update_named_status<T: NamedCatalog>(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<T::StatusUpdate>,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = status_route(T::KIND);
    match update_named_status_inner::<T>(&state, &namespace, &name, &headers, &request_id, request)
        .await
    {
        Ok(object) => {
            record_response_metrics(&state, "PUT", route, StatusCode::OK, started, None);
            (StatusCode::OK, Json(object)).into_response()
        }
        Err(err) => error_response(
            &state,
            "PUT",
            route,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn update_named_status_inner<T: NamedCatalog>(
    state: &ApiState,
    namespace: &str,
    name: &str,
    headers: &HeaderMap,
    request_id: &str,
    request: T::StatusUpdate,
) -> Result<T> {
    let entry = *catalog_entry(T::KIND)?;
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
    T::validate_status_update(&request)?;
    if T::status_metadata(&request).name != name {
        return Err(RustoraError::invalid_argument(
            "metadata.name must match the request path",
        ));
    }
    require_path_namespace(namespace, T::status_metadata(&request).namespace.as_deref())?;
    validate_resource_version_input(Some(T::status_metadata(&request).resource_version.as_u64()))?;

    let store = require_state_store(state)?;
    let key = state
        .keyspace
        .catalog_resource_key(T::KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("{} '{name}' not found", T::KIND)))?;
    let current: T = decode_stamped(&stored.payload, stored.resource_version)?;
    if T::metadata(&current).resource_version.as_u64()
        != T::status_metadata(&request).resource_version.as_u64()
    {
        return Err(RustoraError::conflict(format!(
            "resourceVersion does not match the stored {}",
            T::KIND
        )));
    }
    let status = T::status_value(request);
    T::validate_status(&status, T::metadata(&current).generation)?;
    let mut next = current.clone();
    T::set_status(&mut next, Some(status));
    T::validate_stored(&next)?;
    let payload = encode_object(&next)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(T::metadata(&current).resource_version),
        )
        .await?;
    T::metadata_mut(&mut next).resource_version = rv;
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

async fn delete_named<T: NamedCatalog>(
    State(state): State<ApiState>,
    Path((namespace, name)): Path<(String, String)>,
    Query(query): Query<CatalogDeleteQuery>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let request_id = extract_request_id(&headers);
    let route = item_route(T::KIND);
    match delete_named_inner::<T>(&state, &namespace, &name, query, &headers, &request_id).await {
        Ok((status, body)) => {
            record_response_metrics(&state, "DELETE", route, status, started, None);
            (status, Json(body)).into_response()
        }
        Err(err) => error_response(
            &state,
            "DELETE",
            route,
            started,
            request_id,
            &sanitize_store_error(err),
        ),
    }
}

async fn delete_named_inner<T: NamedCatalog>(
    state: &ApiState,
    namespace: &str,
    name: &str,
    query: CatalogDeleteQuery,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<(StatusCode, T)> {
    let entry = *catalog_entry(T::KIND)?;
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
        .catalog_resource_key(T::KIND, Some(namespace), name)?;
    let stored = store
        .get(&key)
        .await?
        .ok_or_else(|| RustoraError::not_found(format!("{} '{name}' not found", T::KIND)))?;
    let mut current: T = decode_stamped(&stored.payload, stored.resource_version)?;
    if T::metadata(&current).resource_version.as_u64() != resource_version {
        return Err(RustoraError::conflict(format!(
            "resourceVersion does not match the stored {}",
            T::KIND
        )));
    }

    if T::metadata(&current).finalizers.is_empty() {
        reject_blocking_dependents(state, namespace, T::metadata(&current).uid).await?;
        let rv = store
            .delete(&key, T::metadata(&current).resource_version)
            .await?;
        T::metadata_mut(&mut current).resource_version = rv;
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

    if T::metadata(&current).deletion_timestamp.is_some() {
        return Err(RustoraError::failed_precondition(
            "resource is deleting and finalizers remain",
        ));
    }

    T::metadata_mut(&mut current).deletion_timestamp = Some(Timestamp::now());
    let payload = encode_object(&current)?;
    let rv = store
        .put(
            &key,
            payload,
            CompareAndSwap::ExpectedVersion(T::metadata(&current).resource_version),
        )
        .await?;
    T::metadata_mut(&mut current).resource_version = rv;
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
