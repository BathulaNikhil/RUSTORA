//! Core foundational types shared across all RUSTORA crates.
//!
//! Per ADR-013, `rustora-core` has zero internal workspace dependencies and must not
//! couple to HTTP frameworks, gRPC transports, etcd, PostgreSQL, or runtime SDKs.

pub mod catalog;
pub mod catalog_contract;
pub mod config;
pub mod configmap;
pub mod cronjob;
pub mod daemonset;
pub mod deployment;
pub mod error;
pub mod job;
pub mod node;
pub mod platform;
pub mod probe;
pub mod replicaset;
pub mod resource;
pub mod retry;
pub mod statefulset;
pub mod workload;

pub use catalog::{
    CATALOG, CATALOG_API_VERSION, CatalogEntry, CatalogOperation, DEFAULT_LIST_LIMIT,
    MAX_LIST_LIMIT, ResourceDiscoveryEntry, ResourceIdentity, catalog_by_kind, catalog_by_plural,
    catalog_discovery, is_catalog_plural, reject_forbidden_catalog_key,
    reject_generic_catalog_plural, reject_unknown_catalog_kind, validate_catalog_api_version,
    validate_catalog_operation, validate_list_limit, validate_resource_version_input,
};
pub use catalog_contract::{
    catalog_type_meta, child_object_name, reject_client_status, validate_kind_create,
    validate_kind_update, validate_namespaced_create_metadata, validate_namespaced_metadata_common,
};
pub use config::{BindConfig, ClientCertMode, LogFormat, ServiceConfig, TlsConfig};
pub use configmap::{
    CONFIGMAP_API_VERSION, CONFIGMAP_KIND, ConfigMap, ConfigMapCreateRequest, ConfigMapKeyRef,
    ConfigMapSpec, ConfigMapStatus, ConfigMapStatusUpdateRequest, ConfigMapUpdateRequest,
    MAX_CONFIGMAP_BYTES, MAX_CONFIGMAP_KEYS, configmap_type_meta, resolve_configmap_key,
    validate_configmap, validate_configmap_create, validate_configmap_key,
    validate_configmap_status_update, validate_configmap_stored, validate_configmap_update,
};
pub use cronjob::{
    CRONJOB_API_VERSION, CRONJOB_FINALIZER, CRONJOB_KIND, ConcurrencyPolicy, CronJob,
    CronJobCreateRequest, CronJobSpec, CronJobStatus, CronJobStatusUpdateRequest,
    CronJobUpdateRequest, CronSchedule, cron_matches, cronjob_job_name, cronjob_owner_reference,
    cronjob_type_meta, owned_by_cronjob, parse_cron_schedule, utc_minute_tick, validate_cronjob,
    validate_cronjob_create, validate_cronjob_status_update, validate_cronjob_stored,
    validate_cronjob_update,
};
pub use daemonset::{
    DAEMONSET_API_VERSION, DAEMONSET_FINALIZER, DAEMONSET_KIND, DaemonSet, DaemonSetCreateRequest,
    DaemonSetSpec, DaemonSetStatus, DaemonSetStatusUpdateRequest, DaemonSetUpdateRequest,
    NODE_KIND, NodeRecord, NodeRecordSpec, NodeRecordStatus, daemonset_child_name,
    daemonset_owner_reference, daemonset_type_meta, node_is_eligible, owned_by_daemonset,
    validate_daemonset, validate_daemonset_create, validate_daemonset_status_update,
    validate_daemonset_stored, validate_daemonset_update,
};
pub use deployment::{
    DEFAULT_REVISION_HISTORY_LIMIT, DEPLOYMENT_API_VERSION, DEPLOYMENT_FINALIZER, DEPLOYMENT_KIND,
    DEPLOYMENT_REVISION_ANNOTATION, DEPLOYMENT_TEMPLATE_HASH_LABEL, Deployment,
    DeploymentCreateRequest, DeploymentSpec, DeploymentStatus, DeploymentStatusUpdateRequest,
    DeploymentStrategy, DeploymentUpdateRequest, MAX_REVISION_HISTORY_LIMIT, RollingUpdateStrategy,
    deployment_child_selector, deployment_child_template_labels, deployment_owner_reference,
    deployment_replicaset_name, deployment_template_hash, deployment_type_meta,
    owned_by_deployment, validate_deployment, validate_deployment_create,
    validate_deployment_status_update, validate_deployment_stored, validate_deployment_update,
};
pub use error::{ErrorCode, ErrorDetail, Result, RustoraError};
pub use job::{
    DEFAULT_JOB_BACKOFF_LIMIT, DEFAULT_JOB_COMPLETIONS, DEFAULT_JOB_PARALLELISM, JOB_API_VERSION,
    JOB_FINALIZER, JOB_GROUP, JOB_KIND, Job, JobCreateRequest, JobSpec, JobStatus,
    JobStatusUpdateRequest, JobUpdateRequest, job_child_name, job_owner_reference, job_type_meta,
    owned_by_job, validate_job, validate_job_create, validate_job_status_update,
    validate_job_stored, validate_job_update, workload_failed, workload_succeeded,
};
pub use node::{
    ContainerObservedState, ContainerSpec, DEFAULT_HEARTBEAT_GRACE_SECS,
    DEFAULT_HEARTBEAT_INTERVAL_SECS, EnrollmentState, NODE_API_VERSION, NODE_CAS_MAX_ATTEMPTS,
    NODE_OBJECT_KIND, Node, NodeConditionType, NodeHeartbeatInput, NodeHeartbeatResponse,
    NodePhase, NodeRegistrationInput, NodeRegistrationOutcome, NodeResources, NodeSpec, NodeStatus,
    NodeSystemInfo, NodeWorkloadPhase, NodeWorkloadSpec, NodeWorkloadStatus, RestartPolicy,
    apply_node_heartbeat, apply_stale_node_health, create_registered_node, heartbeat_is_fresh,
    heartbeat_response, mark_node_revoked, node_type_meta, reconnect_registered_node,
    record_outstanding_serial, reregister_after_revocation, validate_heartbeat_timing,
    validate_node_stored,
};
pub use platform::{CompatibilityStatus, PlatformInfo};
pub use probe::{
    MAX_PROBE_COMMAND_ARGS, ProbeHandler, ProbeResult, ProbeSpec, validate_probe_observation,
};
pub use replicaset::{
    LabelSelector, MAX_REPLICAS, REPLICASET_FINALIZER, REPLICASET_KIND, ReplicaSet,
    ReplicaSetCreateRequest, ReplicaSetSpec, ReplicaSetStatus, ReplicaSetStatusUpdateRequest,
    ReplicaSetUpdateRequest, WorkloadTemplate, WorkloadTemplateMeta, controller_owner,
    owned_by_replicaset, replica_name, replicaset_owner_reference, replicaset_type_meta,
    selector_matches, validate_replicaset, validate_replicaset_create,
    validate_replicaset_status_update, validate_replicaset_stored, validate_replicaset_update,
};
pub use resource::{
    ApiVersion, Condition, ConditionStatus, MAX_CATALOG_CONDITIONS, ObjectEnvelope, ObjectMeta,
    ResourceVersion, TypeMeta, validate_catalog_conditions, validate_dns_label,
    validate_dns_subdomain,
};
pub use retry::RetryPolicy;
pub use statefulset::{
    STATEFULSET_API_VERSION, STATEFULSET_FINALIZER, STATEFULSET_KIND,
    STATEFULSET_ORDINAL_ANNOTATION, StatefulSet, StatefulSetCreateRequest, StatefulSetSpec,
    StatefulSetStatus, StatefulSetStatusUpdateRequest, StatefulSetUpdateRequest,
    owned_by_statefulset, statefulset_ordinal_name, statefulset_owner_reference,
    statefulset_type_meta, validate_statefulset, validate_statefulset_create,
    validate_statefulset_status_update, validate_statefulset_stored, validate_statefulset_update,
};
pub use workload::{
    CatalogDeleteRequest, CatalogListRequest, CatalogListResponse, NODE_WORKLOAD_KIND,
    NodeWorkload, NodeWorkloadCreateRequest, NodeWorkloadStatusUpdateRequest,
    NodeWorkloadUpdateRequest, WORKLOAD_KIND, Workload, WorkloadCreateRequest, WorkloadPhase,
    WorkloadSpec, WorkloadStatus, WorkloadStatusUpdateRequest, WorkloadUpdateRequest,
    validate_catalog_delete, validate_catalog_list_request, validate_node_workload,
    validate_node_workload_create, validate_node_workload_status_update,
    validate_node_workload_stored, validate_node_workload_update, validate_workload,
    validate_workload_create, validate_workload_status_update, validate_workload_stored,
    validate_workload_update, workload_type_meta,
};
