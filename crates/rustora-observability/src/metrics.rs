//! Prometheus metrics registry with bounded label cardinality (`ADR-015`).
//!
//! Covers Phase 1 operational visibility:
//! - API request counts, error counts, and latency histograms
//! - etcd connectivity gauge, operation counts, and latency histograms
//! - Leader election state, transitions, and lease renewal counters
//! - Event engine publication, delivery, retry, and dead-letter counters
//! - Authentication and RBAC authorization decision counters

use std::sync::{Arc, Mutex};
use std::time::Duration;

use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;
use rustora_core::{Result, RustoraError};

/// Bounded HTTP request metric labels (never include unbounded IDs or raw resource names).
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct HttpRequestLabels {
    pub method: String,
    pub route: String,
    pub status_class: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct HttpLatencyLabels {
    pub method: String,
    pub route: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ApiErrorLabels {
    pub route: String,
    pub error_code: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EtcdOpLabels {
    pub operation: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EtcdLatencyLabels {
    pub operation: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TransitionLabels {
    pub transition: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct OutcomeLabels {
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ControllerNameLabels {
    pub controller: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ControllerLabels {
    pub controller: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EventPublishLabels {
    pub event_type: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EventDeliveryLabels {
    pub consumer: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct CriOpLabels {
    pub operation: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct CriLatencyLabels {
    pub operation: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct CriErrorLabels {
    pub category: String,
}

fn latency_histogram() -> Histogram {
    Histogram::new(exponential_buckets(0.001, 2.0, 14))
}

/// Clamps CRI metric operation labels to a closed bounded set so arbitrary error strings,
/// container IDs, or node names can never cause unbounded Prometheus cardinality.
const fn normalize_cri_operation(op: &str) -> &'static str {
    match op.as_bytes() {
        b"version" => "version",
        b"status" => "status",
        b"pull_image" => "pull_image",
        b"image_status" => "image_status",
        b"list_images" => "list_images",
        b"remove_image" => "remove_image",
        b"image_fs_info" => "image_fs_info",
        b"readiness" => "readiness",
        b"capabilities" => "capabilities",
        b"run_pod_sandbox" => "run_pod_sandbox",
        b"stop_pod_sandbox" => "stop_pod_sandbox",
        b"remove_pod_sandbox" => "remove_pod_sandbox",
        b"pod_sandbox_status" => "pod_sandbox_status",
        b"list_pod_sandbox" => "list_pod_sandbox",
        b"create_container" => "create_container",
        b"start_container" => "start_container",
        b"stop_container" => "stop_container",
        b"remove_container" => "remove_container",
        b"container_status" => "container_status",
        b"list_containers" => "list_containers",
        _ => "other",
    }
}

const fn normalize_cri_error_category(category: &str) -> &'static str {
    match category.as_bytes() {
        b"runtime_unavailable" => "runtime_unavailable",
        b"socket_missing" => "socket_missing",
        b"permission_denied" => "permission_denied",
        b"connection_timeout" => "connection_timeout",
        b"deadline_exceeded" => "deadline_exceeded",
        b"unsupported_cri_version" => "unsupported_cri_version",
        b"runtime_not_ready" => "runtime_not_ready",
        b"image_not_found" => "image_not_found",
        b"invalid_image_reference" => "invalid_image_reference",
        b"image_pull_failed" => "image_pull_failed",
        b"authentication_failed" => "authentication_failed",
        b"registry_unavailable" => "registry_unavailable",
        b"resource_exhausted" => "resource_exhausted",
        b"unsupported_platform" => "unsupported_platform",
        b"cancelled" => "cancelled",
        b"internal" => "internal",
        _ => "other",
    }
}

/// Core Prometheus metrics exposed by RUSTORA control-plane and agent services.
#[derive(Clone, Debug)]
pub struct PlatformMetrics {
    registry: Arc<Mutex<Registry>>,
    http_requests_total: Family<HttpRequestLabels, Counter>,
    http_request_duration_seconds: Family<HttpLatencyLabels, Histogram, fn() -> Histogram>,
    api_errors_total: Family<ApiErrorLabels, Counter>,
    readiness_state: Gauge,
    etcd_connected: Gauge,
    etcd_operations_total: Family<EtcdOpLabels, Counter>,
    etcd_operation_duration_seconds: Family<EtcdLatencyLabels, Histogram, fn() -> Histogram>,
    leader_is_active: Gauge,
    leader_transitions_total: Family<TransitionLabels, Counter>,
    leader_lease_renewals_total: Family<OutcomeLabels, Counter>,
    events_published_total: Family<EventPublishLabels, Counter>,
    events_delivered_total: Family<EventDeliveryLabels, Counter>,
    authz_decisions_total: Family<OutcomeLabels, Counter>,
    worker_heartbeats_total: Family<OutcomeLabels, Counter>,
    worker_heartbeat_duration_seconds: Histogram,
    worker_cri_operations_total: Family<CriOpLabels, Counter>,
    worker_cri_operation_duration_seconds: Family<CriLatencyLabels, Histogram, fn() -> Histogram>,
    worker_cri_connected: Gauge,
    worker_cri_ready: Gauge,
    worker_cri_reconnects_total: Counter,
    worker_cri_errors_total: Family<CriErrorLabels, Counter>,
    worker_containers_running: Gauge,
    worker_node_capacity_cpu_millicores: Gauge,
    worker_node_allocatable_cpu_millicores: Gauge,
    worker_node_capacity_memory_bytes: Gauge,
    worker_node_allocatable_memory_bytes: Gauge,
    worker_reconcile_queue_depth: Gauge,
    controller_reconcile_total: Family<ControllerLabels, Counter>,
    controller_reconcile_errors_total: Family<ControllerLabels, Counter>,
    controller_reconcile_duration_seconds:
        Family<ControllerNameLabels, Histogram, fn() -> Histogram>,
    controller_queue_depth: Family<ControllerNameLabels, Gauge>,
    controller_retries_total: Family<ControllerLabels, Counter>,
    controller_leader_active: Gauge,
    controller_watch_restarts_total: Family<ControllerNameLabels, Counter>,
    controller_relist_total: Family<ControllerNameLabels, Counter>,
    controller_conflicts_total: Family<ControllerNameLabels, Counter>,
    // Gate 2C.6.5 revocation cache (bounded labels only — never serial/node identity).
    revocation_cache_state: Gauge,
    revocation_cache_applied_revision: Gauge,
    revocation_cache_watch_connected: Gauge,
    revocation_cache_entries: Gauge,
    revocation_cache_reconnects_total: Counter,
    revocation_cache_compaction_recoveries_total: Counter,
    revocation_cache_snapshot_failures_total: Counter,
    revocation_cache_event_failures_total: Counter,
    revocation_cache_point_get_fallbacks_total: Counter,
    revocation_cache_point_get_failures_total: Counter,
    revocation_cache_fail_closed_total: Counter,
    revocation_cache_snapshot_duration_seconds: Histogram,
}

impl PlatformMetrics {
    #[allow(clippy::too_many_lines)]
    pub fn new(service_name: &str) -> Self {
        let mut registry = Registry::default();
        let sub_registry = registry.sub_registry_with_prefix("rustora");

        let http_requests_total = Family::<HttpRequestLabels, Counter>::default();
        sub_registry.register(
            "http_requests",
            "Total HTTP requests served by route and status class",
            http_requests_total.clone(),
        );

        let http_request_duration_seconds =
            Family::<HttpLatencyLabels, Histogram, fn() -> Histogram>::new_with_constructor(
                latency_histogram as fn() -> Histogram,
            );
        sub_registry.register(
            "http_request_duration_seconds",
            "HTTP request latency distribution in seconds by method and route",
            http_request_duration_seconds.clone(),
        );

        let api_errors_total = Family::<ApiErrorLabels, Counter>::default();
        sub_registry.register(
            "api_errors",
            "Total structured API errors returned by route and machine error code",
            api_errors_total.clone(),
        );

        let readiness_state: Gauge = Gauge::default();
        sub_registry.register(
            "service_ready",
            "1 when all registered readiness checks are healthy, 0 otherwise",
            readiness_state.clone(),
        );

        let etcd_connected: Gauge = Gauge::default();
        sub_registry.register(
            "etcd_connected",
            "1 when authoritative etcd endpoint is reachable and healthy, 0 otherwise",
            etcd_connected.clone(),
        );

        let etcd_operations_total = Family::<EtcdOpLabels, Counter>::default();
        sub_registry.register(
            "etcd_operations",
            "Total authoritative etcd operations by operation kind and outcome",
            etcd_operations_total.clone(),
        );

        let etcd_operation_duration_seconds =
            Family::<EtcdLatencyLabels, Histogram, fn() -> Histogram>::new_with_constructor(
                latency_histogram as fn() -> Histogram,
            );
        sub_registry.register(
            "etcd_operation_duration_seconds",
            "Authoritative etcd operation latency in seconds",
            etcd_operation_duration_seconds.clone(),
        );

        let leader_is_active: Gauge = Gauge::default();
        sub_registry.register(
            "leader_is_active",
            "1 when this control-plane instance currently holds the etcd leader lease, 0 otherwise",
            leader_is_active.clone(),
        );

        let leader_transitions_total = Family::<TransitionLabels, Counter>::default();
        sub_registry.register(
            "leader_transitions",
            "Total leadership state transitions (acquired, lost, abdicated)",
            leader_transitions_total.clone(),
        );

        let leader_lease_renewals_total = Family::<OutcomeLabels, Counter>::default();
        sub_registry.register(
            "leader_lease_renewals",
            "Total etcd leader lease keep-alive renewals by outcome",
            leader_lease_renewals_total.clone(),
        );

        let events_published_total = Family::<EventPublishLabels, Counter>::default();
        sub_registry.register(
            "events_published",
            "Total control-plane domain events published by event type",
            events_published_total.clone(),
        );

        let events_delivered_total = Family::<EventDeliveryLabels, Counter>::default();
        sub_registry.register(
            "events_delivered",
            "Total event deliveries by consumer and outcome (ok, retry, dead_letter)",
            events_delivered_total.clone(),
        );

        let authz_decisions_total = Family::<OutcomeLabels, Counter>::default();
        sub_registry.register(
            "authz_decisions",
            "Total API authentication/authorization decisions (allow, deny, unauthenticated)",
            authz_decisions_total.clone(),
        );

        let worker_heartbeats_total = Family::<OutcomeLabels, Counter>::default();
        sub_registry.register(
            "worker_heartbeats",
            "Total worker node heartbeats sent by outcome (ok, error)",
            worker_heartbeats_total.clone(),
        );

        let worker_heartbeat_duration_seconds = latency_histogram();
        sub_registry.register(
            "worker_heartbeat_duration_seconds",
            "Worker node heartbeat round-trip latency in seconds",
            worker_heartbeat_duration_seconds.clone(),
        );

        let worker_cri_operations_total = Family::<CriOpLabels, Counter>::default();
        sub_registry.register(
            "worker_cri_operations",
            "Total CRI container runtime operations by operation and outcome",
            worker_cri_operations_total.clone(),
        );

        let worker_cri_operation_duration_seconds =
            Family::<CriLatencyLabels, Histogram, fn() -> Histogram>::new_with_constructor(
                latency_histogram as fn() -> Histogram,
            );
        sub_registry.register(
            "worker_cri_operation_duration_seconds",
            "CRI container runtime operation latency in seconds",
            worker_cri_operation_duration_seconds.clone(),
        );

        let worker_cri_connected: Gauge = Gauge::default();
        sub_registry.register(
            "worker_cri_connected",
            "1 when the worker CRI client is connected, 0 otherwise",
            worker_cri_connected.clone(),
        );
        let worker_cri_ready: Gauge = Gauge::default();
        sub_registry.register(
            "worker_cri_ready",
            "1 when the container runtime reports RuntimeReady, 0 otherwise",
            worker_cri_ready.clone(),
        );
        let worker_cri_reconnects_total: Counter = Counter::default();
        sub_registry.register(
            "worker_cri_reconnects",
            "Total CRI client reconnection attempts",
            worker_cri_reconnects_total.clone(),
        );
        let worker_cri_errors_total = Family::<CriErrorLabels, Counter>::default();
        sub_registry.register(
            "worker_cri_errors",
            "Total CRI errors by bounded category",
            worker_cri_errors_total.clone(),
        );

        let worker_containers_running: Gauge = Gauge::default();
        sub_registry.register(
            "worker_containers_running",
            "Current number of running RUSTORA-managed containers on this worker",
            worker_containers_running.clone(),
        );

        let worker_node_capacity_cpu_millicores: Gauge = Gauge::default();
        sub_registry.register(
            "worker_node_capacity_cpu_millicores",
            "Reported host CPU capacity in millicores",
            worker_node_capacity_cpu_millicores.clone(),
        );

        let worker_node_allocatable_cpu_millicores: Gauge = Gauge::default();
        sub_registry.register(
            "worker_node_allocatable_cpu_millicores",
            "Reported host allocatable CPU in millicores",
            worker_node_allocatable_cpu_millicores.clone(),
        );

        let worker_node_capacity_memory_bytes: Gauge = Gauge::default();
        sub_registry.register(
            "worker_node_capacity_memory_bytes",
            "Reported host memory capacity in bytes",
            worker_node_capacity_memory_bytes.clone(),
        );

        let worker_node_allocatable_memory_bytes: Gauge = Gauge::default();
        sub_registry.register(
            "worker_node_allocatable_memory_bytes",
            "Reported host allocatable memory in bytes",
            worker_node_allocatable_memory_bytes.clone(),
        );

        let worker_reconcile_queue_depth: Gauge = Gauge::default();
        sub_registry.register(
            "worker_reconcile_queue_depth",
            "Current queued workload reconciliation items in worker daemon",
            worker_reconcile_queue_depth.clone(),
        );

        let controller_reconcile_total = Family::<ControllerLabels, Counter>::default();
        sub_registry.register(
            "controller_reconcile",
            "Total controller reconciliations by controller and outcome",
            controller_reconcile_total.clone(),
        );
        let controller_reconcile_errors_total = Family::<ControllerLabels, Counter>::default();
        sub_registry.register(
            "controller_reconcile_errors",
            "Total controller reconciliation errors by controller and error class",
            controller_reconcile_errors_total.clone(),
        );
        let controller_reconcile_duration_seconds =
            Family::<ControllerNameLabels, Histogram, fn() -> Histogram>::new_with_constructor(
                latency_histogram as fn() -> Histogram,
            );
        sub_registry.register(
            "controller_reconcile_duration_seconds",
            "Controller reconciliation duration in seconds",
            controller_reconcile_duration_seconds.clone(),
        );
        let controller_queue_depth = Family::<ControllerNameLabels, Gauge>::default();
        sub_registry.register(
            "controller_queue_depth",
            "Current controller reconciliation queue depth",
            controller_queue_depth.clone(),
        );
        let controller_retries_total = Family::<ControllerLabels, Counter>::default();
        sub_registry.register(
            "controller_retries",
            "Total controller reconciliation retries by controller and reason",
            controller_retries_total.clone(),
        );
        let controller_leader_active: Gauge = Gauge::default();
        sub_registry.register(
            "controller_leader_active",
            "1 when this instance is running leader-only controllers, 0 otherwise",
            controller_leader_active.clone(),
        );
        let controller_watch_restarts_total = Family::<ControllerNameLabels, Counter>::default();
        sub_registry.register(
            "controller_watch_restarts",
            "Total controller watch restarts",
            controller_watch_restarts_total.clone(),
        );
        let controller_relist_total = Family::<ControllerNameLabels, Counter>::default();
        sub_registry.register(
            "controller_relist",
            "Total controller informer relist operations",
            controller_relist_total.clone(),
        );
        let controller_conflicts_total = Family::<ControllerNameLabels, Counter>::default();
        sub_registry.register(
            "controller_conflicts",
            "Total controller resource update conflicts",
            controller_conflicts_total.clone(),
        );

        let revocation_cache_state: Gauge = Gauge::default();
        sub_registry.register(
            "revocation_cache_state",
            "Revocation cache lifecycle state (0=stopped 1=initializing 2=healthy 3=degraded 4=resynchronizing)",
            revocation_cache_state.clone(),
        );
        let revocation_cache_applied_revision: Gauge = Gauge::default();
        sub_registry.register(
            "revocation_cache_applied_revision",
            "Last applied etcd revision for the local revocation cache",
            revocation_cache_applied_revision.clone(),
        );
        let revocation_cache_watch_connected: Gauge = Gauge::default();
        sub_registry.register(
            "revocation_cache_watch_connected",
            "1 when the revocation watch stream is connected, else 0",
            revocation_cache_watch_connected.clone(),
        );
        let revocation_cache_entries: Gauge = Gauge::default();
        sub_registry.register(
            "revocation_cache_entries",
            "Number of revocation serials currently held in the local cache",
            revocation_cache_entries.clone(),
        );
        let revocation_cache_reconnects_total: Counter = Counter::default();
        sub_registry.register(
            "revocation_cache_reconnects",
            "Total revocation watch reconnect attempts",
            revocation_cache_reconnects_total.clone(),
        );
        let revocation_cache_compaction_recoveries_total: Counter = Counter::default();
        sub_registry.register(
            "revocation_cache_compaction_recoveries",
            "Total successful revocation cache compaction recoveries (relist + rewatch)",
            revocation_cache_compaction_recoveries_total.clone(),
        );
        let revocation_cache_snapshot_failures_total: Counter = Counter::default();
        sub_registry.register(
            "revocation_cache_snapshot_failures",
            "Total failed revocation cache snapshot/list operations",
            revocation_cache_snapshot_failures_total.clone(),
        );
        let revocation_cache_event_failures_total: Counter = Counter::default();
        sub_registry.register(
            "revocation_cache_event_failures",
            "Total revocation watch event processing failures",
            revocation_cache_event_failures_total.clone(),
        );
        let revocation_cache_point_get_fallbacks_total: Counter = Counter::default();
        sub_registry.register(
            "revocation_cache_point_get_fallbacks",
            "Total authentication lookups that fell back to authoritative etcd point-get",
            revocation_cache_point_get_fallbacks_total.clone(),
        );
        let revocation_cache_point_get_failures_total: Counter = Counter::default();
        sub_registry.register(
            "revocation_cache_point_get_failures",
            "Total failed authoritative revocation point-get lookups",
            revocation_cache_point_get_failures_total.clone(),
        );
        let revocation_cache_fail_closed_total: Counter = Counter::default();
        sub_registry.register(
            "revocation_cache_fail_closed",
            "Total authentication denials caused by uncertain revocation state",
            revocation_cache_fail_closed_total.clone(),
        );
        let revocation_cache_snapshot_duration_seconds = latency_histogram();
        sub_registry.register(
            "revocation_cache_snapshot_duration_seconds",
            "Revocation cache snapshot duration in seconds",
            revocation_cache_snapshot_duration_seconds.clone(),
        );

        let build_info: Gauge = Gauge::default();
        build_info.set(1);
        sub_registry
            .sub_registry_with_label(("service".into(), service_name.to_owned().into()))
            .register("build_info", "Static build info marker", build_info);

        Self {
            registry: Arc::new(Mutex::new(registry)),
            http_requests_total,
            http_request_duration_seconds,
            api_errors_total,
            readiness_state,
            etcd_connected,
            etcd_operations_total,
            etcd_operation_duration_seconds,
            leader_is_active,
            leader_transitions_total,
            leader_lease_renewals_total,
            events_published_total,
            events_delivered_total,
            authz_decisions_total,
            worker_heartbeats_total,
            worker_heartbeat_duration_seconds,
            worker_cri_operations_total,
            worker_cri_operation_duration_seconds,
            worker_cri_connected,
            worker_cri_ready,
            worker_cri_reconnects_total,
            worker_cri_errors_total,
            worker_containers_running,
            worker_node_capacity_cpu_millicores,
            worker_node_allocatable_cpu_millicores,
            worker_node_capacity_memory_bytes,
            worker_node_allocatable_memory_bytes,
            worker_reconcile_queue_depth,
            controller_reconcile_total,
            controller_reconcile_errors_total,
            controller_reconcile_duration_seconds,
            controller_queue_depth,
            controller_retries_total,
            controller_leader_active,
            controller_watch_restarts_total,
            controller_relist_total,
            controller_conflicts_total,
            revocation_cache_state,
            revocation_cache_applied_revision,
            revocation_cache_watch_connected,
            revocation_cache_entries,
            revocation_cache_reconnects_total,
            revocation_cache_compaction_recoveries_total,
            revocation_cache_snapshot_failures_total,
            revocation_cache_event_failures_total,
            revocation_cache_point_get_fallbacks_total,
            revocation_cache_point_get_failures_total,
            revocation_cache_fail_closed_total,
            revocation_cache_snapshot_duration_seconds,
        }
    }

    pub fn record_http_request(&self, method: &str, route: &str, status_code: u16) {
        let status_class = format!("{}xx", status_code / 100);
        self.http_requests_total
            .get_or_create(&HttpRequestLabels {
                method: method.to_owned(),
                route: route.to_owned(),
                status_class,
            })
            .inc();
    }

    pub fn record_http_latency(&self, method: &str, route: &str, duration: Duration) {
        self.http_request_duration_seconds
            .get_or_create(&HttpLatencyLabels {
                method: method.to_owned(),
                route: route.to_owned(),
            })
            .observe(duration.as_secs_f64());
    }

    pub fn record_api_error(&self, route: &str, error_code: &str) {
        self.api_errors_total
            .get_or_create(&ApiErrorLabels {
                route: route.to_owned(),
                error_code: error_code.to_owned(),
            })
            .inc();
    }

    pub fn set_ready(&self, ready: bool) {
        self.readiness_state.set(i64::from(ready));
    }

    pub fn set_etcd_connected(&self, connected: bool) {
        self.etcd_connected.set(i64::from(connected));
    }

    pub fn record_etcd_operation(&self, operation: &str, ok: bool, duration: Duration) {
        self.etcd_operations_total
            .get_or_create(&EtcdOpLabels {
                operation: operation.to_owned(),
                outcome: if ok {
                    "ok".to_owned()
                } else {
                    "error".to_owned()
                },
            })
            .inc();
        self.etcd_operation_duration_seconds
            .get_or_create(&EtcdLatencyLabels {
                operation: operation.to_owned(),
            })
            .observe(duration.as_secs_f64());
    }

    pub fn set_leader_active(&self, is_leader: bool) {
        self.leader_is_active.set(i64::from(is_leader));
    }

    pub fn record_leader_transition(&self, transition: &str) {
        self.leader_transitions_total
            .get_or_create(&TransitionLabels {
                transition: transition.to_owned(),
            })
            .inc();
    }

    pub fn record_leader_lease_renewal(&self, ok: bool) {
        self.leader_lease_renewals_total
            .get_or_create(&OutcomeLabels {
                outcome: if ok {
                    "ok".to_owned()
                } else {
                    "error".to_owned()
                },
            })
            .inc();
    }

    pub fn record_event_published(&self, event_type: &str) {
        self.events_published_total
            .get_or_create(&EventPublishLabels {
                event_type: event_type.to_owned(),
            })
            .inc();
    }

    pub fn record_event_delivery(&self, consumer: &str, outcome: &str) {
        self.events_delivered_total
            .get_or_create(&EventDeliveryLabels {
                consumer: consumer.to_owned(),
                outcome: outcome.to_owned(),
            })
            .inc();
    }

    pub fn record_authz_decision(&self, outcome: &str) {
        self.authz_decisions_total
            .get_or_create(&OutcomeLabels {
                outcome: outcome.to_owned(),
            })
            .inc();
    }

    pub fn record_worker_heartbeat(&self, success: bool, elapsed: Duration) {
        self.worker_heartbeats_total
            .get_or_create(&OutcomeLabels {
                outcome: if success { "ok" } else { "error" }.to_owned(),
            })
            .inc();
        self.worker_heartbeat_duration_seconds
            .observe(elapsed.as_secs_f64());
    }

    pub fn set_cri_connected(&self, connected: bool) {
        self.worker_cri_connected.set(i64::from(connected));
    }

    pub fn set_cri_ready(&self, ready: bool) {
        self.worker_cri_ready.set(i64::from(ready));
    }

    pub fn record_cri_reconnect(&self) {
        self.worker_cri_reconnects_total.inc();
    }

    pub fn record_cri_error(&self, category: &str) {
        self.worker_cri_errors_total
            .get_or_create(&CriErrorLabels {
                category: normalize_cri_error_category(category).to_owned(),
            })
            .inc();
    }

    pub fn record_cri_operation(&self, operation: &str, success: bool, elapsed: Duration) {
        let normalized_op = normalize_cri_operation(operation);
        self.worker_cri_operations_total
            .get_or_create(&CriOpLabels {
                operation: normalized_op.to_owned(),
                outcome: if success { "ok" } else { "error" }.to_owned(),
            })
            .inc();
        self.worker_cri_operation_duration_seconds
            .get_or_create(&CriLatencyLabels {
                operation: normalized_op.to_owned(),
            })
            .observe(elapsed.as_secs_f64());
    }

    pub fn set_worker_containers_running(&self, count: u32) {
        self.worker_containers_running.set(i64::from(count));
    }

    pub fn set_worker_node_resources(
        &self,
        cap_cpu_m: u64,
        alloc_cpu_m: u64,
        cap_mem_bytes: u64,
        alloc_mem_bytes: u64,
    ) {
        self.worker_node_capacity_cpu_millicores
            .set(i64::try_from(cap_cpu_m).unwrap_or(i64::MAX));
        self.worker_node_allocatable_cpu_millicores
            .set(i64::try_from(alloc_cpu_m).unwrap_or(i64::MAX));
        self.worker_node_capacity_memory_bytes
            .set(i64::try_from(cap_mem_bytes).unwrap_or(i64::MAX));
        self.worker_node_allocatable_memory_bytes
            .set(i64::try_from(alloc_mem_bytes).unwrap_or(i64::MAX));
    }

    pub fn set_worker_reconcile_queue_depth(&self, depth: usize) {
        self.worker_reconcile_queue_depth
            .set(i64::try_from(depth).unwrap_or(i64::MAX));
    }

    pub fn record_controller_reconcile(&self, controller: &str, outcome: &str, duration: Duration) {
        self.controller_reconcile_total
            .get_or_create(&ControllerLabels {
                controller: controller.to_owned(),
                outcome: outcome.to_owned(),
            })
            .inc();
        self.controller_reconcile_duration_seconds
            .get_or_create(&ControllerNameLabels {
                controller: controller.to_owned(),
            })
            .observe(duration.as_secs_f64());
    }

    pub fn record_controller_reconcile_error(&self, controller: &str, error_class: &str) {
        self.controller_reconcile_errors_total
            .get_or_create(&ControllerLabels {
                controller: controller.to_owned(),
                outcome: error_class.to_owned(),
            })
            .inc();
    }

    pub fn set_controller_queue_depth(&self, controller: &str, depth: usize) {
        self.controller_queue_depth
            .get_or_create(&ControllerNameLabels {
                controller: controller.to_owned(),
            })
            .set(i64::try_from(depth).unwrap_or(i64::MAX));
    }

    pub fn record_controller_retry(&self, controller: &str, reason: &str) {
        self.controller_retries_total
            .get_or_create(&ControllerLabels {
                controller: controller.to_owned(),
                outcome: reason.to_owned(),
            })
            .inc();
    }

    pub fn set_controller_leader_active(&self, active: bool) {
        self.controller_leader_active.set(i64::from(active));
    }

    pub fn record_controller_watch_restart(&self, controller: &str) {
        self.controller_watch_restarts_total
            .get_or_create(&ControllerNameLabels {
                controller: controller.to_owned(),
            })
            .inc();
    }

    pub fn record_controller_relist(&self, controller: &str) {
        self.controller_relist_total
            .get_or_create(&ControllerNameLabels {
                controller: controller.to_owned(),
            })
            .inc();
    }

    pub fn record_controller_conflict(&self, controller: &str) {
        self.controller_conflicts_total
            .get_or_create(&ControllerNameLabels {
                controller: controller.to_owned(),
            })
            .inc();
    }

    /// Sets revocation cache lifecycle state gauge (`0..4`).
    pub fn set_revocation_cache_state(&self, state_code: i64) {
        self.revocation_cache_state.set(state_code);
    }

    pub fn set_revocation_cache_applied_revision(&self, revision: u64) {
        self.revocation_cache_applied_revision
            .set(i64::try_from(revision).unwrap_or(i64::MAX));
    }

    pub fn set_revocation_cache_watch_connected(&self, connected: bool) {
        self.revocation_cache_watch_connected
            .set(i64::from(connected));
    }

    pub fn set_revocation_cache_entries(&self, count: usize) {
        self.revocation_cache_entries
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    pub fn record_revocation_cache_reconnect(&self) {
        self.revocation_cache_reconnects_total.inc();
    }

    pub fn record_revocation_cache_compaction_recovery(&self) {
        self.revocation_cache_compaction_recoveries_total.inc();
    }

    pub fn record_revocation_cache_snapshot_failure(&self) {
        self.revocation_cache_snapshot_failures_total.inc();
    }

    pub fn record_revocation_cache_event_failure(&self) {
        self.revocation_cache_event_failures_total.inc();
    }

    pub fn record_revocation_cache_point_get_fallback(&self) {
        self.revocation_cache_point_get_fallbacks_total.inc();
    }

    pub fn record_revocation_cache_point_get_failure(&self) {
        self.revocation_cache_point_get_failures_total.inc();
    }

    pub fn record_revocation_cache_fail_closed(&self) {
        self.revocation_cache_fail_closed_total.inc();
    }

    pub fn record_revocation_cache_snapshot_duration(&self, duration: Duration) {
        self.revocation_cache_snapshot_duration_seconds
            .observe(duration.as_secs_f64());
    }

    /// Encodes all registered metrics into OpenMetrics/Prometheus text format.
    pub fn render_text(&self) -> Result<String> {
        let guard = self
            .registry
            .lock()
            .map_err(|_| RustoraError::internal("metrics registry lock poisoned"))?;
        let mut buffer = String::new();
        encode(&mut buffer, &guard).map_err(|err| {
            RustoraError::internal(format!("failed to encode prometheus metrics: {err}"))
        })?;
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_phase1_metric_families() -> Result<()> {
        let metrics = PlatformMetrics::new("rustora-control-plane");
        metrics.set_ready(true);
        metrics.set_etcd_connected(true);
        metrics.set_leader_active(true);
        metrics.record_http_request("GET", "/healthz", 200);
        metrics.record_http_latency("GET", "/healthz", Duration::from_millis(5));
        metrics.record_api_error("/api/v1alpha1/resources", "CONFLICT");
        metrics.record_etcd_operation("put", true, Duration::from_millis(2));
        metrics.record_leader_transition("acquired");
        metrics.record_leader_lease_renewal(true);
        metrics.record_event_published("resource_created");
        metrics.record_event_delivery("audit-projector", "ok");
        metrics.record_authz_decision("allow");

        let body = metrics.render_text()?;
        assert!(body.contains("rustora_http_requests_total"));
        assert!(body.contains("rustora_http_request_duration_seconds"));
        assert!(body.contains("rustora_api_errors_total"));
        assert!(body.contains("rustora_service_ready 1"));
        assert!(body.contains("rustora_etcd_connected 1"));
        assert!(body.contains("rustora_etcd_operations_total"));
        assert!(body.contains("rustora_etcd_operation_duration_seconds"));
        assert!(body.contains("rustora_leader_is_active 1"));
        assert!(body.contains("rustora_leader_transitions_total"));
        assert!(body.contains("rustora_leader_lease_renewals_total"));
        assert!(body.contains("rustora_events_published_total"));
        assert!(body.contains("rustora_events_delivered_total"));
        assert!(body.contains("rustora_authz_decisions_total"));
        assert!(body.contains("rustora_build_info"));
        metrics.record_controller_reconcile("runtime-probe", "ok", Duration::from_millis(3));
        metrics.record_controller_reconcile_error("runtime-probe", "conflict");
        metrics.set_controller_queue_depth("runtime-probe", 2);
        metrics.record_controller_retry("runtime-probe", "conflict");
        metrics.set_controller_leader_active(true);
        metrics.record_controller_watch_restart("runtime-probe");
        metrics.record_controller_relist("runtime-probe");
        metrics.record_controller_conflict("runtime-probe");
        let controller_body = metrics.render_text()?;
        assert!(controller_body.contains("rustora_controller_reconcile_total"));
        assert!(controller_body.contains("rustora_controller_reconcile_errors_total"));
        assert!(controller_body.contains("rustora_controller_reconcile_duration_seconds"));
        assert!(controller_body.contains("rustora_controller_queue_depth"));
        assert!(controller_body.contains("rustora_controller_retries_total"));
        assert!(controller_body.contains("rustora_controller_leader_active 1"));
        assert!(controller_body.contains("rustora_controller_watch_restarts_total"));
        assert!(controller_body.contains("rustora_controller_relist_total"));
        assert!(controller_body.contains("rustora_controller_conflicts_total"));
        Ok(())
    }

    #[test]
    fn worker_metrics_enforce_bounded_cardinality_under_arbitrary_inputs() -> Result<()> {
        let metrics = PlatformMetrics::new("rustora-agent");
        metrics.record_worker_heartbeat(true, Duration::from_millis(12));
        metrics.record_worker_heartbeat(false, Duration::from_millis(25));
        metrics.record_cri_operation("pull_image", true, Duration::from_millis(40));
        metrics.set_worker_containers_running(3);
        metrics.set_worker_node_resources(4000, 3800, 8_000_000_000, 7_500_000_000);
        metrics.set_worker_reconcile_queue_depth(2);

        // Simulate 1,000 arbitrary/untrusted operation strings (e.g. node names / error strings).
        for idx in 0..1000 {
            metrics.record_cri_operation(
                &format!("arbitrary-node-{idx}-error-detail-{idx}"),
                false,
                Duration::from_millis(1),
            );
        }

        let body = metrics.render_text()?;
        assert!(body.contains("rustora_worker_heartbeats_total"));
        assert!(body.contains("rustora_worker_heartbeat_duration_seconds"));
        assert!(body.contains("rustora_worker_containers_running 3"));
        assert!(body.contains("rustora_worker_node_capacity_cpu_millicores 4000"));
        assert!(body.contains("rustora_worker_node_allocatable_cpu_millicores 3800"));
        assert!(body.contains("rustora_worker_node_capacity_memory_bytes 8000000000"));
        assert!(body.contains("rustora_worker_node_allocatable_memory_bytes 7500000000"));
        assert!(body.contains("rustora_worker_reconcile_queue_depth 2"));
        assert!(body.contains("operation=\"pull_image\",outcome=\"ok\"} 1"));
        assert!(body.contains("operation=\"other\",outcome=\"error\"} 1000"));
        assert!(!body.contains("arbitrary-node-"));

        // Confirm total CRI counter series stays strictly bounded (pull_image + other = 2).
        let cri_counter_lines = body
            .lines()
            .filter(|line| line.starts_with("rustora_worker_cri_operations_total{"))
            .count();
        assert_eq!(cri_counter_lines, 2);
        Ok(())
    }
}
