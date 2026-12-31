//! Leader-only controller runtime for RUSTORA (`ADR-033`, `ADR-034`).
//!
//! Controllers persist only through [`rustora_state::StateStore`]. They do not
//! open HTTP clients, talk to etcd directly, or depend on PostgreSQL.

pub mod backoff;
pub mod catalog_io;
pub mod configmap_ref;
pub mod controller;
pub mod cronjob;
pub mod daemonset;
pub mod deployment;
pub mod fence;
pub mod informer;
pub mod job;
pub mod manager;
pub mod node_health;
pub mod probe;
pub mod queue;
pub mod replicaset;
pub mod statefulset;
pub mod workload_probe;

pub use backoff::backoff_delay;
pub use configmap_ref::ConfigMapRefController;
pub use controller::{Controller, ReconcileContext, ReconcileOutcome};
pub use cronjob::CronJobController;
pub use daemonset::DaemonSetController;
pub use deployment::DeploymentController;
pub use fence::{FencedStore, FencingToken};
pub use informer::{Snapshot, list_snapshot, watch_start_revision};
pub use job::JobController;
pub use manager::{ControllerManager, ManagerConfig};
pub use node_health::NodeHealthController;
pub use probe::RuntimeProbeController;
pub use queue::{EnqueueResult, WorkQueue};
pub use replicaset::ReplicaSetController;
pub use statefulset::StatefulSetController;
pub use workload_probe::WorkloadProbeController;
