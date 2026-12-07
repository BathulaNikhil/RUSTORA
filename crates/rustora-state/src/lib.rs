//! Authoritative cluster state persistence and lease-backed leader election on `etcd` v3 (`ADR-007`, `ADR-019`).
//!
//! `etcd` is the sole authoritative store for cluster orchestration state.
//! PostgreSQL MUST NOT become a competing source of truth for workload state (`ADR-008`).
//! No in-memory mock state store exists in production execution paths.

pub mod election;
pub mod etcd;
pub mod keyspace;
pub mod store;

pub use election::{
    LeaderElectionConfig, LeaderElectionHandle, LeaderElector, LeaderRecord, LeadershipState,
};
pub use etcd::{EtcdConfig, EtcdStateStore};
pub use keyspace::{KEYSPACE_SCHEMA_VERSION, Keyspace, ResourceKey};
pub use store::{
    BoxFuture, CompareAndSwap, ListOptions, ListPage, StateStore, StateTransaction,
    StateTxnCondition, StateTxnOp, StoredObject, WatchEvent, WatchEventKind, WatchStream,
};
