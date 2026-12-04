//! Authoritative state store trait contracts for etcd-backed optimistic concurrency, transactions, and watches.

use std::future::Future;
use std::pin::Pin;

use futures_util::Stream;
use rustora_core::{ResourceVersion, Result};
use serde::{Deserialize, Serialize};

use crate::keyspace::ResourceKey;

/// Raw versioned object record persisted in authoritative cluster state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredObject {
    pub key: String,
    pub payload: Vec<u8>,
    pub resource_version: ResourceVersion,
    pub create_revision: u64,
}

/// Optimistic concurrency precondition for atomic state mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareAndSwap {
    /// Key must not currently exist (atomic create).
    MustNotExist,
    /// Key must currently match this exact `mod_revision` / [`ResourceVersion`].
    ExpectedVersion(ResourceVersion),
}

/// Atomic multi-key transaction precondition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateTxnCondition {
    KeyNotExists(ResourceKey),
    ModRevisionEquals {
        key: ResourceKey,
        revision: ResourceVersion,
    },
}

/// Atomic multi-key transaction mutation operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateTxnOp {
    Put { key: ResourceKey, payload: Vec<u8> },
    Delete { key: ResourceKey },
}

/// Atomic all-or-nothing transaction executed against authoritative etcd state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransaction {
    pub conditions: Vec<StateTxnCondition>,
    pub operations: Vec<StateTxnOp>,
}

/// Kind of watch event delivered by authoritative state streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WatchEventKind {
    Put,
    Delete,
}

/// Event emitted from an etcd watch stream with monotonic revision tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    pub kind: WatchEventKind,
    pub revision: ResourceVersion,
    pub object: StoredObject,
}

/// Boxed future helper for object-safe async storage contracts.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Boxed stream of authoritative watch events.
pub type WatchStream = Pin<Box<dyn Stream<Item = Result<WatchEvent>> + Send>>;

/// Authoritative cluster orchestration state store interface (backed by `etcd` v3).
///
/// Implementations MUST guarantee durable quorum writes before returning `Ok`
/// and surface optimistic-concurrency conflicts via `ErrorCode::Conflict` or
/// `ErrorCode::AlreadyExists`.
pub trait StateStore: Send + Sync + std::fmt::Debug {
    fn get<'a>(&'a self, key: &'a ResourceKey) -> BoxFuture<'a, Result<Option<StoredObject>>>;

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<(Vec<StoredObject>, ResourceVersion)>>;

    fn put<'a>(
        &'a self,
        key: &'a ResourceKey,
        payload: Vec<u8>,
        cas: CompareAndSwap,
    ) -> BoxFuture<'a, Result<ResourceVersion>>;

    fn delete<'a>(
        &'a self,
        key: &'a ResourceKey,
        expected_version: ResourceVersion,
    ) -> BoxFuture<'a, Result<ResourceVersion>>;

    fn transact(&self, txn: StateTransaction) -> BoxFuture<'_, Result<ResourceVersion>>;

    fn watch<'a>(
        &'a self,
        prefix: &'a str,
        start_revision: Option<ResourceVersion>,
    ) -> BoxFuture<'a, Result<WatchStream>>;
}
