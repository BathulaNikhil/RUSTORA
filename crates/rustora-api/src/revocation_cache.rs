//! Gate 2C.6.5 — revision-aware `EtcdRevocationCache` (`PROPOSAL-2C6-CACHE-01` / ADR-026).
//!
//! Derived cache over authoritative etcd revocation keys. Unhealthy / stale / incomplete
//! cache state never returns [`RevocationStatus::NotRevoked`]; authentication falls back to
//! point-get and fails closed when that is unavailable.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use rustora_core::{ErrorCode, ResourceVersion, Result, RustoraError};
use rustora_observability::PlatformMetrics;
use rustora_security::{
    ParsedRevocationRecord, RevocationLookup, RevocationStatus, parse_revocation_record_payload,
    validate_certificate_serial_hex,
};
use rustora_state::{Keyspace, ListOptions, ResourceKey, StateStore, WatchEvent, WatchEventKind};
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const SECURITY_API_GROUP: &str = "security.rustora.io";
const REVOCATIONS_RESOURCE: &str = "revocations";

/// Cache lifecycle states (ADR architecture §8 / WP 2C.6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationCacheState {
    Initializing,
    Healthy,
    Degraded,
    Resynchronizing,
    Stopped,
}

impl RevocationCacheState {
    #[must_use]
    pub const fn metric_code(self) -> i64 {
        match self {
            Self::Stopped => 0,
            Self::Initializing => 1,
            Self::Healthy => 2,
            Self::Degraded => 3,
            Self::Resynchronizing => 4,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Initializing => "initializing",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Resynchronizing => "resynchronizing",
        }
    }

    #[must_use]
    pub const fn allows_cached_not_revoked(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

/// Distinguishes typed revocation payloads without storing secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedRevocationKind {
    V1Grace,
    V2Admin,
    MalformedOrUnsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedRevocation {
    kind: CachedRevocationKind,
    applied_revision: u64,
}

/// Tunables for snapshot/watch/reconnect (`PROPOSAL-2C6-CACHE-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationCacheConfig {
    pub max_stale_secs: u64,
    pub max_entries: usize,
    pub list_page_size: usize,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for RevocationCacheConfig {
    fn default() -> Self {
        Self {
            max_stale_secs: 30,
            max_entries: 100_000,
            list_page_size: 1_000,
            initial_backoff_ms: 250,
            max_backoff_ms: 30_000,
        }
    }
}

#[derive(Debug)]
struct CacheInner {
    state: RevocationCacheState,
    entries: HashMap<String, CachedRevocation>,
    snapshot_revision: u64,
    watch_start_revision: u64,
    last_applied_revision: u64,
    sync_epoch: u64,
    watch_connected: bool,
    last_sync_at: Option<Instant>,
    last_error: Option<String>,
    overflowed: bool,
}

impl CacheInner {
    fn new_stopped() -> Self {
        Self {
            state: RevocationCacheState::Stopped,
            entries: HashMap::new(),
            snapshot_revision: 0,
            watch_start_revision: 0,
            last_applied_revision: 0,
            sync_epoch: 0,
            watch_connected: false,
            last_sync_at: None,
            last_error: None,
            overflowed: false,
        }
    }

    fn is_fresh(&self, max_stale: Duration) -> bool {
        if self.overflowed || !self.watch_connected {
            return false;
        }
        match self.last_sync_at {
            Some(at) => at.elapsed() <= max_stale,
            None => false,
        }
    }
}

/// Multi-control-plane safe revocation cache backed by etcd list/watch.
pub struct EtcdRevocationCache {
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    prefix: String,
    config: RevocationCacheConfig,
    metrics: PlatformMetrics,
    inner: Arc<RwLock<CacheInner>>,
    shutdown_tx: watch::Sender<bool>,
    started: AtomicBool,
    join: RwLock<Option<JoinHandle<()>>>,
}

impl fmt::Debug for EtcdRevocationCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EtcdRevocationCache")
            .field("prefix", &self.prefix)
            .field("config", &self.config)
            .field("started", &self.started.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl EtcdRevocationCache {
    /// Builds a stopped cache. Call [`Self::start`] to begin snapshot/watch supervision.
    pub fn new(
        store: Arc<dyn StateStore>,
        keyspace: Keyspace,
        config: RevocationCacheConfig,
        metrics: PlatformMetrics,
    ) -> Result<Arc<Self>> {
        let prefix = keyspace.collection_prefix(SECURITY_API_GROUP, REVOCATIONS_RESOURCE, None)?;
        let (shutdown_tx, _) = watch::channel(false);
        let cache = Arc::new(Self {
            store,
            keyspace,
            prefix,
            config,
            metrics,
            inner: Arc::new(RwLock::new(CacheInner::new_stopped())),
            shutdown_tx,
            started: AtomicBool::new(false),
            join: RwLock::new(None),
        });
        cache.publish_metrics_sync(&CacheInner::new_stopped());
        Ok(cache)
    }

    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    #[must_use]
    pub fn config(&self) -> &RevocationCacheConfig {
        &self.config
    }

    /// Starts the single supervisor task. Idempotent.
    pub async fn start(self: &Arc<Self>) {
        if self
            .started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let _ = self.shutdown_tx.send(false);
        {
            let mut g = self.inner.write().await;
            g.state = RevocationCacheState::Initializing;
            g.watch_connected = false;
            g.last_error = None;
            self.publish_metrics_sync(&g);
        }
        let this = Arc::clone(self);
        let handle = tokio::spawn(async move {
            this.supervisor_loop().await;
        });
        *self.join.write().await = Some(handle);
        info!(prefix = %self.prefix, "revocation cache supervisor started");
    }

    /// Signals shutdown and waits for the supervisor to exit.
    pub async fn stop(self: &Arc<Self>) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join.write().await.take() {
            let _ = handle.await;
        }
        self.started.store(false, Ordering::SeqCst);
        let mut g = self.inner.write().await;
        g.state = RevocationCacheState::Stopped;
        g.watch_connected = false;
        self.publish_metrics_sync(&g);
        info!(prefix = %self.prefix, "revocation cache supervisor stopped");
    }

    /// Current lifecycle state (for tests/diagnostics).
    pub async fn state(&self) -> RevocationCacheState {
        self.inner.read().await.state
    }

    /// Returns whether the serial is present in the local map (diagnostics only).
    pub async fn contains_serial(&self, serial_hex: &str) -> bool {
        self.inner.read().await.entries.contains_key(serial_hex)
    }

    /// Waits until Healthy or timeout (integration harness helper).
    pub async fn wait_until_healthy(&self, timeout: Duration) -> Result<()> {
        let started = Instant::now();
        loop {
            {
                let g = self.inner.read().await;
                if g.state == RevocationCacheState::Healthy && g.is_fresh(self.max_stale()) {
                    return Ok(());
                }
            }
            if started.elapsed() > timeout {
                return Err(RustoraError::unavailable(
                    "revocation cache did not become healthy before timeout",
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn max_stale(&self) -> Duration {
        Duration::from_secs(self.config.max_stale_secs)
    }

    fn revocation_key(&self, serial_hex: &str) -> Result<ResourceKey> {
        validate_certificate_serial_hex(serial_hex)?;
        self.keyspace
            .resource_key(SECURITY_API_GROUP, REVOCATIONS_RESOURCE, None, serial_hex)
    }

    fn publish_metrics_sync(&self, inner: &CacheInner) {
        self.metrics
            .set_revocation_cache_state(inner.state.metric_code());
        self.metrics
            .set_revocation_cache_applied_revision(inner.last_applied_revision);
        self.metrics
            .set_revocation_cache_watch_connected(inner.watch_connected);
        self.metrics
            .set_revocation_cache_entries(inner.entries.len());
    }

    async fn point_get_status(&self, serial_hex: &str) -> Result<RevocationStatus> {
        self.metrics.record_revocation_cache_point_get_fallback();
        let key = self.revocation_key(serial_hex)?;
        match self.store.get(&key).await {
            Ok(Some(_)) => Ok(RevocationStatus::Revoked),
            Ok(None) => Ok(RevocationStatus::NotRevoked),
            Err(err) => {
                self.metrics.record_revocation_cache_point_get_failure();
                self.metrics.record_revocation_cache_fail_closed();
                Err(err)
            }
        }
    }

    async fn supervisor_loop(self: Arc<Self>) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut attempt: u32 = 0;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            match self.run_snapshot_and_watch(&mut shutdown_rx).await {
                Ok(()) => {
                    // Clean watch end (shutdown or cancel without compaction).
                    attempt = 0;
                }
                Err(err) => {
                    attempt = attempt.saturating_add(1);
                    let compacted = err.code() == ErrorCode::FailedPrecondition
                        && err.details().iter().any(|d| d.field == "compact_revision");
                    {
                        let mut g = self.inner.write().await;
                        g.watch_connected = false;
                        g.last_error = Some(err.message().to_owned());
                        g.state = if compacted {
                            RevocationCacheState::Resynchronizing
                        } else {
                            RevocationCacheState::Degraded
                        };
                        self.publish_metrics_sync(&g);
                    }
                    if compacted {
                        warn!(
                            error = %err,
                            "revocation watch compacted; resynchronizing from authoritative snapshot"
                        );
                    } else {
                        self.metrics.record_revocation_cache_reconnect();
                        warn!(
                            error = %err,
                            attempt,
                            "revocation cache supervisor cycle failed; falling back to point-get"
                        );
                    }
                    let delay = backoff_with_jitter(
                        self.config.initial_backoff_ms,
                        self.config.max_backoff_ms,
                        attempt,
                    );
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    }

    async fn run_snapshot_and_watch(
        self: &Arc<Self>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        {
            let mut g = self.inner.write().await;
            if g.state != RevocationCacheState::Resynchronizing {
                g.state = RevocationCacheState::Initializing;
            }
            g.watch_connected = false;
            self.publish_metrics_sync(&g);
        }

        let snapshot = self.load_authoritative_snapshot().await?;
        {
            let mut g = self.inner.write().await;
            g.entries = snapshot.entries;
            g.snapshot_revision = snapshot.revision;
            g.last_applied_revision = snapshot.revision;
            g.watch_start_revision = snapshot.revision.saturating_add(1);
            g.sync_epoch = g.sync_epoch.saturating_add(1);
            g.overflowed = snapshot.overflowed;
            g.last_sync_at = Some(Instant::now());
            g.last_error = None;
            // Not Healthy until watch handoff is established.
            g.state = if snapshot.overflowed {
                RevocationCacheState::Degraded
            } else {
                RevocationCacheState::Initializing
            };
            self.publish_metrics_sync(&g);
        }

        if snapshot.overflowed {
            return Err(RustoraError::unavailable(
                "revocation cache exceeded max_entries during snapshot; serving point-get only",
            ));
        }

        let watch_start = ResourceVersion(snapshot.revision.saturating_add(1));
        let mut stream = self
            .store
            .watch(&self.prefix, Some(watch_start))
            .await
            .inspect_err(|_| {
                self.metrics.record_revocation_cache_event_failure();
            })?;

        {
            let mut g = self.inner.write().await;
            let recovered_compaction = g
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("compact"));
            g.watch_connected = true;
            g.state = RevocationCacheState::Healthy;
            g.last_error = None;
            g.last_sync_at = Some(Instant::now());
            self.publish_metrics_sync(&g);
            if recovered_compaction {
                self.metrics.record_revocation_cache_compaction_recovery();
            }
        }
        info!(
            snapshot_revision = snapshot.revision,
            watch_start = watch_start.as_u64(),
            entries = snapshot.entry_count,
            "revocation cache snapshot/watch handoff healthy"
        );

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return Ok(());
                    }
                }
                item = stream.next() => {
                    match item {
                        None => {
                            return Err(RustoraError::unavailable(
                                "revocation watch stream ended",
                            ));
                        }
                        Some(Ok(event)) => {
                            self.apply_watch_event(event).await?;
                        }
                        Some(Err(err)) => {
                            self.metrics.record_revocation_cache_event_failure();
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    async fn load_authoritative_snapshot(&self) -> Result<SnapshotBuild> {
        let started = Instant::now();
        let page_size = self.config.list_page_size;
        let mut entries = HashMap::new();
        let mut overflowed = false;
        let mut continue_after: Option<String> = None;
        let mut pinned_revision: Option<ResourceVersion> = None;
        let mut pages = 0_u32;

        loop {
            if *self.shutdown_tx.borrow() {
                return Err(RustoraError::unavailable(
                    "revocation snapshot aborted due to shutdown",
                ));
            }
            let page = self
                .store
                .list_page(
                    &self.prefix,
                    ListOptions {
                        limit: page_size,
                        revision: pinned_revision,
                        continue_after_key: continue_after.clone(),
                    },
                )
                .await
                .inspect_err(|_| {
                    self.metrics.record_revocation_cache_snapshot_failure();
                })?;
            pages = pages.saturating_add(1);
            if pinned_revision.is_none() {
                pinned_revision = Some(page.revision);
            } else if pinned_revision != Some(page.revision) {
                self.metrics.record_revocation_cache_snapshot_failure();
                return Err(RustoraError::failed_precondition(
                    "revocation snapshot page revision drifted; refusing incomplete cache",
                ));
            }

            let mut last_key: Option<String> = None;
            for obj in &page.objects {
                last_key = Some(obj.key.clone());
                let Some(serial) = serial_from_revocation_key(&obj.key) else {
                    continue;
                };
                let _ = validate_certificate_serial_hex(serial);
                if entries.len() >= self.config.max_entries && !entries.contains_key(serial) {
                    overflowed = true;
                    break;
                }
                let kind = classify_payload(&obj.payload);
                entries.insert(
                    serial.to_owned(),
                    CachedRevocation {
                        kind,
                        applied_revision: obj.resource_version.as_u64(),
                    },
                );
            }

            if overflowed || !page.more {
                let revision = pinned_revision.unwrap_or(page.revision).as_u64();
                self.metrics
                    .record_revocation_cache_snapshot_duration(started.elapsed());
                debug!(
                    revision,
                    entries = entries.len(),
                    pages,
                    overflowed,
                    "revocation snapshot loaded"
                );
                return Ok(SnapshotBuild {
                    entry_count: entries.len(),
                    entries,
                    revision,
                    overflowed,
                });
            }

            let Some(last) = last_key else {
                self.metrics.record_revocation_cache_snapshot_failure();
                return Err(RustoraError::failed_precondition(
                    "revocation snapshot reported more=true with empty page",
                ));
            };
            continue_after = Some(last);
        }
    }

    async fn apply_watch_event(&self, event: WatchEvent) -> Result<()> {
        let Some(serial) = serial_from_revocation_key(&event.object.key) else {
            return Ok(());
        };
        let event_rev = event.revision.as_u64();

        match event.kind {
            WatchEventKind::Put => {
                let kind = classify_payload(&event.object.payload);
                let mut g = self.inner.write().await;
                if let Some(existing) = g.entries.get(serial)
                    && existing.applied_revision > event_rev
                {
                    // Out-of-order older event — ignore without regressing.
                    debug!(
                        serial_len = serial.len(),
                        event_rev, "ignored older put event"
                    );
                    return Ok(());
                }
                if g.entries.len() >= self.config.max_entries && !g.entries.contains_key(serial) {
                    g.overflowed = true;
                    g.state = RevocationCacheState::Degraded;
                    g.watch_connected = true;
                    g.last_error = Some("cache entry bound exceeded".to_owned());
                    self.publish_metrics_sync(&g);
                    self.metrics.record_revocation_cache_event_failure();
                    return Err(RustoraError::unavailable(
                        "revocation cache exceeded max_entries; degrading to point-get",
                    ));
                }
                g.entries.insert(
                    serial.to_owned(),
                    CachedRevocation {
                        kind,
                        applied_revision: event_rev,
                    },
                );
                if event_rev > g.last_applied_revision {
                    g.last_applied_revision = event_rev;
                }
                g.last_sync_at = Some(Instant::now());
                self.publish_metrics_sync(&g);
                Ok(())
            }
            WatchEventKind::Delete => {
                // Revocations are create-only. Unexpected deletes are consistency violations:
                // keep any cached presence, degrade, and force point-get.
                let mut g = self.inner.write().await;
                g.state = RevocationCacheState::Degraded;
                g.watch_connected = false;
                g.last_error = Some("unexpected revocation delete event".to_owned());
                if event_rev > g.last_applied_revision {
                    g.last_applied_revision = event_rev;
                }
                self.publish_metrics_sync(&g);
                self.metrics.record_revocation_cache_event_failure();
                warn!(
                    serial_len = serial.len(),
                    "unexpected revocation delete event; preserving cache entry and degrading"
                );
                Err(RustoraError::failed_precondition(
                    "unexpected revocation delete event; resynchronization required",
                ))
            }
        }
    }
}

struct SnapshotBuild {
    entries: HashMap<String, CachedRevocation>,
    revision: u64,
    overflowed: bool,
    entry_count: usize,
}

fn classify_payload(payload: &[u8]) -> CachedRevocationKind {
    match parse_revocation_record_payload(payload) {
        Ok(ParsedRevocationRecord::V1(_)) => CachedRevocationKind::V1Grace,
        Ok(ParsedRevocationRecord::V2(_)) => CachedRevocationKind::V2Admin,
        Err(_) => CachedRevocationKind::MalformedOrUnsupported,
    }
}

fn serial_from_revocation_key(key: &str) -> Option<&str> {
    // …/revocations/cluster/{serial}
    let marker = "/revocations/cluster/";
    key.split(marker)
        .nth(1)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn backoff_with_jitter(initial_ms: u64, max_ms: u64, attempt: u32) -> Duration {
    let shift = attempt.min(6);
    let exp = initial_ms.saturating_mul(1_u64 << shift).min(max_ms);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    let jitter = nanos % (exp / 2 + 1);
    Duration::from_millis((exp / 2).saturating_add(jitter).min(max_ms))
}

#[async_trait]
impl RevocationLookup for EtcdRevocationCache {
    async fn status(&self, serial_hex: &str) -> Result<RevocationStatus> {
        validate_certificate_serial_hex(serial_hex)?;
        let max_stale = self.max_stale();
        {
            let g = self.inner.read().await;
            if g.state.allows_cached_not_revoked() && g.is_fresh(max_stale) {
                return if g.entries.contains_key(serial_hex) {
                    Ok(RevocationStatus::Revoked)
                } else {
                    Ok(RevocationStatus::NotRevoked)
                };
            }
        }
        // Uncertain cache → authoritative point-get only.
        self.point_get_status(serial_hex).await
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn state_metric_codes_are_stable() {
        assert_eq!(RevocationCacheState::Stopped.metric_code(), 0);
        assert_eq!(RevocationCacheState::Initializing.metric_code(), 1);
        assert_eq!(RevocationCacheState::Healthy.metric_code(), 2);
        assert_eq!(RevocationCacheState::Degraded.metric_code(), 3);
        assert_eq!(RevocationCacheState::Resynchronizing.metric_code(), 4);
        assert!(RevocationCacheState::Healthy.allows_cached_not_revoked());
        assert!(!RevocationCacheState::Degraded.allows_cached_not_revoked());
        assert!(!RevocationCacheState::Initializing.allows_cached_not_revoked());
    }

    #[test]
    fn extracts_serial_from_revocation_key() {
        let key = "/rustora/v1/security.rustora.io/revocations/cluster/aabbccddeeff0011";
        assert_eq!(serial_from_revocation_key(key), Some("aabbccddeeff0011"));
        assert!(serial_from_revocation_key("/rustora/v1/other").is_none());
    }

    #[test]
    fn classify_malformed_is_fail_closed_kind() {
        assert_eq!(
            classify_payload(b"not-json"),
            CachedRevocationKind::MalformedOrUnsupported
        );
    }

    #[test]
    fn backoff_is_bounded() {
        let d = backoff_with_jitter(250, 1_000, 20);
        assert!(d <= Duration::from_millis(1_000));
        assert!(d >= Duration::from_millis(1));
    }

    #[test]
    fn freshness_requires_watch_and_recent_sync() {
        let mut inner = CacheInner::new_stopped();
        inner.state = RevocationCacheState::Healthy;
        inner.watch_connected = true;
        inner.last_sync_at = Some(Instant::now());
        assert!(inner.is_fresh(Duration::from_secs(30)));
        inner.watch_connected = false;
        assert!(!inner.is_fresh(Duration::from_secs(30)));
        inner.watch_connected = true;
        inner.last_sync_at = Instant::now().checked_sub(Duration::from_secs(60));
        assert!(!inner.is_fresh(Duration::from_secs(30)));
        inner.overflowed = true;
        inner.last_sync_at = Some(Instant::now());
        assert!(!inner.is_fresh(Duration::from_secs(30)));
    }
}
