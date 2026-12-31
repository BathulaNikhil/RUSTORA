//! Leader-only controller manager with informers, bounded queues, and fenced writes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use rustora_core::{ErrorCode, ResourceVersion, Result, RetryPolicy, RustoraError};
use rustora_observability::PlatformMetrics;
use rustora_state::{Keyspace, LeadershipState, StateStore};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::backoff::backoff_delay;
use crate::controller::{Controller, ReconcileContext, ReconcileOutcome};
use crate::fence::{FencedStore, FencingToken};
use crate::informer::{list_snapshot, watch_requires_relist, watch_start_revision};
use crate::queue::{EnqueueResult, WorkQueue};

const DEFAULT_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_RESYNC: Duration = Duration::from_secs(30);

/// Runtime configuration for the in-process controller manager.
#[derive(Debug, Clone)]
pub struct ManagerConfig {
    pub keyspace: Keyspace,
    pub election_name: String,
    pub queue_capacity: usize,
    pub retry_policy: RetryPolicy,
    pub resync_interval: Duration,
}

impl ManagerConfig {
    pub fn new(keyspace: Keyspace, election_name: impl Into<String>) -> Result<Self> {
        let retry_policy = RetryPolicy {
            max_attempts: 8,
            initial_backoff_ms: 50,
            max_backoff_ms: 2_000,
            multiplier: 2,
        };
        retry_policy.validate("controller.retry")?;
        Ok(Self {
            keyspace,
            election_name: election_name.into(),
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            retry_policy,
            resync_interval: DEFAULT_RESYNC,
        })
    }
}

/// In-process controller manager hosted by the control-plane binary.
pub struct ControllerManager {
    config: ManagerConfig,
    controllers: Vec<Arc<dyn Controller>>,
}

impl std::fmt::Debug for ControllerManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerManager")
            .field("config", &self.config)
            .field("controller_count", &self.controllers.len())
            .finish()
    }
}

impl ControllerManager {
    #[must_use]
    pub fn new(config: ManagerConfig) -> Self {
        Self {
            config,
            controllers: Vec::new(),
        }
    }

    pub fn register(&mut self, controller: Arc<dyn Controller>) {
        self.controllers.push(controller);
    }

    /// Starts the supervision loop. Controllers run only while this instance is leader.
    #[must_use]
    pub fn start(
        self,
        store: Arc<dyn StateStore>,
        metrics: PlatformMetrics,
        mut leadership: watch::Receiver<LeadershipState>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut session: Option<LeaderSession> = None;
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let state = leadership.borrow().clone();
                let should_run = state.is_leader && state.fencing_revision > 0;
                metrics.set_controller_leader_active(should_run);
                if should_run {
                    let token_changed = session.as_ref().is_none_or(|active| {
                        active.token.revision.as_u64() != state.fencing_revision
                    });
                    if token_changed {
                        if let Some(active) = session.take() {
                            active.stop().await;
                        }
                        match LeaderSession::start(
                            &self,
                            &store,
                            &metrics,
                            state.fencing_revision,
                            &leadership,
                            &shutdown,
                        ) {
                            Ok(started) => session = Some(started),
                            Err(err) => {
                                tracing::error!(
                                    error = %err,
                                    "failed to start leader controller session"
                                );
                            }
                        }
                    }
                } else if let Some(active) = session.take() {
                    active.stop().await;
                }

                tokio::select! {
                    changed = leadership.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
            metrics.set_controller_leader_active(false);
            if let Some(active) = session.take() {
                active.stop().await;
            }
        })
    }
}

struct LeaderSession {
    token: FencingToken,
    cancel: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl LeaderSession {
    fn start(
        manager: &ControllerManager,
        store: &Arc<dyn StateStore>,
        metrics: &PlatformMetrics,
        fencing_revision: u64,
        leadership: &watch::Receiver<LeadershipState>,
        shutdown: &watch::Receiver<bool>,
    ) -> Result<Self> {
        let election_key = manager
            .config
            .keyspace
            .leader_election_key(&manager.config.election_name)?;
        let token = FencingToken {
            election_key,
            revision: rustora_core::ResourceVersion(fencing_revision),
        };
        let (cancel, cancel_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        for controller in &manager.controllers {
            let prefixes = controller.watch_prefixes(&manager.config.keyspace)?;
            let queue = Arc::new(SharedQueue::new(manager.config.queue_capacity));
            let overflow = Arc::new(Notify::new());
            tasks.push(spawn_informer(
                Arc::clone(controller),
                Arc::clone(store),
                metrics.clone(),
                prefixes,
                Arc::clone(&queue),
                Arc::clone(&overflow),
                manager.config.resync_interval,
                cancel_rx.clone(),
                shutdown.clone(),
            ));
            tasks.push(spawn_worker(
                Arc::clone(controller),
                Arc::clone(store),
                metrics.clone(),
                manager.config.keyspace.clone(),
                token.clone(),
                Arc::clone(&queue),
                manager.config.retry_policy.clone(),
                leadership.clone(),
                cancel_rx.clone(),
                shutdown.clone(),
            ));
        }
        Ok(Self {
            token,
            cancel,
            tasks,
        })
    }

    async fn stop(self) {
        let _ = self.cancel.send(true);
        for task in self.tasks {
            task.abort();
            let _ = task.await;
        }
    }
}

struct SharedQueue {
    inner: Mutex<WorkQueue>,
    notify: Notify,
}

impl SharedQueue {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(WorkQueue::new(capacity)),
            notify: Notify::new(),
        }
    }

    fn enqueue(&self, key: String) -> EnqueueResult {
        let result = self
            .inner
            .lock()
            .map_or(EnqueueResult::Overflow, |mut queue| queue.enqueue(key));
        if matches!(result, EnqueueResult::Queued | EnqueueResult::Coalesced) {
            self.notify.notify_one();
        }
        result
    }

    fn pop(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|mut queue| queue.pop())
    }

    fn len(&self) -> usize {
        self.inner.lock().map_or(0, |queue| queue.len())
    }

    fn clear(&self) {
        if let Ok(mut queue) = self.inner.lock() {
            queue.clear();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_informer(
    controller: Arc<dyn Controller>,
    store: Arc<dyn StateStore>,
    metrics: PlatformMetrics,
    prefixes: Vec<String>,
    queue: Arc<SharedQueue>,
    overflow: Arc<Notify>,
    resync_interval: Duration,
    mut cancel: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *cancel.borrow() || *shutdown.borrow() {
                break;
            }
            metrics.record_controller_relist(controller.name());
            let watch_starts = match relist_prefixes(store.as_ref(), &prefixes, &queue).await {
                Ok(starts) => starts,
                Err(err) => {
                    tracing::warn!(
                        controller = controller.name(),
                        error = %err,
                        "controller relist failed; retrying"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            metrics.set_controller_queue_depth(controller.name(), queue.len());
            let watch_result = watch_prefixes(
                controller.as_ref(),
                store.as_ref(),
                &metrics,
                &watch_starts,
                &queue,
                &overflow,
                resync_interval,
                &mut cancel,
                &mut shutdown,
            )
            .await;
            if *cancel.borrow() || *shutdown.borrow() {
                break;
            }
            metrics.record_controller_watch_restart(controller.name());
            if let Err(err) = watch_result {
                tracing::warn!(
                    controller = controller.name(),
                    error = %err,
                    "controller watch ended; relisting from authoritative state"
                );
            }
        }
    })
}

async fn relist_prefixes(
    store: &dyn StateStore,
    prefixes: &[String],
    queue: &SharedQueue,
) -> Result<Vec<(String, ResourceVersion)>> {
    queue.clear();
    let mut starts = Vec::new();
    for prefix in prefixes {
        let snapshot = list_snapshot(store, prefix).await?;
        for object in snapshot.objects {
            match queue.enqueue(object.key) {
                EnqueueResult::Overflow => {
                    return Err(RustoraError::new(
                        rustora_core::ErrorCode::ResourceExhausted,
                        "controller queue overflow during relist",
                    ));
                }
                EnqueueResult::Queued | EnqueueResult::Coalesced => {}
            }
        }
        starts.push((prefix.clone(), watch_start_revision(snapshot.revision)));
    }
    Ok(starts)
}

#[allow(clippy::too_many_arguments)]
async fn watch_prefixes(
    controller: &dyn Controller,
    store: &dyn StateStore,
    metrics: &PlatformMetrics,
    watch_starts: &[(String, ResourceVersion)],
    queue: &SharedQueue,
    overflow: &Notify,
    resync_interval: Duration,
    cancel: &mut watch::Receiver<bool>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<()> {
    if watch_starts.is_empty() {
        tokio::select! {
            _ = cancel.changed() => {}
            _ = shutdown.changed() => {}
        }
        return Ok(());
    }

    let (tx, mut rx) = mpsc::channel::<Result<rustora_state::WatchEvent>>(256);
    let mut watch_tasks = Vec::new();
    for (prefix, start_revision) in watch_starts {
        let mut stream = store.watch(prefix, Some(*start_revision)).await?;
        let tx = tx.clone();
        watch_tasks.push(tokio::spawn(async move {
            while let Some(item) = stream.next().await {
                if tx.send(item).await.is_err() {
                    break;
                }
            }
        }));
    }
    drop(tx);

    let mut resync = tokio::time::interval(resync_interval);
    resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    resync.tick().await;
    let result = loop {
        tokio::select! {
            _ = cancel.changed() => break Ok(()),
            _ = shutdown.changed() => break Ok(()),
            () = overflow.notified() => {
                break Err(RustoraError::new(
                    ErrorCode::ResourceExhausted,
                    "controller queue overflow",
                ));
            }
            _ = resync.tick() => {
                break Err(RustoraError::unavailable("controller periodic resync"));
            }
            item = rx.recv() => {
                match item {
                    Some(Ok(event)) => {
                        if queue.enqueue(event.object.key) == EnqueueResult::Overflow {
                            overflow.notify_waiters();
                            break Err(RustoraError::new(
                                ErrorCode::ResourceExhausted,
                                "controller queue overflow",
                            ));
                        }
                        metrics.set_controller_queue_depth(controller.name(), queue.len());
                    }
                    Some(Err(err)) if watch_requires_relist(err.code()) => break Err(err),
                    Some(Err(err)) => break Err(err),
                    None => {
                        break Err(RustoraError::unavailable("controller watch stream ended"));
                    }
                }
            }
        }
    };
    for task in watch_tasks {
        task.abort();
        let _ = task.await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn spawn_worker(
    controller: Arc<dyn Controller>,
    store: Arc<dyn StateStore>,
    metrics: PlatformMetrics,
    keyspace: Keyspace,
    token: FencingToken,
    queue: Arc<SharedQueue>,
    retry_policy: RetryPolicy,
    leadership: watch::Receiver<LeadershipState>,
    mut cancel: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempts: HashMap<String, u32> = HashMap::new();
        loop {
            if *cancel.borrow() || *shutdown.borrow() || !leadership.borrow().is_leader {
                break;
            }
            let Some(key) = queue.pop() else {
                tokio::select! {
                    () = queue.notify.notified() => continue,
                    _ = cancel.changed() => break,
                    _ = shutdown.changed() => break,
                }
            };
            metrics.set_controller_queue_depth(controller.name(), queue.len());
            if !leadership.borrow().is_leader
                || leadership.borrow().fencing_revision != token.revision.as_u64()
            {
                break;
            }
            let fenced = FencedStore::new(Arc::clone(&store), token.clone());
            let ctx = ReconcileContext {
                store: Arc::clone(&store),
                fenced,
                keyspace: keyspace.clone(),
                metrics: metrics.clone(),
            };
            let started = Instant::now();
            match controller.reconcile(&ctx, &key).await {
                Ok(ReconcileOutcome::Ok) => {
                    attempts.remove(&key);
                    metrics.record_controller_reconcile(controller.name(), "ok", started.elapsed());
                }
                Ok(ReconcileOutcome::Requeue) => {
                    metrics.record_controller_reconcile(
                        controller.name(),
                        "requeue",
                        started.elapsed(),
                    );
                    requeue_with_backoff(
                        &queue,
                        &metrics,
                        controller.name(),
                        &retry_policy,
                        &mut attempts,
                        key,
                        "requeue",
                    )
                    .await;
                }
                Err(err) => {
                    metrics.record_controller_reconcile_error(
                        controller.name(),
                        error_class(err.code()),
                    );
                    metrics.record_controller_reconcile(
                        controller.name(),
                        "error",
                        started.elapsed(),
                    );
                    if matches!(
                        err.code(),
                        ErrorCode::Conflict
                            | ErrorCode::AlreadyExists
                            | ErrorCode::FailedPrecondition
                            | ErrorCode::Unavailable
                            | ErrorCode::Timeout
                    ) {
                        if err.code() == ErrorCode::Conflict
                            || err.code() == ErrorCode::FailedPrecondition
                        {
                            metrics.record_controller_conflict(controller.name());
                        }
                        requeue_with_backoff(
                            &queue,
                            &metrics,
                            controller.name(),
                            &retry_policy,
                            &mut attempts,
                            key,
                            error_class(err.code()),
                        )
                        .await;
                    } else {
                        tracing::warn!(
                            controller = controller.name(),
                            error = %err,
                            "controller reconcile failed; waiting for the next authoritative event"
                        );
                    }
                }
            }
        }
    })
}

async fn requeue_with_backoff(
    queue: &SharedQueue,
    metrics: &PlatformMetrics,
    controller: &str,
    policy: &RetryPolicy,
    attempts: &mut HashMap<String, u32>,
    key: String,
    reason: &str,
) {
    let attempt = attempts.entry(key.clone()).or_insert(0);
    *attempt = attempt.saturating_add(1);
    if *attempt >= policy.max_attempts {
        attempts.remove(&key);
        return;
    }
    metrics.record_controller_retry(controller, reason);
    tokio::time::sleep(backoff_delay(policy, *attempt, &key)).await;
    let _ = queue.enqueue(key);
}

fn error_class(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Conflict => "conflict",
        ErrorCode::AlreadyExists => "already_exists",
        ErrorCode::FailedPrecondition => "failed_precondition",
        ErrorCode::Unavailable => "unavailable",
        ErrorCode::Timeout => "timeout",
        ErrorCode::InvalidArgument => "invalid_argument",
        ErrorCode::NotFound => "not_found",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manager_config_defaults_are_valid() {
        let ks = Keyspace::default_rustora();
        let cfg = ManagerConfig::new(ks, "control-plane");
        assert!(cfg.is_ok());
    }
}
