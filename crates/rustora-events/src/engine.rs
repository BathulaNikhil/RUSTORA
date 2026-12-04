//! Reliable ordered event delivery engine with bounded retry/backoff and dead-lettering (`ADR-021`).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{Result, RetryPolicy, RustoraError};
use rustora_observability::PlatformMetrics;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{RwLock, mpsc};
use tokio::task::JoinHandle;

use crate::types::DomainEvent;

/// Failure classification returned by an [`EventConsumer`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConsumerError {
    /// Temporary downstream failure eligible for bounded exponential backoff retries.
    #[error("transient consumer error: {0}")]
    Transient(String),
    /// Non-retryable error routed directly to the dead-letter sink.
    #[error("permanent consumer error: {0}")]
    Permanent(String),
}

/// Asynchronous event consumer contract.
#[async_trait]
pub trait EventConsumer: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &str;
    async fn handle(&self, event: &DomainEvent) -> std::result::Result<(), ConsumerError>;
}

/// Captured record when an event cannot be delivered after retries or hits a permanent failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeadLetterRecord {
    pub consumer_name: String,
    pub event: DomainEvent,
    pub attempts: u32,
    pub error: String,
    pub failed_at: Timestamp,
}

/// Sink notified whenever a consumer permanently fails or exhausts retries on an event.
#[async_trait]
pub trait DeadLetterSink: Send + Sync + std::fmt::Debug {
    async fn record(&self, record: DeadLetterRecord);
}

/// Default dead-letter sink logging structured diagnostics via `tracing`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingDeadLetterSink;

#[async_trait]
impl DeadLetterSink for TracingDeadLetterSink {
    async fn record(&self, record: DeadLetterRecord) {
        tracing::error!(
            target: "rustora_events_dlq",
            consumer = %record.consumer_name,
            event_id = %record.event.event_id,
            correlation_id = %record.event.correlation_id,
            partition_key = %record.event.partition_key,
            attempts = record.attempts,
            error = %record.error,
            "event routed to dead-letter sink"
        );
    }
}

/// Per-consumer delivery configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerConfig {
    /// Number of ordered worker stripes (each `partition_key` hashes to one deterministic FIFO stripe).
    pub partition_stripes: usize,
    /// Bounded queue capacity per stripe to enforce backpressure.
    pub queue_capacity_per_stripe: usize,
    /// Retry and exponential backoff policy on [`ConsumerError::Transient`].
    pub retry_policy: RetryPolicy,
}

impl Default for ConsumerConfig {
    fn default() -> Self {
        Self {
            partition_stripes: 4,
            queue_capacity_per_stripe: 256,
            retry_policy: RetryPolicy::default(),
        }
    }
}

impl ConsumerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.partition_stripes == 0 || self.partition_stripes > 64 {
            return Err(RustoraError::invalid_argument("invalid consumer config")
                .with_detail("partition_stripes", "must be between 1 and 64"));
        }
        if self.queue_capacity_per_stripe == 0 {
            return Err(RustoraError::invalid_argument("invalid consumer config")
                .with_detail("queue_capacity_per_stripe", "must be at least 1"));
        }
        self.retry_policy.validate("consumer.retry_policy")?;
        Ok(())
    }
}

struct RegisteredConsumer {
    name: String,
    stripe_senders: Vec<mpsc::Sender<DomainEvent>>,
    workers: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for RegisteredConsumer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredConsumer")
            .field("name", &self.name)
            .field("stripes", &self.stripe_senders.len())
            .finish_non_exhaustive()
    }
}

/// Multi-consumer control-plane event engine with per-key ordering, retries, and dead-lettering.
#[derive(Debug, Clone)]
pub struct EventEngine {
    inner: Arc<EventEngineInner>,
}

#[derive(Debug)]
struct EventEngineInner {
    consumers: RwLock<Vec<RegisteredConsumer>>,
    dlq: Arc<dyn DeadLetterSink>,
    metrics: PlatformMetrics,
    shutting_down: AtomicBool,
}

impl EventEngine {
    pub fn new(metrics: PlatformMetrics, dlq: Arc<dyn DeadLetterSink>) -> Self {
        Self {
            inner: Arc::new(EventEngineInner {
                consumers: RwLock::new(Vec::new()),
                dlq,
                metrics,
                shutting_down: AtomicBool::new(false),
            }),
        }
    }

    pub fn with_tracing_dlq(metrics: PlatformMetrics) -> Self {
        Self::new(metrics, Arc::new(TracingDeadLetterSink))
    }

    /// Registers an independent consumer with its own ordered partition stripes and retry policy.
    pub async fn register_consumer(
        &self,
        consumer: Arc<dyn EventConsumer>,
        config: ConsumerConfig,
    ) -> Result<()> {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RustoraError::unavailable(
                "cannot register consumer while event engine is shutting down",
            ));
        }
        config.validate()?;
        let consumer_name = consumer.name().to_owned();
        if consumer_name.trim().is_empty() {
            return Err(RustoraError::invalid_argument(
                "event consumer name must not be empty",
            ));
        }

        let mut senders = Vec::with_capacity(config.partition_stripes);
        let mut workers = Vec::with_capacity(config.partition_stripes);

        for _ in 0..config.partition_stripes {
            let (tx, rx) = mpsc::channel::<DomainEvent>(config.queue_capacity_per_stripe);
            senders.push(tx);
            let consumer_clone = Arc::clone(&consumer);
            let dlq_clone = Arc::clone(&self.inner.dlq);
            let metrics_clone = self.inner.metrics.clone();
            let retry_policy = config.retry_policy.clone();

            workers.push(tokio::spawn(run_stripe_worker(
                rx,
                consumer_clone,
                dlq_clone,
                metrics_clone,
                retry_policy,
            )));
        }

        let mut guard = self.inner.consumers.write().await;
        guard.push(RegisteredConsumer {
            name: consumer_name,
            stripe_senders: senders,
            workers,
        });
        Ok(())
    }

    /// Publishes an event to all registered consumers, preserving strict FIFO order for
    /// all events sharing the same `partition_key`.
    ///
    /// Fails explicitly with [`rustora_core::ErrorCode::Unavailable`] once shutdown has
    /// started so events are never silently dropped while returning `Ok(())`.
    pub async fn publish(&self, event: DomainEvent) -> Result<()> {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RustoraError::unavailable(
                "event engine is shutting down; event was not accepted",
            ));
        }

        let senders: Vec<(String, mpsc::Sender<DomainEvent>)> = {
            let guard = self.inner.consumers.read().await;
            if self.inner.shutting_down.load(Ordering::Acquire) {
                return Err(RustoraError::unavailable(
                    "event engine is shutting down; event was not accepted",
                ));
            }
            guard
                .iter()
                .map(|c| {
                    let stripe_idx = stripe_index(&event.partition_key, c.stripe_senders.len());
                    (c.name.clone(), c.stripe_senders[stripe_idx].clone())
                })
                .collect()
        };

        self.inner
            .metrics
            .record_event_published(event.event_type.as_str());

        let mut failed_consumers: Vec<String> = Vec::new();
        for (consumer_name, sender) in senders {
            if sender.send(event.clone()).await.is_err() {
                tracing::error!(
                    consumer = %consumer_name,
                    event_id = %event.event_id,
                    "consumer channel closed unexpectedly while publishing event; routing to dead-letter sink"
                );
                self.inner
                    .metrics
                    .record_event_delivery(&consumer_name, "dead_letter");
                self.inner
                    .dlq
                    .record(DeadLetterRecord {
                        consumer_name: consumer_name.clone(),
                        event: event.clone(),
                        attempts: 0,
                        error: "consumer stripe channel closed unexpectedly".to_owned(),
                        failed_at: Timestamp::now(),
                    })
                    .await;
                failed_consumers.push(consumer_name);
            }
        }

        if !failed_consumers.is_empty() {
            return Err(RustoraError::unavailable(format!(
                "event delivery failed for closed consumer channels: {}",
                failed_consumers.join(", ")
            )));
        }

        Ok(())
    }

    /// Returns whether the event engine has initiated shutdown and is no longer accepting new events.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutting_down.load(Ordering::Acquire)
    }

    /// Marks the engine as shutting down (rejecting further publishes), closes all consumer
    /// input channels, and awaits clean draining of all previously accepted queued events.
    pub async fn shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::Release);
        let drained: Vec<RegisteredConsumer> = {
            let mut guard = self.inner.consumers.write().await;
            std::mem::take(&mut *guard)
        };

        for mut consumer in drained {
            // Drop senders first so each stripe worker exits after finishing queued items.
            consumer.stripe_senders.clear();
            for handle in consumer.workers {
                let _ = handle.await;
            }
        }
    }
}

fn stripe_index(partition_key: &str, stripe_count: usize) -> usize {
    let mut hasher = DefaultHasher::new();
    partition_key.hash(&mut hasher);
    #[allow(clippy::cast_possible_truncation)]
    let hash_usize = hasher.finish() as usize;
    hash_usize % stripe_count
}

async fn run_stripe_worker(
    mut rx: mpsc::Receiver<DomainEvent>,
    consumer: Arc<dyn EventConsumer>,
    dlq: Arc<dyn DeadLetterSink>,
    metrics: PlatformMetrics,
    retry_policy: RetryPolicy,
) {
    let consumer_name = consumer.name().to_owned();

    while let Some(event) = rx.recv().await {
        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            match consumer.handle(&event).await {
                Ok(()) => {
                    metrics.record_event_delivery(&consumer_name, "ok");
                    break;
                }
                Err(ConsumerError::Permanent(reason)) => {
                    metrics.record_event_delivery(&consumer_name, "dead_letter");
                    dlq.record(DeadLetterRecord {
                        consumer_name: consumer_name.clone(),
                        event,
                        attempts: attempt,
                        error: reason,
                        failed_at: Timestamp::now(),
                    })
                    .await;
                    break;
                }
                Err(ConsumerError::Transient(reason)) => {
                    if attempt >= retry_policy.max_attempts {
                        metrics.record_event_delivery(&consumer_name, "dead_letter");
                        dlq.record(DeadLetterRecord {
                            consumer_name: consumer_name.clone(),
                            event,
                            attempts: attempt,
                            error: reason,
                            failed_at: Timestamp::now(),
                        })
                        .await;
                        break;
                    }
                    metrics.record_event_delivery(&consumer_name, "retry");
                    let delay = retry_policy.backoff_for_retry(attempt - 1);
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use rustora_core::ResourceVersion;
    use tokio::sync::Mutex;

    use super::*;
    use crate::types::EventType;

    #[derive(Debug)]
    struct RecordingConsumer {
        name: String,
        received: Arc<Mutex<Vec<u64>>>,
        fail_first_n: AtomicU32,
        permanent_fail: bool,
    }

    #[async_trait]
    impl EventConsumer for RecordingConsumer {
        fn name(&self) -> &str {
            &self.name
        }

        async fn handle(&self, event: &DomainEvent) -> std::result::Result<(), ConsumerError> {
            if self.permanent_fail {
                return Err(ConsumerError::Permanent("unsupported schema".to_owned()));
            }
            let remaining = self.fail_first_n.load(Ordering::SeqCst);
            if remaining > 0
                && self
                    .fail_first_n
                    .compare_exchange(remaining, remaining - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Err(ConsumerError::Transient("downstream busy".to_owned()));
            }
            self.received
                .lock()
                .await
                .push(event.resource_version.as_u64());
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct CapturingDlq {
        records: Arc<Mutex<Vec<DeadLetterRecord>>>,
    }

    #[async_trait]
    impl DeadLetterSink for CapturingDlq {
        async fn record(&self, record: DeadLetterRecord) {
            self.records.lock().await.push(record);
        }
    }

    #[tokio::test]
    async fn guarantees_per_key_fifo_order_retries_transient_errors_and_dlqs_permanent_failures()
    -> Result<()> {
        let metrics = PlatformMetrics::new("event-test");
        let dlq = Arc::new(CapturingDlq::default());
        let engine = EventEngine::new(metrics, dlq.clone());

        let ordered_received = Arc::new(Mutex::new(Vec::new()));
        let reliable_consumer = Arc::new(RecordingConsumer {
            name: "ordered-reconciler".to_owned(),
            received: Arc::clone(&ordered_received),
            fail_first_n: AtomicU32::new(2), // fails twice transiently then succeeds
            permanent_fail: false,
        });

        let broken_consumer = Arc::new(RecordingConsumer {
            name: "failing-projector".to_owned(),
            received: Arc::new(Mutex::new(Vec::new())),
            fail_first_n: AtomicU32::new(0),
            permanent_fail: true,
        });

        let fast_cfg = ConsumerConfig {
            partition_stripes: 4,
            queue_capacity_per_stripe: 32,
            retry_policy: RetryPolicy {
                max_attempts: 4,
                initial_backoff_ms: 5,
                max_backoff_ms: 20,
                multiplier: 2,
            },
        };

        engine
            .register_consumer(reliable_consumer, fast_cfg.clone())
            .await?;
        engine.register_consumer(broken_consumer, fast_cfg).await?;

        for rev in 1..=10 {
            let ev = DomainEvent::resource_change(
                format!("req-{rev}"),
                "rustora-api",
                EventType::ResourceUpdated,
                "/rustora/v1/platform.rustora.io/workloads/namespaces/prod/web",
                ResourceVersion(rev),
                "platform.rustora.io",
                "workloads",
                Some("prod".to_owned()),
                "web",
            );
            engine.publish(ev).await?;
        }

        engine.shutdown().await;

        let got = ordered_received.lock().await.clone();
        assert_eq!(got, (1..=10).collect::<Vec<u64>>());

        let dlq_items = dlq.records.lock().await;
        assert_eq!(dlq_items.len(), 10);
        assert!(
            dlq_items
                .iter()
                .all(|r| r.consumer_name == "failing-projector")
        );
        assert!(dlq_items.iter().all(|r| r.attempts == 1));
        Ok(())
    }

    #[tokio::test]
    async fn publish_fails_explicitly_after_shutdown_never_silently_drops() -> Result<()> {
        let metrics = PlatformMetrics::new("event-shutdown-test");
        let engine = EventEngine::with_tracing_dlq(metrics);
        engine.shutdown().await;
        assert!(engine.is_shutting_down());

        let ev = DomainEvent::resource_change(
            "req-after-shutdown",
            "rustora-api",
            EventType::ResourceCreated,
            "/rustora/v1/platform.rustora.io/workloads/namespaces/prod/late",
            ResourceVersion(99),
            "platform.rustora.io",
            "workloads",
            Some("prod".to_owned()),
            "late",
        );
        let err = engine
            .publish(ev)
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("expected publish after shutdown to fail"))?;
        assert_eq!(err.code(), rustora_core::ErrorCode::Unavailable);
        Ok(())
    }
}
