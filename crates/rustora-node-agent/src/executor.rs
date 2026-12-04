//! Bounded asynchronous task executor preventing unbounded task spawning (`ADR-022`).

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustora_core::{ErrorCode, Result, RustoraError};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::task::{JoinError, JoinSet};

/// RAII guard guaranteeing `in_flight` is decremented on normal return, error, timeout,
/// cancellation/abort, AND task panic.
struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl InFlightGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn log_join_result(res: std::result::Result<(), JoinError>) {
    if let Err(join_err) = res {
        if join_err.is_panic() {
            tracing::error!(
                error = %join_err,
                "bounded worker task panicked; contained by JoinSet supervisor"
            );
        } else if join_err.is_cancelled() {
            tracing::debug!("bounded worker task was canceled during shutdown drain");
        }
    }
}

/// Bounded concurrent task supervisor with explicit concurrency cap, per-task timeout,
/// race-free shutdown gating, and deterministic graceful shutdown draining.
#[derive(Debug, Clone)]
pub struct BoundedTaskExecutor {
    max_concurrency: usize,
    permits: Arc<Semaphore>,
    in_flight: Arc<AtomicUsize>,
    shutting_down: Arc<AtomicBool>,
    tasks: Arc<Mutex<JoinSet<()>>>,
}

impl BoundedTaskExecutor {
    pub fn new(max_concurrency: usize) -> Result<Self> {
        if max_concurrency == 0 || max_concurrency > 64 {
            return Err(RustoraError::invalid_argument(
                "invalid bounded task executor concurrency",
            )
            .with_detail("max_concurrency", "must be between 1 and 64"));
        }
        Ok(Self {
            max_concurrency,
            permits: Arc::new(Semaphore::new(max_concurrency)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            shutting_down: Arc::new(AtomicBool::new(false)),
            tasks: Arc::new(Mutex::new(JoinSet::new())),
        })
    }

    pub const fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Submits a task bounded by the concurrency semaphore and a hard per-task timeout.
    /// Waits asynchronously for a concurrency slot if saturated; rejects immediately once
    /// shutdown begins.
    pub async fn spawn_bounded<F>(
        &self,
        task_name: &'static str,
        timeout: Duration,
        fut: F,
    ) -> Result<()>
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        if timeout.is_zero() {
            return Err(RustoraError::invalid_argument(
                "bounded worker task timeout must be non-zero",
            )
            .with_detail("timeout", "must be > 0"));
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(RustoraError::unavailable(format!(
                "worker executor is shutting down; task '{task_name}' rejected"
            )));
        }

        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| RustoraError::unavailable("worker executor permit semaphore closed"))?;

        self.spawn_with_permit(permit, task_name, timeout, fut)
            .await
    }

    /// Non-blocking submission that returns `ResourceExhausted` immediately if all
    /// `max_concurrency` slots are occupied.
    pub async fn try_spawn_bounded<F>(
        &self,
        task_name: &'static str,
        timeout: Duration,
        fut: F,
    ) -> Result<()>
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        if timeout.is_zero() {
            return Err(RustoraError::invalid_argument(
                "bounded worker task timeout must be non-zero",
            )
            .with_detail("timeout", "must be > 0"));
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(RustoraError::unavailable(format!(
                "worker executor is shutting down; task '{task_name}' rejected"
            )));
        }

        let permit = match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => {
                return Err(RustoraError::new(
                    ErrorCode::ResourceExhausted,
                    format!(
                        "worker executor saturated ({} concurrent tasks); task '{task_name}' rejected",
                        self.max_concurrency
                    ),
                ));
            }
            Err(TryAcquireError::Closed) => {
                return Err(RustoraError::unavailable(
                    "worker executor permit semaphore closed",
                ));
            }
        };

        self.spawn_with_permit(permit, task_name, timeout, fut)
            .await
    }

    async fn spawn_with_permit<F>(
        &self,
        permit: OwnedSemaphorePermit,
        task_name: &'static str,
        timeout: Duration,
        fut: F,
    ) -> Result<()>
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        // Lock `tasks` BEFORE re-checking `shutting_down` so `shutdown()` cannot take the
        // `JoinSet` concurrently and leave a freshly spawned task orphaned.
        let mut set = self.tasks.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            drop(set);
            drop(permit);
            return Err(RustoraError::unavailable(format!(
                "worker executor is shutting down; task '{task_name}' rejected"
            )));
        }

        // Reap finished task handles and surface any panics so JoinSet metadata stays bounded.
        while let Some(res) = set.try_join_next() {
            log_join_result(res);
        }

        let guard = InFlightGuard::acquire(Arc::clone(&self.in_flight));
        set.spawn(async move {
            let _permit = permit;
            let _in_flight_guard = guard;
            match tokio::time::timeout(timeout, fut).await {
                Ok(Ok(())) => {
                    tracing::debug!(task = task_name, "bounded worker task completed");
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        task = task_name,
                        error_code = ?err.code(),
                        error = %err,
                        "bounded worker task returned error"
                    );
                }
                Err(_) => {
                    tracing::error!(
                        task = task_name,
                        timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                        error_code = ?ErrorCode::Timeout,
                        "bounded worker task exceeded execution timeout and was canceled"
                    );
                }
            }
        });
        drop(set);

        Ok(())
    }

    /// Marks the executor as shutting down and closes the permit semaphore so no new tasks
    /// can be admitted while the rest of the daemon begins draining.
    pub async fn begin_shutdown(&self) {
        let _guard = self.tasks.lock().await;
        self.shutting_down.store(true, Ordering::Release);
        self.permits.close();
    }

    /// Stops accepting new tasks and drains all in-flight tasks up to `drain_timeout`,
    /// aborting and reaping any stragglers after the grace window expires.
    pub async fn shutdown(&self, drain_timeout: Duration) {
        let mut drained = {
            let mut guard = self.tasks.lock().await;
            // Synchronized under `self.tasks` lock with `spawn_with_permit` so zero tasks can
            // ever be inserted into `self.tasks` after `std::mem::take`.
            self.shutting_down.store(true, Ordering::Release);
            self.permits.close();
            std::mem::take(&mut *guard)
        };

        let res = tokio::time::timeout(drain_timeout, async {
            while let Some(join_res) = drained.join_next().await {
                log_join_result(join_res);
            }
        })
        .await;

        if res.is_err() {
            tracing::warn!(
                timeout_secs = drain_timeout.as_secs(),
                "worker executor drain timeout elapsed; aborting remaining tasks"
            );
            drained.abort_all();
            while let Some(join_res) = drained.join_next().await {
                log_join_result(join_res);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[tokio::test]
    async fn enforces_max_concurrency_and_rejects_after_shutdown() -> Result<()> {
        let exec = BoundedTaskExecutor::new(2)?;
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        for _ in 0..6 {
            let active_c = Arc::clone(&active);
            let max_c = Arc::clone(&max_seen);
            exec.spawn_bounded("test-op", Duration::from_secs(2), async move {
                let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                max_c.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                active_c.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            })
            .await?;
        }

        exec.shutdown(Duration::from_secs(2)).await;
        assert!(max_seen.load(Ordering::SeqCst) <= 2);
        assert_eq!(exec.in_flight(), 0);
        assert!(exec.is_shutting_down());

        let rejected = exec
            .spawn_bounded("late-op", Duration::from_secs(1), async { Ok(()) })
            .await;
        assert!(rejected.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn try_spawn_rejects_saturation_and_timeout_cleans_in_flight() -> Result<()> {
        let exec = BoundedTaskExecutor::new(1)?;

        // Reject zero timeout.
        assert!(
            exec.spawn_bounded("zero-timeout", Duration::ZERO, async { Ok(()) })
                .await
                .is_err()
        );

        // Occupy the single permit with a task that hits its own 40ms timeout.
        exec.try_spawn_bounded("slow-op", Duration::from_millis(40), async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(())
        })
        .await?;

        // Immediate second try_spawn MUST fail with ResourceExhausted.
        let sat_err = exec
            .try_spawn_bounded("overflow-op", Duration::from_secs(1), async { Ok(()) })
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("expected saturation error"))?;
        assert_eq!(sat_err.code(), ErrorCode::ResourceExhausted);

        // After the 40ms timeout fires, in_flight must return cleanly to 0 and permit is freed.
        exec.shutdown(Duration::from_secs(1)).await;
        assert_eq!(exec.in_flight(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_drain_timeout_aborts_stragglers_and_resets_in_flight_to_zero() -> Result<()> {
        let exec = BoundedTaskExecutor::new(2)?;
        for _ in 0..2 {
            exec.spawn_bounded("hung-op", Duration::from_secs(60), async move {
                std::future::pending::<()>().await;
                Ok(())
            })
            .await?;
        }
        assert_eq!(exec.in_flight(), 2);

        let started = tokio::time::Instant::now();
        exec.shutdown(Duration::from_millis(60)).await;
        assert!(started.elapsed() < Duration::from_millis(500));
        // InFlightGuard MUST decrement even when tasks are aborted by JoinSet::abort_all().
        assert_eq!(exec.in_flight(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_spawn_and_shutdown_never_orphans_tasks() -> Result<()> {
        for _ in 0..50 {
            let exec = BoundedTaskExecutor::new(4)?;
            let exec_spawner = exec.clone();
            let spawner = tokio::spawn(async move {
                for _ in 0..16 {
                    let _ = exec_spawner
                        .spawn_bounded("race-op", Duration::from_secs(5), async {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            Ok(())
                        })
                        .await;
                }
            });

            tokio::task::yield_now().await;
            exec.shutdown(Duration::from_secs(1)).await;
            let _ = spawner.await;

            // After shutdown returns, ZERO tasks may remain running or un-reaped.
            assert_eq!(exec.in_flight(), 0);
            let remaining = exec.tasks.lock().await.len();
            assert_eq!(remaining, 0);
        }
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::panic)]
    async fn panicked_task_is_contained_and_releases_permit_and_in_flight() -> Result<()> {
        let exec = BoundedTaskExecutor::new(1)?;
        exec.spawn_bounded("panicking-task", Duration::from_secs(2), async {
            panic!("simulated third-party panic");
        })
        .await?;

        // Subsequent task MUST still acquire the single permit once the panicked task unwinds.
        exec.spawn_bounded("healthy-followup", Duration::from_secs(2), async { Ok(()) })
            .await?;

        exec.shutdown(Duration::from_secs(1)).await;
        assert_eq!(exec.in_flight(), 0);
        Ok(())
    }
}
