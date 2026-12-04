# RUSTORA — Gate 2B Reliability Review

- **Review Date:** 2026-12-04
- **Scope:** Checkpoint crash durability, corruption recovery, concurrency bounding, cancellation, panic containment, daemon startup rollback, and shutdown drain ordering in Gate 2B.
- **Status:** **PASS WITH LIMITATIONS** (0 unresolved CRITICAL/HIGH reliability defects; native Linux `fsync`/signal runtime run pending)

---

## 1. Reliability & Concurrency Findings Remediated

### 1.1 Spawn/Shutdown Orphaned-Task Race (`G2B-F01` — HIGH)
- **Root Cause:** In the initial Gate 2B implementation, `BoundedTaskExecutor::spawn_bounded()` checked `shutting_down` *before* acquiring `self.tasks.lock().await`, while `shutdown()` set `shutting_down = true` and called `std::mem::take(&mut *guard)` on `self.tasks`. A task that had already obtained a semaphore permit could acquire `self.tasks` *after* `shutdown()` released it and spawn into the new `JoinSet`, remaining orphaned after `shutdown()` returned.
- **Fix:** `spawn_with_permit()` now re-checks `shutting_down` *while holding `self.tasks.lock().await`*, and `shutdown()` sets `shutting_down = true`, closes `self.permits`, and takes the `JoinSet` atomically under `self.tasks.lock().await`.
- **Verification:** `concurrent_spawn_and_shutdown_never_orphans_tasks` runs 50 concurrent spawn-vs-shutdown race iterations and asserts both `exec.in_flight() == 0` and `exec.tasks.lock().await.len() == 0` after every shutdown. **PASSED.**

### 1.2 `in_flight` Counter Leak & Silent Task Panics (`G2B-F02` — HIGH)
- **Root Cause:** `in_flight.fetch_sub(1)` ran at the tail of the spawned async block rather than in a `Drop` guard. Any task aborted via `JoinSet::abort_all()` during drain timeout or unwinding from a panic permanently leaked `in_flight`. Furthermore, `try_join_next()` and `join_next()` discarded `Err(JoinError)` without logging panics.
- **Fix:** Introduced RAII `InFlightGuard` whose `Drop` unconditionally decrements `in_flight`, and `log_join_result()` which explicitly logs `JoinError::is_panic()` at `ERROR`.
- **Verification:** `shutdown_drain_timeout_aborts_stragglers_and_resets_in_flight_to_zero` and `panicked_task_is_contained_and_releases_permit_and_in_flight` both **PASSED** with `exec.in_flight() == 0` and full permit recovery.

### 1.3 Checkpoint Crash Durability, Corruption Detection & Orphan Cleanup (`G2B-F03` — HIGH)
- **Root Cause:** Atomic writes lacked Unix parent-directory `fsync` after `fs::rename`, did not clean up orphaned `.agent-checkpoint.json.*.tmp` files from prior `SIGKILL`/power-loss crashes, and read checkpoints without a size cap.
- **Fix:** Added Unix `sync_parent_dir()`, startup `cleanup_stale_checkpoint_temps()` (removing only regular files matching the exact temp pattern, never symlinks), `MAX_CHECKPOINT_BYTES` (4 MiB) guard, nil `node_uid` check, and fail-closed `FailedPrecondition` preservation of corrupted files for forensics (never regenerating a duplicate `node_uid`).
- **Verification:** `detects_corrupted_truncated_nil_uid_and_unsupported_schema_checkpoints`, `cleans_up_orphaned_partial_tmp_files_while_preserving_committed_checkpoint`, and `verify_existing_is_read_only_and_detects_corruption` **PASSED**.

### 1.4 Readiness Metric, Shutdown Ordering & Drain Budget (`G2B-F08` — HIGH)
- **Root Cause:** `rustora_service_ready` was only updated lazily on `/readyz` requests; `/readyz` continued returning `200 OK` during shutdown drain; diagnostics and executor drained sequentially (up to `2x shutdown_drain_timeout`); second-pass review also identified that an early diagnostics server error could hang `tokio::join!` waiting for `exec_shutdown_rx`.
- **Fix:** Initial readiness is now evaluated and exported before serving; `DaemonLifecycleHealthCheck` flips `/readyz` to `503` and `rustora_service_ready` to `0` immediately on shutdown; `coordinator` listens on `tokio::select! { () = shutdown => {}, _ = diag_done_rx => {} }` and drains both diagnostics and executor concurrently under the single `shutdown_drain_timeout` budget.
- **Verification:** `worker_daemon_starts_sets_ready_metric_sanitizes_readyz_and_shuts_down_within_budget` (including a hung background task under a 1s drain budget) and `worker_daemon_rejects_non_loopback_by_default_and_handles_port_collision_cleanly` **PASSED**.

---

## 2. Deadlock & Lock-Ordering Analysis

| Lock / Primitive | Scope & Ordering | Deadlock / Starvation Verdict |
| :--- | :--- | :--- |
| `LocalStateStore::current` (`std::sync::Mutex`) | Acquired briefly in `snapshot()` and `update()`; never nested with any other lock and never held across `.await`. | **No deadlock.** Note: async callers in future gates should wrap `update()` in `spawn_blocking` to avoid blocking Tokio worker threads during disk `fsync`. |
| `BoundedTaskExecutor::permits` (`Semaphore`) -> `tasks` (`tokio::sync::Mutex`) | `spawn_bounded`/`try_spawn_bounded` acquire permit first, then lock `tasks`. `begin_shutdown`/`shutdown` NEVER acquire permits; they only lock `tasks` and close `permits`. | **Strict one-way lock order; zero lock-inversion deadlock.** Closing `permits` immediately wakes all blocked `acquire_owned().await` waiters. |
| `PlatformMetrics::registry` (`std::sync::Mutex`) | Acquired only inside `render_text()`; never nested. | **No deadlock.** |

---

## 3. Regression & Real-`etcd` Verification

All 56 Phase 1 tests (including real `etcd v3.5.17` persistence, CAS concurrency races, watch compaction + relist recovery, multi-instance leader election failover, mTLS handshake, SSE shutdown draining, and event engine ordering/DLQ) executed alongside all 19 Gate 2B tests (**75/75 PASSED, 0 failed, 0 ignored**).

---

## 4. Residual Reliability Limitations

1. **Native Linux Verification Pending:** Parent-directory `fsync` (`sync_parent_dir`) and Unix `SIGINT`/`SIGTERM` process termination behavior require execution on a native Linux kernel (`ubuntu-24.04` CI or Linux host).
2. **Blocking `update()` on Async Callers:** `LocalStateStore::update()` uses blocking `std::fs` + `sync_all()`; future async loops (Gates 2C–2F) must call it via `tokio::task::spawn_blocking`.
