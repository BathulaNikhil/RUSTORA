# RUSTORA — Phase 1 Reliability Audit

- **Audit Date:** 2026-12-04
- **Auditor Role:** Independent Principal Rust Architect & Production Reliability Reviewer
- **Scope:** `etcd` persistence, CAS transactions, watch compaction recovery, leader election & split-brain prevention, event engine ordering/retries/shutdown, graceful HTTP/TLS/SSE/gRPC shutdown, concurrency, memory bounds, and observability cardinality.

---

## 1. Critical Reliability Checks Matrix

| Critical Reliability Check | Pre-Audit Result | Post-Fix Result | Evidence |
| :--- | :--- | :--- | :--- |
| `etcd` transactions preserve resource-version semantics | **PASS** (with non-idempotent retry edge case on unconditioned delete/txn) | **PASS** | Atomic `Compare::create_revision == 0` / `Compare::mod_revision == expected`; single-attempt `execute_once` for unconditioned writes (`crates/rustora-state/src/etcd.rs`). Verified by `etcd_optimistic_concurrency_race_has_exactly_one_winner` & `etcd_atomic_multi_key_transaction_commits_and_rolls_back`. |
| Watch consumers recover correctly after compaction | **PARTIAL** (error returned, no structured `compact_revision` detail, no real compaction test, idle task leak on drop) | **PASS** | Structured `compact_revision` detail + `tx.closed()` immediate cancel in `etcd.rs`. Verified against real `etcd v3.5.17` compaction via `real_etcd_watch_compaction_triggers_relist_recovery_and_dropped_watch_cancels`. |
| Leader lease loss immediately prevents further leader-only operations | **FAIL** (no local monotonic lease deadline under silent network partition) | **PASS** | Local `lease_deadline` (`sleep_until` + `timeout_at` on `keep_alive` & `ka_stream.message()`) + `LeaderElectionHandle::require_leader()`. Verified by `multi_instance_leader_election_failover_and_split_brain_prevention`. |
| SSE and gRPC connections shut down safely | **FAIL** (plain HTTP SSE connections blocked `axum::serve` shutdown indefinitely) | **PASS** | `ApiState::with_shutdown` terminates SSE streams immediately on shutdown + 10s bounded drain timeout on both plain HTTP and TLS in `server.rs`; gRPC uses `serve_with_shutdown`. Verified by `active_sse_watch_stream_shuts_down_cleanly_without_hanging`. |
| Event-engine shutdown cannot silently lose events while claiming durable delivery | **FAIL** (`publish()` returned `Ok(())` after `shutdown()` and on closed channels) | **PASS** | `shutting_down: AtomicBool` rejects post-shutdown `publish()` with `ErrorCode::Unavailable`; closed consumer channels route to `DeadLetterSink` and return `Err`. Verified by `publish_fails_explicitly_after_shutdown_never_silently_drops`. |

---

## 2. Detailed Reliability Findings

### [CRITICAL] REL-001 (AUD-001): Leader Election Split-Brain Window Under Silent Network Partition
- **Location:** `crates/rustora-state/src/election.rs` (`maintain_leadership`)
- **Failure Mode:** `maintain_leadership` awaited `keeper.keep_alive().await` and `ka_stream.message().await` with no local deadline timeout. Under a silent TCP blackhole / asymmetric partition to `etcd`, the leader task could hang inside `ka_stream.message().await` past `lease_ttl_secs` while `LeadershipState.is_leader` remained `true` and `fencing_token()` returned `Some(rev)`. Meanwhile, `etcd` would expire the lease and elect a second leader — creating a dual-leader split-brain window.
- **Remediation (Applied & Verified):**
  - Added `conservative_lease_duration(ttl_secs)` subtracting at least 500ms (or 25% of TTL for short leases) to absorb clock skew and cancellation jitter.
  - Tracked a monotonic `lease_deadline: tokio::time::Instant` refreshed only on confirmed `resp.ttl() > 0` keep-alive replies.
  - Bounded `lease_keep_alive`, `watch`, `keeper.keep_alive()`, and `ka_stream.message()` with `tokio::time::timeout_at(lease_deadline, ...)` AND added `() = tokio::time::sleep_until(lease_deadline) => return false` in `tokio::select!`.
  - Added `LeaderElectionHandle::require_leader(&self) -> Result<u64>` failing closed with `FailedPrecondition` the instant leadership drops.
  - Verified against real 3-instance `etcd v3.5.17` election with graceful abdication, external leader key deletion, and live `lease_revoke` (`multi_instance_leader_election_failover_and_split_brain_prevention` — **PASSED**).

### [HIGH] REL-002 (AUD-004): Graceful Shutdown Hang on Active Plain-HTTP SSE Watch Streams
- **Location:** `crates/rustora-api/src/server.rs` (`serve_http`), `crates/rustora-api/src/rest.rs` (`watch_resources_impl`), `apps/rustora-control-plane/src/main.rs`
- **Failure Mode:** `axum::serve(listener, app).with_graceful_shutdown(shutdown)` waits until all open HTTP responses finish before returning. Because SSE `/watch/` endpoints hold responses open indefinitely, a single connected watch client caused `rustora-control-plane` to hang forever on `Ctrl+C`/`SIGTERM`, preventing `EventEngine::shutdown()` and `LeaderElectionHandle::shutdown()` (immediate lease revocation) from executing.
- **Remediation (Applied & Verified):**
  - Added `ApiState::with_shutdown(watch::Receiver<bool>)` and updated `watch_resources_impl` to select on `shutdown_rx.changed()`, cleanly closing every SSE stream as soon as shutdown is signaled.
  - Added bounded `SHUTDOWN_DRAIN_TIMEOUT` (10s) to plain-HTTP `serve_http` matching the TLS server's bounded drain guarantee.
  - Wired `sse_shutdown_tx` into `apps/rustora-control-plane/src/main.rs` alongside `shutdown_tx`.
  - Verified by `active_sse_watch_stream_shuts_down_cleanly_without_hanging`, which holds an authenticated SSE stream open while triggering shutdown and asserts `serve_http` completes cleanly in <2s — **PASSED**.

### [HIGH] REL-003 (AUD-005): Silent Event Loss During/After `EventEngine::shutdown()` and Closed Channels
- **Location:** `crates/rustora-events/src/engine.rs` (`EventEngine::publish`, `EventEngine::shutdown`)
- **Failure Mode:** Once `shutdown()` cleared `consumers`, concurrent or late `publish()` calls iterated an empty sender list, incremented `events_published_total`, and returned `Ok(())` while silently discarding the event. Similarly, `sender.send().await.is_err()` only emitted `tracing::warn!` and still returned `Ok(())`.
- **Remediation (Applied & Verified):**
  - Added `shutting_down: AtomicBool` checked before acquiring and while holding the `consumers` read lock; post-shutdown `publish()` and `register_consumer()` fail explicitly with `ErrorCode::Unavailable` without incrementing `events_published_total`.
  - Unexpectedly closed stripe channels now emit `tracing::error!`, increment `dead_letter` metric, record a `DeadLetterRecord` in `DeadLetterSink`, and return `Err(RustoraError::unavailable(...))`.
  - Verified by `engine::tests::publish_fails_explicitly_after_shutdown_never_silently_drops` and `event_engine_guarantees_ordering_retries_dead_letter_and_consumer_isolation` — **PASSED**.

### [HIGH] REL-004 (AUD-007): Idle Watch Task/Stream Leak & Non-Idempotent Retries on Unconditioned etcd Writes
- **Location:** `crates/rustora-state/src/etcd.rs` (`EtcdStateStore::watch`, `delete`, `transact`)
- **Failure Modes:**
  1. When a consumer dropped `WatchStream` while `etcd` was quiet, the background Tokio task remained blocked indefinitely in `stream.message().await`, leaking both the Tokio task and the server-side `etcd` gRPC watch stream until an event arrived.
  2. `delete` with `ResourceVersion::UNSET` and `transact` with `conditions.is_empty()` were wrapped in `with_retry`, which could double-apply an unconditioned mutation if a network timeout occurred after server commit.
  3. Compaction cancellation returned a text message without a machine-readable `compact_revision` error detail and lacked an end-to-end real-`etcd` compaction recovery test.
- **Remediation (Applied & Verified):**
  - Added `tokio::select! { () = tx.closed() => { let _ = stream.cancel(watch_id).await; return; }, item = stream.message() => ... }` in `EtcdStateStore::watch`.
  - Added `execute_once` (single-attempt, no blind retry) for unconditioned `delete` and unconditioned `transact`, retaining retry only for idempotent reads and CAS-guarded writes.
  - Added `.with_detail("compact_revision", compact_rev.to_string())` on compaction errors.
  - Added real `etcd v3.5.17` compaction + relist-recovery integration test `real_etcd_watch_compaction_triggers_relist_recovery_and_dropped_watch_cancels` — **PASSED**.

### [HIGH] REL-005A (AUD-021): Missing Unix `SIGTERM` Graceful Shutdown Handler
- **Location:** `apps/rustora-control-plane/src/main.rs` (`await_shutdown_signal`)
- **Failure Mode:** Listening only for `tokio::signal::ctrl_c()` (`SIGINT`) meant Linux containers, Kubernetes pods, and `systemd` units sending `SIGTERM` terminated the control plane abruptly without draining HTTP/SSE/gRPC, flushing `EventEngine`, or revoking its `etcd` leader lease.
- **Remediation (Applied):** Added `await_shutdown_signal()` handling both `SIGINT` and `#[cfg(unix)] SignalKind::terminate()` (`SIGTERM`).

### [HIGH] REL-005B (AUD-022): Pre-`lease_grant` Monotonic Deadline Anchoring
- **Location:** `crates/rustora-state/src/election.rs` (`run_election_loop`, `maintain_leadership`)
- **Failure Mode:** Anchoring the initial local lease deadline after `lease_grant` + `txn` could overshoot the true etcd lease TTL under high RPC latency.
- **Remediation (Applied & Verified):** Anchored `lease_granted_at = Instant::now()` before `client.lease_grant(...)`, used the server-returned `resp.ttl()`, and aborted leadership declaration if the safety deadline had already elapsed prior to publishing `is_leader = true`.

### [HIGH] REL-005C (AUD-023): TLS Handshake Timeout & Concurrent Connection Bound
- **Location:** `crates/rustora-api/src/server.rs` (`serve_http`)
- **Failure Mode:** Unbounded TLS handshake waits (slowloris) and unbounded concurrent TLS `JoinSet` tasks risked FD/memory exhaustion under malicious or stalled peers.
- **Remediation (Applied):** Added `TLS_HANDSHAKE_TIMEOUT` (10s) around `acceptor.accept(...)` and bounded concurrency via `Semaphore` (`MAX_CONCURRENT_TLS_CONNECTIONS = 4096`).

### [MEDIUM] REL-005 (AUD-012): In-Process Event Engine Durability Boundary (`ADR-021`)
- **Location:** `crates/rustora-events/src/engine.rs`, `docs/architecture/adrs/ADR-021-event-engine-reliability-and-delivery.md`
- **Assessment:** During graceful shutdown, `EventEngine::shutdown()` now cleanly drains all accepted queued events and explicitly rejects late publishes. However, because `EventEngine` is an in-process Tokio channel engine, events buffered in memory are not durable across `SIGKILL` or node crash.
- **Phase 2 Architectural Constraint:** Every Phase 2 controller and scheduler MUST derive ground truth from authoritative `etcd` state (`list` + `watch` with compaction relist) and treat `EventEngine` purely as an in-process notification/projection bus.

---

## 3. Concurrency, Memory Bounds & Metric Cardinality Analysis

| Subsystem | Boundedness / Safety Control | Assessment |
| :--- | :--- | :--- |
| HTTP & gRPC Payloads | 2 MiB `RequestBodyLimitLayer` (REST) + `MAX_GRPC_PAYLOAD_BYTES` 2 MiB check (gRPC) | **Bounded** |
| HTTP Request Timeout | Configurable `TimeoutLayer` (default 30s -> `504 Gateway Timeout`) | **Bounded** |
| TLS Connection Tasks | `JoinSet` reaps completed tasks on every accept iteration + 10s bounded shutdown drain | **Bounded** |
| etcd Watch Buffer & Cleanup | 256-item bounded `mpsc::channel` + immediate `tx.closed()` watch cancellation | **Bounded** |
| Event Engine Queues | Bounded `queue_capacity_per_stripe` per partition stripe (1–64 stripes validated) | **Bounded** |
| Prometheus Metric Cardinality | Static route templates (`/api/v1alpha1/namespaces/:ns/resources/:res/:name`, `/fallback`), static `etcd` op names, static `authz` outcomes, static event types | **Bounded (Zero label explosion risk)** |
| Panic & Unsafe Hygiene | `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"` | **Enforced at compile time** |
