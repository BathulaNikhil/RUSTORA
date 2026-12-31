# WP-P3-05 — Controller Runtime Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-05
- **Verdict:** **`WP_P3_05_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete
- **Next WP:** WP-P3-06 is authorized by the 2026-12-22 master execution prompt and may start after this acceptance

---

## 1. Scope and authorization

The master execution prompt authorized WP-P3-03 through WP-P3-06 sequentially. WP-P3-04 was accepted before this package started.

WP-P3-05 introduces the `rustora-controller` crate, a leader-only in-process manager, list/watch informers, bounded queues, retry backoff, store-enforced fencing, controller metrics, and control-plane lifecycle wiring.

In scope:

- ADR-033 crate boundary
- ADR-034 list/watch recovery, leader-only execution, queues, and backoff
- Store-enforced fencing on the election key `mod_revision`
- Control-plane manager start/stop
- Real-etcd failover, restart, and compaction recovery

Out of scope: ReplicaSet business reconciliation and typed ReplicaSet APIs (WP-P3-06), CRI execution, scheduler, CNI, CSI, Secrets, worker business handlers.

## 2. Baseline branch and HEAD

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |

The working tree was already dirty before Phase 3 execution. Pre-existing WP-P3-01 through WP-P3-04 files were preserved. No reset, commit, or push was performed.

## 3. Architecture decisions applied

| Decision | Application |
| :--- | :--- |
| ADR-033 | New `crates/rustora-controller` depends on core, observability, and state. Direct `etcd-client`, `rustora-api`, adapters, and sqlx are absent from the crate manifest. Agent crates remain free of `rustora-state` and `rustora-controller`. |
| ADR-034 | Informers list with a pinned first-page revision, then watch `snapshot+1`. Compaction, disconnect, overflow, and periodic resync relist. Controllers persist only through `StateStore`. |
| ADR-019 | Leadership comes from the existing etcd lease election. `LeadershipState.fencing_revision` is the acquire transaction revision of the election key. |
| ADR-007 | etcd remains the source of truth. PostgreSQL is unused by controllers. |
| ADR-021 | Event Engine is not used as a durable reconcile queue. |
| Master fencing rule | A process `is_leader` check is insufficient. Every controller mutation goes through `FencedStore`, which requires `ModRevisionEquals` on the election key plus object CAS. |

## 4. Implementation summary

`ControllerManager` runs only while `is_leader && fencing_revision > 0`. Each registered controller gets one informer and one worker. The informer lists every watched prefix, enqueues snapshot keys, and watches from that same snapshot revision plus one. A previous gap that listed twice without enqueueing the second snapshot was removed so a write between lists cannot be missed until resync.

Writes use `FencedStore`:

- election key `ModRevisionEquals(fencing_revision)`
- object `MustNotExist` or `ExpectedVersion`
- `Put` / `Delete` inside one `StateStore::transact`

A stale fencing token cannot commit after leadership moves, because the election key revision no longer matches.

The production control plane starts an empty manager. `RuntimeProbeController` exists only in tests so production etcd is not polluted with probe keys. ReplicaSet registration belongs to WP-P3-06.

On process shutdown the control plane stops the controller manager before event and election shutdown.

## 5. Exact changed files

WP-P3-05 files:

- `crates/rustora-controller/Cargo.toml` (new)
- `crates/rustora-controller/src/lib.rs` (new)
- `crates/rustora-controller/src/backoff.rs` (new)
- `crates/rustora-controller/src/controller.rs` (new)
- `crates/rustora-controller/src/fence.rs` (new)
- `crates/rustora-controller/src/informer.rs` (new)
- `crates/rustora-controller/src/manager.rs` (new)
- `crates/rustora-controller/src/probe.rs` (new)
- `crates/rustora-controller/src/queue.rs` (new)
- `Cargo.toml`
- `Cargo.lock`
- `apps/rustora-control-plane/Cargo.toml`
- `apps/rustora-control-plane/src/main.rs`
- `crates/rustora-observability/src/metrics.rs`
- `crates/rustora-state/src/keyspace.rs`
- `tests/Cargo.toml`
- `tests/tests/foundation_contracts.rs`
- `tests/tests/phase3_controller_runtime.rs` (new)
- `docs/architecture/adrs/ADR-013-rust-workspace-and-crate-boundaries.md`
- `docs/architecture/adrs/ADR-033-controller-crate-boundary.md`
- `docs/architecture/adrs/ADR-034-controller-reconciliation-runtime.md`
- `docs/phase-3/WP_P3_05_CONTROLLER_RUNTIME_REPORT.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`
- `docs/phase-3/PHASE3_SCOPE_AND_BOUNDARIES.md`

Pre-existing dirty-tree files from earlier packages were left in place.

## 6. Tests added

Unit tests:

- `backoff::tests::backoff_is_bounded_and_increases`
- `queue::tests::coalesces_duplicates_and_bounds_capacity`
- `manager::tests::manager_config_defaults_are_valid`
- `metrics::tests::renders_all_phase1_metric_families` asserts controller metric names
- `foundation_contracts` asserts workspace membership and agent/controller crate boundaries

Real-etcd ignored tests in `tests/tests/phase3_controller_runtime.rs`:

- `leader_only_fenced_reconcile_failover_restart_and_compaction`
- `follower_does_not_write_probe_acks`

The leader test covers two competing managers, store fencing revision match, stale token rejection, failover, manager restart relist, and compaction relist.

## 7. Windows validation evidence

Environment: Windows MSVC, `rustc 1.100.1 (20ddd0171 2026-11-25)`. etcd 3.5.17 on `http://127.0.0.1:2379`.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace` | 0 | 213 passed / 0 failed / 75 ignored |

Ignored tests were not counted as passes.

`cargo tree -p rustora-controller --depth 1` lists `async-trait`, `futures-util`, `rustora-core`, `rustora-observability`, `rustora-state`, `tokio`, and `tracing`. `etcd-client` appears only transitively through `rustora-state`. `cargo tree -p rustora-agent -i rustora-state`, `-i rustora-controller`, and `-i etcd-client` reported that those packages are not in the agent graph.

Include-ignored real-etcd suites:

| Suite | Passed | Failed | Ignored | Exit |
| :--- | :---: | :---: | :---: | :---: |
| phase3_controller_runtime | 2 | 0 | 0 | 0 |
| phase3_typed_workload_api | 6 | 0 | 0 | 0 |
| control_plane_api_security_events | 8 | 0 | 0 | 0 |
| etcd_persistence_and_watch | 6 | 0 | 0 | 0 |
| leader_election_multi_instance | 1 | 0 | 0 | 0 |
| Gate 2C.5/2C.6 security suites | 73 | 0 | 0 | 0 |

During development, a combined include-ignored run timed out waiting for a probe acknowledgement because the informer listed twice and watched from the second snapshot without enqueueing it. After the single-snapshot watch fix, five sequential `phase3_controller_runtime` runs passed, and the recorded Windows include-ignored suite passed 2/0/0.

## 8. Ubuntu validation evidence

Environment: Ubuntu 24.04.1 WSL, worktree `/home/nikhil/rustora-linux-work`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, etcd 3.5.17 reachable at `http://127.0.0.1:2379`.

Ubuntu initially failed to start with `Wsl/Service/CreateInstance/HCS_E_CONNECTION_TIMEOUT`. After `wsl --shutdown`, Ubuntu 24.04.1 started and the gates were executed. That recovery is infrastructure, not a product claim.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace` | 0 | 217 passed / 0 failed / 75 ignored |

Include-ignored suites with `umask 077`:

| Suite | Passed | Failed | Ignored | Exit |
| :--- | :---: | :---: | :---: | :---: |
| phase3_controller_runtime | 2 | 0 | 0 | 0 |
| phase3_typed_workload_api | 6 | 0 | 0 | 0 |
| control_plane_api_security_events | 8 | 0 | 0 | 0 |
| etcd_persistence_and_watch | 6 | 0 | 0 | 0 |
| leader_election_multi_instance | 1 | 0 | 0 | 0 |
| Gate 2C.5/2C.6 security suites | 73 | 0 | 0 | 0 |

Ignored tests were executed with `--include-ignored` and are counted here as executed evidence, not as workspace-gate passes.

## 9. Security review

Controllers persist through `StateStore` and do not open etcd clients of their own. Worker agents still have no `rustora-state` or `rustora-controller` dependency. Followers do not start reconcile sessions. Stale leaders fail at the store fence. Controller metric labels are controller name, outcome, and error class; they do not carry secret values. Production currently registers no business controller, so this package does not add a new public API surface.

In-process controllers bypass HTTP RBAC, which ADR-033 already records as trust boundary 8. Compensating controls in this package are leader-only sessions, store fencing, CAS, and tests.

## 10. Failure and recovery behavior

- Leadership loss cancels the leader session and aborts informer/worker tasks.
- A stale fencing token is rejected by etcd compare and does not create the target key.
- Watch compaction, stream end, queue overflow, and the 30s resync interval force a full relist.
- Duplicate events coalesce in the bounded queue.
- Conflict, already-exists, failed-precondition, unavailable, and timeout errors requeue with bounded exponential backoff.
- Other reconcile errors are isolated; they do not stop the manager.
- Manager restart rebuilds from etcd list+watch.

## 11. Known limitations

- Production manager registers zero business controllers until WP-P3-06.
- `RuntimeProbeController` is test-only.
- ReplicaSet typed APIs remain HTTP 501.
- Worker business handlers remain HTTP 501 after authz.
- One worker runs per controller; there is no worker pool.
- `ReconcileContext` still exposes the unfenced store for reads. Mutations must use `FencedStore`.
- `FencedStore` maps all store `Conflict` results, including object CAS conflicts, to `FailedPrecondition`.
- P3-REC-05 etcd-outage fail-closed behavior is inherited from `StateStore` and is not re-proven by a dedicated controller outage test in this package.
- ReplicaSet child double-create protection is not claimed until WP-P3-06.
- Live container execution is not claimed.
- Gate 2C.6 status is unchanged.

## 12. Acceptance matrix evidence

| Criterion | Evidence | Result |
| :--- | :--- | :--- |
| Runtime starts and stops | Control-plane wiring; manager shutdown on process stop; tests start/stop managers | PASS |
| Leader-only execution | Follower manager writes no probe ack; two instances elect one leader | PASS |
| Store-enforced fencing | Stale `FencedStore` token rejected; election key revision matches fencing revision | PASS |
| Watch/relist recovery | Restart and compaction tests recreate probe acks from etcd | PASS |
| Bounded retry and queue | Queue capacity and coalescing unit tests; runtime requeue with backoff | PASS |
| Real-etcd fencing/failover/restart | Windows and Ubuntu `phase3_controller_runtime` 2/0/0 | PASS |
| Observability | Controller metric families registered and asserted | PASS |
| Crate boundary | Manifest and `cargo tree` / foundation contract tests | PASS |

## 13. Final verdict

**`WP_P3_05_ACCEPTED_WITH_EVIDENCE`**

Windows and Ubuntu four gates passed. Real-etcd controller failover, fencing, restart, and compaction suites passed on both platforms. Gate 2C.5/2C.6 regression suites remained green. ReplicaSet reconciliation is the next authorized package and is not claimed here.
