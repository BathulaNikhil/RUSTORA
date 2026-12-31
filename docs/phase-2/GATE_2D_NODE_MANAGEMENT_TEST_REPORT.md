# Gate 2D Node Management Test Report

- **Date:** 2026-12-28
- **Branch:** `main`
- **HEAD:** `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` (Gate 2D source is uncommitted in the working tree)
- **Commit / push:** not performed
- **Control-plane binary, etcd, containerd, frontend builds:** not started or run
- **Ignored tests:** not counted as passed

## Environment

| Probe | Result |
| :--- | :--- |
| Windows toolchain | `rustc 1.100.1`, `cargo 1.100.1` |
| Ubuntu 24.04.1 (WSL2) | Available; `rustc 1.100.1`, `cargo 1.100.1` |
| `Cargo.lock` SHA-256 | `0298853ed3e4eb4d1e13017996b9f519a7bf8b617e078e1d465299ba9abcfe21` on both |
| etcd `127.0.0.1:2379` | Unreachable. Starting it was outside the assignment's constraints. |

The Ubuntu worktree `/home/nikhil/rustora-linux-work` is a copy. A checksum comparison showed that its source differed from Windows only in the files changed in this pass, which were then synced and byte-compared.

## Executed on 2026-12-28

Both platforms ran the same commands. After the final edit, to worker `daemon.rs`, both re-ran fmt, workspace clippy, the `rustora-node-agent` tests, and the two Gate 2D test files. The other rows precede that edit.

| Command | Windows | Ubuntu |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --all-features --offline --no-run` | exit 0 | exit 0 |
| `cargo deny --offline check` | exit 0 | exit 0 |
| `rustora-core` unit tests | 71 passed | 71 passed |
| `rustora-api` unit tests | 31 passed | 31 passed |
| `rustora-controller` unit tests | 3 passed | 3 passed |
| `rustora-node-agent` unit tests | 22 passed | 25 passed |
| `rustora-security` unit tests | 60 passed | 61 passed |
| `rustora-state` unit tests | 6 passed | 6 passed |
| `foundation_contracts` | 8 passed | 8 passed |
| `gate2d_node_registration` (default run) | 3 passed, 8 ignored | 3 passed, 8 ignored |
| `gate2d_worker_reconnect` | 7 passed | 7 passed |
| `cargo tree -p rustora-agent` | no `rustora-state`, `etcd-client`, `sqlx`, `postgres` | same |

No manifest or lockfile changed in this pass.

## Tests added in this pass

`tests/tests/gate2d_node_registration.rs`

- `operator_node_list_validates_pagination_after_authorization`: 401 without a token, 403 without permission, 400 for an empty token, an overlong token, and `limit=0`, and 503 for a valid request with no StateStore attached.

`tests/tests/gate2d_worker_reconnect.rs` uses the production mTLS client and liveness loop against a scripted in-process HTTPS server:

- `registration_recovers_after_outage_longer_than_one_retry_burst`
- `registration_retries_after_concurrent_update_conflict`
- `permanent_registration_rejections_stop_without_retry` (400, 401, 403, revoked 409)
- `rejected_or_revoked_heartbeat_stops_the_loop` (401, 403, revoked 409)
- `heartbeat_survives_outage_and_reregisters_when_node_is_missing`
- `shutdown_interrupts_a_long_heartbeat_wait` (300 s interval)
- `shutdown_interrupts_an_in_flight_heartbeat`

The scripted server stands in for the control plane. These tests are evidence of worker behavior only, and provide no evidence of etcd persistence or server-side authorization. They were written alongside the fixes and were not run against the earlier worker code.

Known gaps: the outage is simulated with 503 responses, the 409 bodies are typed into the test, the wait between retry bursts is not timed, and shutdown during backoff or an in-flight registration is not tested. The reviewer traced the real server's 409 messages in source and confirmed they match what the client looks for.

## Not executed on 2026-12-28

| Suite | Status | Reason |
| :--- | :--- | :--- |
| Eight ignored Gate 2D live-etcd tests | NOT_RUN | etcd unreachable |
| Gate 2C.5 / Gate 2C.6 suites | NOT_RUN | Suites as a whole need etcd; no subset was run |
| Phase 3 controller/API suites | NOT_RUN | etcd unreachable |
| Full `cargo test --workspace` execution | NOT_RUN | Includes the suites above; compiled only |
| Real containerd / CRI | NOT_RUN | Outside Gate 2D |

Ignored Gate 2D tests:

- `gate2d_admin_http_revoke_marks_registered_node`
- `gate2d_concurrent_races_revocation_and_reenrollment`
- `gate2d_leader_failover_and_compaction_relist`
- `gate2d_operator_reads_revocation_and_health`
- `gate2d_register_heartbeat_lifecycle_and_security`
- `gate2d_revoked_recovery_requires_later_enrollment`
- `gate2d_statestore_unavailable_and_restart_preserve_node`
- `gate2d_worker_client_registers_without_etcd`

## Prior live-etcd evidence (2026-12-23)

`GATE_2D_TEST_EVIDENCE.md` records runs with ignored tests included: Windows 371 passed / 1 skipped, Ubuntu 376 passed, Gate 2D 10/10 on both, and the Gate 2C.5, Gate 2C.6 and Phase 3 suites passing on both.

File modification times show what changed after that evidence was recorded:

- **Still applicable:** Node domain, `node_store.rs`, worker routes, `NodeHealthController`, state, security, and control-plane wiring are unchanged.
- **Changed today:** `node_routes.rs` (list validation), and the worker's `client.rs`, `heartbeat.rs` and `daemon.rs`. The live tests `gate2d_worker_client_registers_without_etcd` and `gate2d_operator_reads_revocation_and_health` have not been run against the new code.
- **Changed by earlier Gate 2E work on 2026-12-23:** `rustora-adapters`, worker `daemon.rs`, `config.rs`, `lib.rs`, `runtime.rs`, observability `metrics.rs`, and `Cargo.lock` (`54c52605...` at the time of the evidence).

## Command to close the gap

With etcd running on `127.0.0.1:2379`:

```
cargo test --workspace --offline -- --include-ignored --test-threads=1
```

On Windows, add `--skip t_aud_persist_retrieve_idempotent_and_integrity` unless `RUSTORA_TEST_DATABASE_URL` is configured.
