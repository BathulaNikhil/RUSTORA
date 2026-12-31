# Gate 2D Test Evidence

- **Date:** 2026-12-23
- **Branch:** `main`
- **HEAD:** `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Commit / push:** not performed
- **etcd:** `http://127.0.0.1:2379`, container `rustora-etcd-g2c4`, health `true` after suites
- **Ignored tests:** not counted as passed

Windows and Ubuntu evidence are recorded separately.

## Windows

Toolchain: `rustc 1.100.1`, `cargo 1.100.1`. `PROTOC` was the vendored Windows binary.

| Command | Exit | Passed | Failed | Ignored | Not run / filtered | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `cargo fmt --all -- --check` | 0 | n/a | n/a | n/a | n/a | Formatting clean |
| `cargo clippy --workspace --all-targets --offline -- -D warnings` | 0 | n/a | n/a | n/a | n/a | Clippy clean |
| `cargo deny check` | 0 | n/a | n/a | n/a | n/a | advisories/bans/licenses/sources ok |
| `cargo test --workspace --offline -- --include-ignored --test-threads=1 --skip t_aud_persist_retrieve_idempotent_and_integrity` | 0 | 371 | 0 | 0 | 1 skipped | Persist test skipped because Windows Postgres auth differs |
| `cargo test -p rustora-integration-tests --offline --test gate2d_node_registration -- --include-ignored --test-threads=1` | 0 | 10 | 0 | 0 | 0 | Real etcd Gate 2D suite after closeout |

Windows Gate 2D tests:

- `gate2d_admin_http_revoke_marks_registered_node`
- `gate2d_concurrent_races_revocation_and_reenrollment`
- `gate2d_leader_failover_and_compaction_relist`
- `gate2d_operator_reads_revocation_and_health`
- `gate2d_register_heartbeat_lifecycle_and_security`
- `gate2d_revoked_recovery_requires_later_enrollment`
- `gate2d_statestore_unavailable_and_restart_preserve_node`
- `gate2d_worker_client_registers_without_etcd`
- `operator_node_list_requires_oidc`
- `worker_agent_crate_cannot_depend_on_etcd`

Windows regression included in the include-ignored workspace run:

| Suite | Passed | Failed | Notes |
| :--- | ---: | ---: | :--- |
| Gate 2C.5 WP2–WP7 | 36 | 0 | |
| Gate 2C.6 WP2–WP7, WP9A, WP9C | 39 | 0 | WP9A persist skipped |
| Gate 2C bootstrap + enrollment approval | 15 | 0 | |
| Phase 3 controller/API/recovery suites | 50 | 0 | |
| `etcd_persistence_and_watch` | 6 | 0 | |
| Gate 2D | 10 | 0 | |

## Ubuntu 24.04.1

Host: WSL2 Ubuntu 24.04.1. Worktree `/home/nikhil/rustora-linux-work`. Same `Cargo.lock` SHA-256 `54c52605ba5f12459f2bea8670c01c454d7167308fe17d266d42d2878efde141`. Toolchain `rustc 1.100.1` / `cargo 1.100.1`. `RUSTORA_TEST_DATABASE_URL` was set. Docker stop/start used the Windows `docker.exe` shim because WSL `docker.sock` is absent.

| Command | Exit | Passed | Failed | Ignored | Not run | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `cargo fmt --all -- --check` | 0 | n/a | n/a | n/a | n/a | Formatting clean |
| `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings` | 0 | n/a | n/a | n/a | n/a | Clippy clean |
| `cargo deny check` | 0 | n/a | n/a | n/a | n/a | advisories/bans/licenses/sources ok |
| `cargo test --workspace --offline -- --include-ignored --test-threads=1` | 0 | 376 | 0 | 0 | 0 | Includes WP9A persist 3/3 |
| `cargo test -p rustora-integration-tests --offline --test gate2d_node_registration -- --include-ignored --test-threads=1` | 0 | 10 | 0 | 0 | 0 | Same 10 tests as Windows after closeout |

Ubuntu regression:

| Suite | Passed | Failed |
| :--- | ---: | ---: |
| Gate 2C.5 WP2–WP7 | 36 | 0 |
| Gate 2C.6 WP2–WP7, WP9A, WP9C | 40 | 0 |
| Gate 2C bootstrap + enrollment approval | 15 | 0 |
| Phase 3 controller/API/recovery suites | 50 | 0 |
| `etcd_persistence_and_watch` | 6 | 0 |
| Gate 2D | 10 | 0 |

## Platform difference

Ubuntu executed 376 tests. Windows executed 371 and skipped 1 persist test. The remaining count difference is Unix-only unit tests, including CA private-key mode checks, plus the Ubuntu WP9A persist test. Ignored tests were not counted as passed.

## Real etcd coverage

Gate 2D tests used unique key prefixes against the live local etcd. Unrelated keys were not deleted. Covered: first registration, reconnect, heartbeat persistence, server heartbeat timestamp recency, NodeHealth stale/recovery, restart persistence, compaction relist, concurrent registration/heartbeat, heartbeat vs health race, revocation vs heartbeat, admin HTTP revoke tombstone, later-enrollment recovery, missing StateStore 503, operator pagination, and worker liveness loop. Shared etcd process stop/start was covered by `etcd_outage_fails_closed_and_recovers` in the Phase 3 controller suite on both platforms.
