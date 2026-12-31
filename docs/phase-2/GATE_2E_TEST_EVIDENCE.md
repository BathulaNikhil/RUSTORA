# Gate 2E Test Evidence

- **Date:** 2026-12-23
- **Branch:** `main`
- **HEAD:** `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Commit / push:** not performed
- **Ignored tests:** not counted as passed

## Real CRI environment claimed earlier in this Gate 2E session

These values were recorded after isolated Linux CRI runs earlier on 2026-12-23, before the host disk-full event. Raw terminal logs for those runs are no longer present in the current terminals folder, so this closeout treats them as session claims that still require a successful re-run.

| Item | Claimed value |
|---|---|
| OS | Ubuntu 24.04.1 LTS WSL2 x86_64 |
| Runtime | containerd `v1.7.24` |
| CRI API | `v1` |
| Socket | `/run/rustora-g2e/containerd.sock` |
| Test image | `docker.io/library/busybox:1.36.1` |
| Digest | `sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` |
| Image ID | `sha256:b116e155074440ffd9e449559433feb4cd2341eb3554b1da1c638c976e56451d` |

Claimed earlier real-CRI outcomes: Version/Status/readiness, list/pull/inspect/remove of the dedicated test image, missing socket, permission denied, timeout, concurrent pulls, in-flight shutdown cancellation, and isolated containerd restart/reconnect.

Mock CRI tests are contract evidence only.

## Closeout revalidation on 2026-12-23

During closeout, `C:` reached 0 bytes free. After regenerable npm/pip caches were cleared, the WSL2 VM remained frozen (`vmmemWSL` could not be stopped without elevation). Ubuntu and Kali commands timed out. Docker Desktop Linux engine could not start. `http://127.0.0.1:2379/health` was unreachable.

| Command | Result |
|---|---|
| Windows `cargo fmt --all -- --check` | exit 0 |
| Windows `cargo clippy --workspace --all-targets --offline -- -D warnings` | exit 0 |
| Windows `cargo deny check` | exit 0; advisories/bans/licenses/sources ok |
| Windows `cargo test -p rustora-adapters --offline` | 9 unit + 4 contract passed; Unix mock suite compiled 0 tests |
| Windows `cargo test -p rustora-node-agent --offline` | 22 passed |
| Windows `cargo test -p rustora-observability --offline` | 3 passed |
| Windows `cargo test --workspace --offline --exclude rustora-integration-tests -- --test-threads=1` | exit 0; crate totals: adapters 9+4, api 31, controller 3, core 71, events 2, node-agent 22, observability 3, security 60, state 6 |
| Windows `cargo test -p rustora-integration-tests --offline --no-run` | exit 0; `gate2e_containerd` compiled |
| Windows `gate2e_containerd --list` | 3 tests listed; Unix-only timeout and permission tests are `cfg(unix)` |
| Windows `cargo tree -p rustora-agent --offline` | no `rustora-state`, `etcd-client`, `sqlx`, `postgres`, or `rustora-api` |
| Real CRI ignored tests | BLOCKED; Ubuntu WSL cannot execute |
| Ubuntu fmt/clippy/deny/workspace/real CRI | BLOCKED |
| Gate 2D / Gate 2C.5 / Gate 2C.6 / Phase 3 etcd regression | BLOCKED; etcd unhealthy and Docker engine down |
| Full `cargo test --workspace` including integration tests | NOT RUN in this closeout because etcd is unavailable |

## Platform distinction

- Windows: compilation, fmt, clippy, deny, unit/contract tests, and worker dependency isolation were revalidated. Real containerd CRI was not run.
- Ubuntu: earlier-session unit/mock/real-CRI claims exist in this document, but closeout could not re-run them.
- Ignored tests were not counted as passed.
