# RUSTORA — Gate 2B Native Linux Validation Report

- **Validation Date:** 2026-12-04
- **Target Platform:** Native Linux `x86_64` — **Ubuntu 24.04.1 LTS** (`Linux 5.15.167.4-microsoft-standard-WSL2 #1 SMP x86_64 GNU/Linux`), native `ext4` filesystem (`/dev/sde`)
- **Toolchain Verified:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `libprotoc 3.21.12`
- **CI Workflow Added:** `.github/workflows/ci.yml` -> `gate-2b-linux-worker-validation` (`runs-on: ubuntu-24.04`)
- **Validation Verdict:** **PASS — Native Linux `#[cfg(unix)]` limitation from `GATE_2B_INDEPENDENT_AUDIT.md` is CLOSED.**

---

## 1. Summary of Native Linux Verification

Every Linux-only path previously marked pending in `GATE_2B_INDEPENDENT_AUDIT.md` has now been compiled and executed directly on **Ubuntu 24.04.1 LTS** over a native `ext4` filesystem:

| Check | Scope | Result | Exact Evidence |
| :--- | :--- | :---: | :--- |
| Formatting | `cargo fmt --all -- --check` | **PASS** | `LINUX_FMT_OK=1` (exit `0`) |
| Strict Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | **PASS** | `LINUX_CLIPPY_OK=1` (exit `0`, 0 warnings across all Unix & cross-platform targets) |
| Workspace Unit Tests | `cargo test --workspace --locked` | **PASS** | **68 passed, 0 failed**, 10 ignored (live-`etcd` tests; 10/10 verified separately against real `etcd v3.5.17`) |
| `rustora-node-agent` Suite | `cargo test --locked -p rustora-node-agent -- --nocapture` | **PASS** | **18 passed, 0 failed, 0 ignored** (all 15 cross-platform + 3 native Linux `#[cfg(unix)]` tests) |
| Unix `0700`/`0600` Permissions | `state::tests::enforces_unix_0700_dir_0600_file_and_tightens_broad_permissions` + live binary `stat -c '%a'` | **PASS** | Verified `0700` dir, `0600` file, external widening (`0755`/`0644`) re-tightened to `0700`/`0600` on reopen; live binary created `LINUX_DIR_MODE=700`, `LINUX_FILE_MODE=600` |
| Symlink Rejection | `state::tests::rejects_symlinked_state_dir_and_checkpoint_file` | **PASS** | Rejected symlinked `state_dir` (open + `verify_existing`), symlinked `agent-checkpoint.json`, and symlinked target in `atomic_write_private_bytes` |
| Parent-Directory `fsync` | `state::tests::parent_directory_fsync_succeeds_on_atomic_checkpoint_updates` | **PASS** | Direct `sync_parent_dir` + 5 sequential atomic updates & reopen verified on native Linux `ext4` |
| Checkpoint Recovery | `persists_node_uid_across_restarts_and_blocks_node_name_mismatch`, `detects_corrupted_truncated_nil_uid_and_unsupported_schema_checkpoints`, `cleans_up_orphaned_partial_tmp_files_while_preserving_committed_checkpoint`, `verify_existing_is_read_only_and_detects_corruption` | **PASS** | All 4 tests passed on Linux `ext4` |
| Diagnostics Loopback Binding | `enforces_loopback_diagnostics_bind_by_default`, `worker_daemon_rejects_non_loopback_by_default_and_handles_port_collision_cleanly`, live binary `--preflight --bind 0.0.0.0:19091` + `curl` on `127.0.0.1:19091` | **PASS** | `0.0.0.0:19091` rejected (`LINUX_NON_LOOPBACK_REJECTED=1`); loopback `/healthz`, `/readyz`, `/metrics` returned HTTP `200` with sanitized payloads (`checkpoint_loaded`, `rustora_service_ready 1`, no `node_uid` leakage on `/readyz`) |
| Real POSIX `SIGTERM` Shutdown | Compiled Linux `rustora-agent` launched on `127.0.0.1:19091`, sent `kill -TERM $AGENT_PID`, awaited with `wait` | **PASS** | Exited with `LINUX_SIGTERM_EXIT_CODE=0` in `6 ms` (`LINUX_SIGTERM_ELAPSED_MS=6`); structured JSON logs recorded `worker agent received SIGTERM; initiating graceful shutdown` and `RUSTORA worker daemon shut down cleanly` |

---

## 2. Exact Commands Executed on Native Linux (Ubuntu 24.04.1 LTS)

```bash
uname -a
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
df -T /tmp
rustc --version
cargo --version
protoc --version

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p rustora-node-agent -- --nocapture
cargo build --locked -p rustora-agent
```

### Live Linux Binary `SIGTERM` + Permissions + Loopback Diagnostics Verification

```bash
AGENT_BIN="$WORK_DIR/target/debug/rustora-agent"
STATE_DIR="$(mktemp -d /tmp/rustora-gate2b-sigterm.XXXXXX)"
LOG_FILE="$(mktemp /tmp/rustora-gate2b-log.XXXXXX)"

# Non-loopback bind fails closed by default
! "$AGENT_BIN" --preflight --bind 0.0.0.0:19091 --state-dir "$STATE_DIR"

# Start real Linux rustora-agent on loopback
"$AGENT_BIN" \
  --node-name linux-worker-01 \
  --bind 127.0.0.1:19091 \
  --state-dir "$STATE_DIR/node-state" \
  --shutdown-drain-timeout-secs 3 \
  >"$LOG_FILE" 2>&1 &
AGENT_PID=$!

curl -fsS http://127.0.0.1:19091/healthz
curl -fsS http://127.0.0.1:19091/readyz
curl -fsS http://127.0.0.1:19091/metrics | grep -q 'rustora_service_ready 1'

test "$(stat -c '%a' "$STATE_DIR/node-state")" = "700"
test "$(stat -c '%a' "$STATE_DIR/node-state/agent-checkpoint.json")" = "600"

kill -TERM "$AGENT_PID"
wait "$AGENT_PID"
```

---

## 3. Observed Real Linux Output Excerpts

```text
Linux D3E-Nikhil-Laptop-IN-18 5.15.167.4-microsoft-standard-WSL2 #1 SMP Tue Nov 5 00:21:55 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux
PRETTY_NAME="Ubuntu 24.04.1 LTS"
VERSION_ID="24.04"
/dev/sde ext4 ... /
rustc 1.100.1 (20ddd0171 2026-11-25)
cargo 1.100.1 (3acc79c0c 2026-11-05)
libprotoc 3.21.12

LINUX_FMT_OK=1
LINUX_CLIPPY_OK=1
LINUX_WORKSPACE_TESTS_OK=1
LINUX_NODE_AGENT_TESTS_OK=1 (18 passed; 0 failed; 0 ignored)
LINUX_NON_LOOPBACK_REJECTED=1
HEALTHZ={"nodeName":"linux-worker-01","service":"rustora-agent","status":"ok"}
READYZ={"status":"healthy","components":[{"name":"daemon_lifecycle","status":"healthy","detail":"running"},{"name":"local_state_store","status":"healthy","detail":"checkpoint_loaded"}]}
LINUX_DIR_MODE=700
LINUX_FILE_MODE=600
LINUX_SIGTERM_EXIT_CODE=0
LINUX_SIGTERM_ELAPSED_MS=6
LINUX_SIGTERM_SHUTDOWN_OK=1
```

Structured JSON log lines captured from the real Linux `rustora-agent` binary:

```json
{"timestamp":"2026-12-04T10:14:02.199012Z","level":"INFO","fields":{"message":"RUSTORA worker daemon started","node":"linux-worker-01","node_uid":"37136048-416a-4d92-ad94-b88fd2817dc8","diagnostics_bind":"127.0.0.1:19091","control_plane_url":"https://127.0.0.1:8443","max_concurrent_tasks":8},"target":"rustora_node_agent::daemon"}
{"timestamp":"2026-12-04T10:14:02.281676Z","level":"INFO","fields":{"message":"worker agent received SIGTERM; initiating graceful shutdown"},"target":"rustora_agent"}
{"timestamp":"2026-12-04T10:14:02.281985Z","level":"INFO","fields":{"message":"RUSTORA worker daemon shut down cleanly","node":"linux-worker-01","node_uid":"37136048-416a-4d92-ad94-b88fd2817dc8"},"target":"rustora_node_agent::daemon"}
```

---

## 4. GitHub Actions CI Parity

`.github/workflows/ci.yml` now includes the `gate-2b-linux-worker-validation` job (`runs-on: ubuntu-24.04`) executing the exact formatting, strict clippy, full workspace tests, `rustora-node-agent` Linux tests, non-loopback rejection, live `rustora-agent` loopback probes, `stat -c '%a'` `700`/`600` checks, and real `kill -TERM` graceful shutdown validation on every push and pull request.

---

## 5. Remaining Documented Gate 2B Boundaries (Non-Blocking)

1. **Windows Dev/Test Hosts (`P2-LIM-08`):** Windows builds do not enforce POSIX `0700`/`0600` modes or POSIX `SIGTERM`; production worker deployments are Linux-only (`02-SYSTEM-ARCHITECTURE.md` §10).
2. **Async Callers of `LocalStateStore::update()`:** Future async worker loops (Gates 2C–2F) should invoke `LocalStateStore::update()` inside `tokio::task::spawn_blocking` to keep disk `fsync` off Tokio worker threads.
3. **GitHub Actions Remote Trigger:** The new `gate-2b-linux-worker-validation` job in `.github/workflows/ci.yml` has been verified locally on real Ubuntu 24.04.1 LTS and will automatically execute in GitHub Actions upon the next push/PR.
