# RUSTORA — Gate 2B Independent Code Audit

- **Audit Date:** 2026-12-04
- **Scope:** Gate 2B — Worker Daemon Foundation (`crates/rustora-core/src/node.rs`, `crates/rustora-node-agent/`, `apps/rustora-agent/`, `crates/rustora-observability/src/metrics.rs`, workspace manifests, and Phase 2 documentation)
- **Boundary Compliance:** Verified zero Gate 2C code (no enrollment, CA, certificate issuance, or mTLS identity added) and zero modifications to approved ADRs (`ADR-001`–`ADR-024`).
- **Final Verdict:** **`GATE_2B_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Executive Summary

An independent, line-by-line forensic review was conducted across all Gate 2B implementation files and manifests against the 12 mandatory reliability, security, and architecture checks.

- **First-pass audit findings:** **0 CRITICAL**, **8 HIGH**, **3 MEDIUM**, **1 LOW**, **1 INFORMATIONAL**.
- **Remediation:** All **8 HIGH**, **3 MEDIUM**, and **1 LOW** findings were fixed in-place, accompanied by 11 new dedicated forensic unit/lifecycle tests (bringing the workspace test suite from 64 to **75 passing tests**, including all 56 Phase 1 real-`etcd v3.5.17` regression tests).
- **Second-pass forensic review:** Re-audited every remediation, caught and eliminated an additional coordinator-shutdown edge case (early diagnostics listener exit could block `exec_drain_fut` in `tokio::join!`) and a hypothetical Unix temp-file leak on `fchmod` failure, and re-verified the entire build, clippy, supply-chain, preflight, and test suite.
- **Why `GATE_2B_ACCEPTED_WITH_LIMITATIONS` (not unconditional `GATE_2B_ACCEPTED`):**
  1. Native Linux execution of `#[cfg(unix)]` paths (`0700`/`0600` filesystem mode enforcement, parent-directory `fsync`, symlink rejection test `enforces_unix_0700_dir_0600_file_and_rejects_symlinks`, and POSIX `SIGTERM` signal handling) was verified statically at source level on this Windows host, not yet compiled and executed on a native Linux kernel (`x86_64-unknown-linux-gnu` / `ubuntu-24.04` CI).
  2. Windows dev/test hosts do not enforce NTFS ACL equivalents for POSIX `0700`/`0600` or POSIX `SIGTERM` (documented in `P2-LIM-08`).

---

## 2. Complete Findings Register (First Pass -> Remediation -> Second Pass)

| ID | Severity | File(s) | Finding | Remediation Applied | Second-Pass Status |
| :--- | :---: | :--- | :--- | :--- | :---: |
| **G2B-F01** | **HIGH** | `crates/rustora-node-agent/src/executor.rs` | Concurrent race between `spawn_bounded()` and `shutdown()` could insert a task into the freshly emptied `JoinSet` after `shutdown()` swapped it, leaving an orphaned task running after `shutdown()` returned. | Synchronized `shutting_down` state transition and `JoinSet` swap under the same `self.tasks.lock().await` mutex (`spawn_with_permit` re-checks `shutting_down` while holding `self.tasks`; `shutdown()` sets `shutting_down = true` and closes permits while holding `self.tasks`). Added 50-iteration stress test `concurrent_spawn_and_shutdown_never_orphans_tasks`. | **VERIFIED FIXED** |
| **G2B-F02** | **HIGH** | `crates/rustora-node-agent/src/executor.rs` | `in_flight` counter leaked permanently when tasks were aborted by `drained.abort_all()` or panicked, and `JoinSet` task panics (`JoinError::is_panic()`) were silently discarded. | Added RAII `InFlightGuard` (`Drop` unconditionally decrements `in_flight`) and `log_join_result()` logging task panics at `ERROR`. Added tests `shutdown_drain_timeout_aborts_stragglers_and_resets_in_flight_to_zero` and `panicked_task_is_contained_and_releases_permit_and_in_flight`. | **VERIFIED FIXED** |
| **G2B-F03** | **HIGH** | `crates/rustora-node-agent/src/state.rs` | Missing parent-directory `fsync` after atomic `fs::rename`, no symlink/non-regular-file rejection, unbounded `fs::read_to_string` read (memory exhaustion risk), nil `node_uid` accepted, and orphaned `.*.tmp` crash leftovers never cleaned up. | Added Unix `sync_parent_dir`, `symlink_metadata` rejection for state dir and checkpoint file, `MAX_CHECKPOINT_BYTES` (4 MiB) size guard, nil `node_uid` rejection, DNS validation on `open_or_init`, and `cleanup_stale_checkpoint_temps()`. Added corruption/truncation/nil-uid/oversized/tmp-cleanup tests. | **VERIFIED FIXED** (Unix `sync_parent_dir` & symlink test pending native Linux run) |
| **G2B-F04** | **HIGH** | `crates/rustora-node-agent/src/state.rs`, `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md` | TOCTOU permission window (`create_dir_all` + `set_permissions`) on Unix `state_dir`, pre-existing checkpoint permissions not tightened to `0600` on open, and Windows non-ACL behavior undocumented. | Used `DirBuilder::new().recursive(true).mode(0o700)` on Unix + explicit `0700`/`0600` enforcement on open and temp creation (with cleanup on `set_permissions` error); explicitly documented Unix vs. Windows NTFS DACL behavior in `state.rs` and `P2-LIM-08`. | **VERIFIED FIXED** (Unix mode test pending native Linux run) |
| **G2B-F05** | **HIGH** | `crates/rustora-node-agent/src/config.rs`, `daemon.rs`, `diagnostics.rs` | Non-loopback `diagnostics_bind` (e.g., `0.0.0.0:9091`) was accepted by default with only a warning; `/readyz` exposed `node_uid` and raw `err.to_string()` (leaking local filesystem paths) over unauthenticated HTTP. | Enforced loopback-only diagnostics bind by default in `AgentConfig::validate()` unless explicit `allow_non_loopback_diagnostics = true` opt-in; sanitized `/readyz` (`checkpoint_loaded` / `local state unavailable`) and `/metrics` error responses. Verified in unit, daemon HTTP, and CLI preflight tests. | **VERIFIED FIXED** |
| **G2B-F06** | **HIGH** | `crates/rustora-node-agent/src/config.rs`, `daemon.rs`, `apps/rustora-agent/src/main.rs` | `control_plane_url` validation accepted embedded credentials (`https://user:secret@host`), query strings (`?token=...`), and malformed authorities/ports, which were logged verbatim at startup and printed in `--preflight`. | Added strict HTTPS authority/port validator rejecting `@`, `?`, `#`, whitespace, control chars, invalid hosts, and invalid ports; added `sanitized_control_plane_url()` for logging/CLI output. Verified in config unit tests and CLI `--preflight`. | **VERIFIED FIXED** |
| **G2B-F07** | **HIGH** | `crates/rustora-observability/src/metrics.rs` | `PlatformMetrics::record_cri_operation(operation: &str, ...)` passed raw unvalidated strings directly into Prometheus label families, risking unbounded time-series memory growth. | Clamped `operation` to a closed allowlist of 17 canonical CRI operations via `normalize_cri_operation()`, collapsing all unknown/arbitrary strings to `"other"`. Verified with 1,000 arbitrary inputs test (`worker_metrics_enforce_bounded_cardinality_under_arbitrary_inputs`). | **VERIFIED FIXED** |
| **G2B-F08** | **HIGH** | `crates/rustora-node-agent/src/daemon.rs` | `rustora_service_ready` gauge stayed `0` until first `/readyz` hit; `/readyz` kept returning `200 OK` during shutdown drain; sequential diagnostics + executor drain could take up to `2x shutdown_drain_timeout`; second-pass also caught early diagnostics exit hanging `tokio::join!`. | Computed initial readiness at startup before serving; added `DaemonLifecycleHealthCheck` returning `503` immediately upon shutdown; coordinated concurrent diagnostics + executor drain under a single `drain_timeout` budget with `diag_done_rx` fail-safe on early diagnostics exit. Verified in `worker_daemon_starts_sets_ready_metric_sanitizes_readyz_and_shuts_down_within_budget`. | **VERIFIED FIXED** |
| **G2B-F09** | **MEDIUM** | `crates/rustora-core/src/node.rs`, `crates/rustora-node-agent/src/config.rs` | Missing collection caps and nil `node_uid` checks on `NodeRegistrationInput`, `NodeHeartbeatInput`, `NodeSystemInfo`, `ContainerSpec`, and `AgentConfig.labels` / `log_filter`. | Enforced bounded entry/length/control-char limits and rejected nil `node_uid` across all models; added validation tests. | **VERIFIED FIXED** |
| **G2B-F10** | **MEDIUM** | `apps/rustora-agent/src/main.rs` | `--preflight` did not check `--ca-cert` readability or existing checkpoint integrity; Unix `await_shutdown_signal()` exited immediately if `ctrl_c()` registration errored; missing CLI flags for timeouts/queue/non-loopback opt-in. | Added read-only `LocalStateStore::verify_existing()`, `--ca-cert` existence/regular-file verification, dedicated Unix `SIGINT`+`SIGTERM` signal stream handling, and missing CLI flags. Verified 7 positive/negative `--preflight` scenarios. | **VERIFIED FIXED** (Unix `SIGTERM` runtime test pending native Linux run) |
| **G2B-F11** | **MEDIUM** | `crates/rustora-node-agent/src/diagnostics.rs`, `Cargo.toml` | Diagnostics HTTP router lacked request body size cap, per-request timeout, and `Cache-Control: no-store` headers. | Added `tower_http::limit::RequestBodyLimitLayer(16 KiB)`, `TimeoutLayer(5s)`, and `Cache-Control: no-store`. | **VERIFIED FIXED** |
| **G2B-F12** | **LOW** | `crates/rustora-node-agent/src/executor.rs` | `spawn_bounded` accepted `Duration::ZERO` and lacked non-blocking `try_spawn_bounded` backpressure helper. | Rejected `Duration::ZERO` (`InvalidArgument`) and added `try_spawn_bounded` returning `ErrorCode::ResourceExhausted` when saturated. | **VERIFIED FIXED** |
| **G2B-F13** | **INFO** | `state.rs`, `PHASE2_KNOWN_LIMITATIONS.md` | Windows is a dev/test compilation target only; POSIX `0700`/`0600`, parent-dir `fsync`, and `SIGTERM` do not apply on Windows. | Documented transparently in code comments and `P2-LIM-08`. | **DOCUMENTED** |

---

## 3. Forensic Verification Matrix (12 Checks)

| # | Required Forensic Check | Result | Concrete Evidence |
| :-: | :--- | :---: | :--- |
| 1 | Atomic checkpoint persistence under termination & partial writes | **PASS (with Linux note)** | `write_all` -> `File::sync_all` -> `fs::rename` -> Unix `sync_parent_dir`; `cleans_up_orphaned_partial_tmp_files_while_preserving_committed_checkpoint` PASSED. |
| 2 | Checkpoint corruption detection & safe recovery | **PASS** | `detects_corrupted_truncated_nil_uid_and_unsupported_schema_checkpoints` + `verify_existing_is_read_only_and_detects_corruption` + `--preflight` corrupt checkpoint check PASSED; never silently regenerates `node_uid`. |
| 3 | Unix file permissions & Windows behavior documentation | **PASS (Linux runtime pending)** | `DirBuilderExt::mode(0o700)`, `0600` creation & open enforcement, symlink rejection implemented & reviewed; Windows inherited-DACL documented in `state.rs` & `P2-LIM-08`. Native Linux execution pending. |
| 4 | Executor concurrency limits, timeouts, cancellation & `JoinSet` cleanup | **PASS** | `enforces_max_concurrency_and_rejects_after_shutdown`, `try_spawn_rejects_saturation_and_timeout_cleans_in_flight`, `panicked_task_is_contained_and_releases_permit_and_in_flight` PASSED. |
| 5 | Bounded shutdown & task draining | **PASS** | `shutdown_drain_timeout_aborts_stragglers_and_resets_in_flight_to_zero` and `worker_daemon_starts_sets_ready_metric_sanitizes_readyz_and_shuts_down_within_budget` PASSED within single drain budget. |
| 6 | Daemon startup rollback & shutdown ordering | **PASS** | `worker_daemon_rejects_non_loopback_by_default_and_handles_port_collision_cleanly` PASSED; immediate `503`/unready on shutdown; coordinator handles early diagnostics exit cleanly. |
| 7 | Diagnostics loopback default & zero sensitive exposure | **PASS** | Non-loopback `0.0.0.0:9091` fails closed by default; `/readyz` & `/metrics` verified free of `node_uid`, filesystem paths, and internal errors; `Cache-Control: no-store`, 16 KiB body limit, 5s timeout enforced. |
| 8 | Metrics bounded cardinality under arbitrary node names & errors | **PASS** | Zero `node_name` labels on worker metrics; `normalize_cri_operation()` clamps 1,000 arbitrary strings to `"other"` (`worker_metrics_enforce_bounded_cardinality_under_arbitrary_inputs` PASSED). |
| 9 | Dependency isolation from `etcd`, PostgreSQL & event engine | **PASS** | `cargo tree -p rustora-agent` and `cargo tree -p rustora-node-agent --edges normal` confirmed zero `rustora-state`, `etcd-client`, `rustora-events`, `postgres`, `sqlx`, or `diesel` dependencies. |
| 10 | `SIGINT`/`SIGTERM` behavior & CLI `--preflight` | **PASS (Linux runtime pending)** | 7 CLI `--preflight` positive/negative checks executed & passed (including read-only check, plaintext/creds URL rejection, non-loopback rejection/opt-in, missing CA, corrupt checkpoint). Unix `SIGTERM` verified statically; native Linux signal test pending. |
| 11 | Panic handling, error propagation, resource exhaustion & secret leakage | **PASS** | Workspace `#![forbid(unsafe_code)]`, `unwrap_used/expect_used/panic = "deny"`; task panics contained & logged; URL creds/query rejected; bounded collections & checkpoint size ceiling enforced. |
| 12 | Races, deadlocks, orphaned tasks & unsafe filesystem operations | **PASS** | Spawn/shutdown race eliminated via lock-synchronized `shutting_down` + `JoinSet` swap (`concurrent_spawn_and_shutdown_never_orphans_tasks` 50x stress test PASSED); zero lock-inversion paths; symlinks rejected. |

---

## 4. Executed Commands and Exact Results

Environment: Windows 10/11 (`x86_64`), Rust `1.100.1` (`stable-x86_64-pc-windows-gnu`), vendored `protoc 3.3.0`, real `etcd v3.5.17` on `http://127.0.0.1:23791`.

1. **Formatting:**
   - Command: `cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check`
   - Result: **PASS** (exit code `0`)
2. **Clippy (all targets, warnings denied):**
   - Command: `cargo +stable-x86_64-pc-windows-gnu clippy --workspace --all-targets -- -D warnings`
   - Result: **PASS** (exit code `0`, 0 warnings)
3. **Supply-chain audit:**
   - Command: `cargo deny check`
   - Result: **PASS** (`advisories ok, bans ok, licenses ok, sources ok`)
4. **Dependency isolation:**
   - Commands: `cargo +stable-x86_64-pc-windows-gnu tree -p rustora-agent` and `cargo +stable-x86_64-pc-windows-gnu tree -p rustora-node-agent --edges normal`
   - Result: **PASS** (`DEP_ISOLATION_VERIFIED=1`; zero `rustora-state`, `etcd-client`, `rustora-events`, or PostgreSQL crates)
5. **CLI `--preflight` forensic checks (7 scenarios):**
   - Valid fresh dir (read-only verified, dir not created): **PASS** (`exit 0`)
   - Plaintext `http://127.0.0.1:8080`: **PASS** (rejected, `exit 1`)
   - Embedded credentials `https://user:secret@127.0.0.1:8443`: **PASS** (rejected, `exit 1`)
   - Non-loopback `--bind 0.0.0.0:9091` without opt-in: **PASS** (rejected, `exit 1`)
   - Non-loopback `--bind 0.0.0.0:9091 --allow-non-loopback-diagnostics`: **PASS** (`exit 0`)
   - Missing `--ca-cert`: **PASS** (rejected, `exit 1`)
   - Corrupted existing `agent-checkpoint.json`: **PASS** (rejected with `FailedPrecondition`, `exit 1`)
6. **Full Workspace + Real `etcd v3.5.17` Test Suite:**
   - Command: `RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:23791 cargo +stable-x86_64-pc-windows-gnu test --workspace -- --include-ignored`
   - Result: **PASS — 75 passed, 0 failed, 0 ignored**:
     - `rustora-api` (unit): 6 passed
     - `rustora-core` (unit): 15 passed
     - `rustora-events` (unit): 2 passed
     - `rustora-integration-tests` (`control_plane_api_security_events`): 8 passed
     - `rustora-integration-tests` (`etcd_persistence_and_watch`): 6 passed
     - `rustora-integration-tests` (`foundation_contracts`): 4 passed
     - `rustora-integration-tests` (`leader_election_multi_instance`): 1 passed
     - `rustora-node-agent` (unit + live daemon): 15 passed
     - `rustora-observability` (unit): 3 passed
     - `rustora-security` (unit): 11 passed
     - `rustora-state` (unit): 4 passed

---

## 5. Remaining Limitations & Unresolved Risks

1. **Native Linux Verification of `#[cfg(unix)]` Paths (Required before Linux deployment / Gate 2E):**
   - `enforces_unix_0700_dir_0600_file_and_rejects_symlinks`, `sync_parent_dir`, and Unix `SIGINT`/`SIGTERM` signal delivery have been code-reviewed line-by-line but have not yet executed on a native Linux kernel (`x86_64-unknown-linux-gnu`) because the local WSL2 Ubuntu image does not yet have a Rust toolchain installed. Running `cargo test -p rustora-node-agent` and a live `SIGTERM` binary test on Linux (`ubuntu-24.04` CI or WSL2 with Rust) will close this limitation.
2. **Windows Non-Production File Permission Model (`P2-LIM-08`):**
   - Windows NTFS does not use POSIX `0700`/`0600` mode bits; state files inherit parent directory DACLs. Production worker deployments remain strictly Linux-only per `02-SYSTEM-ARCHITECTURE.md` §10.
3. **Sync Disk I/O Inside `LocalStateStore::update()`:**
   - `LocalStateStore::update()` performs synchronous `fsync` + `rename` while holding a `std::sync::Mutex`. This is safe and race-free in Gate 2B, and future async callers (Gates 2C–2F) on the Tokio runtime should invoke `update()` inside `tokio::task::spawn_blocking` to avoid blocking Tokio worker threads under slow disk I/O.
4. **Scope Boundary:**
   - Gate 2B provides only the worker daemon foundation. Node enrollment, Cluster CA, mTLS identity, registration, heartbeats, CRI `containerd`, container execution, host telemetry, and multi-node fault tests remain unimplemented until Gates 2C–2H.
