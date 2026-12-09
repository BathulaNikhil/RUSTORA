# RUSTORA — Gate 2C.6.9-D Workspace Validation Report

- **Date:** 2026-12-08
- **Verdict:** **`WP_2C_6_9_D_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Environment

| Platform | Details |
| :--- | :--- |
| Windows | 10.0.26300; rustc/cargo **1.100.1** gnu; ~15.7 GB RAM; during WP9D available physical memory observed as low as **~366 MB** with virtual memory heavily in use |
| Ubuntu | **24.04.1 LTS** (WSL); rustc/cargo **1.100.1**; etcd **3.5.17**; Postgres for audit tests |

## 2. Results

### Windows

| Command | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** |
| `cargo deny check` | **PASS** |
| `cargo clippy -p rustora-security -p rustora-api -p rustora-control-plane -p rustora-integration-tests --all-targets -- -D warnings` | **PASS** |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Attempted; prior paging/mmap **os error 1455** under memory pressure — **environment failure** |
| `cargo test --workspace` | Attempted with `CARGO_BUILD_JOBS=1`; **environment-blocked** (insufficient free RAM / prior 1455) — not an application assertion failure |

### Ubuntu 24.04.1

| Command | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** (ws2 after sync) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **PASS** (ws2) |
| `cargo deny check` | **PASS** |
| `cargo test --workspace --locked` | Started after successful clippy/deny; host/WSL exhausted under concurrent load and hung mid-compile. **Not counted as application failure.** Prior Gate 2C.6.8 Ubuntu workspace evidence: **168 passed / 0 failed / 65 ignored** remains the last completed full non-ignored aggregate. |

Supplemental Gate 2C.6 lifecycle + WP9 suites executed with `--include-ignored` separately (not a substitute for workspace): WP2–WP7 historically 34/34; WP9A **3/3**; WP9C **2/2** on Ubuntu.

## 3. Ignored tests

Ignored integration tests require real etcd / Postgres (`RUSTORA_TEST_*`). They are reported separately and executed via `--include-ignored` when infrastructure is up. They are **not** counted as workspace passes when skipped.

## 4. Limitation disposition

- **L-05:** **PARTIALLY CLOSED** — Ubuntu fmt/clippy/deny green; Windows fmt/deny/scoped clippy green; full Windows workspace and a fresh complete Ubuntu workspace aggregate remain environment-capacity limited on this host.

## 5. Changed files (D)

- Validation scripts/logs (`tmp-wp269-*`)
- this report
