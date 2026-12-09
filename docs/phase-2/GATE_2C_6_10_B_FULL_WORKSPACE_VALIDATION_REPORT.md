# RUSTORA — Gate 2C.6.10-B Full Workspace Validation Report

- **Date:** 2026-12-08
- **Verdict:** **`WP_2C_6_10_B_ACCEPTED_WITH_LIMITATIONS`**
- **L-05 disposition:** **PARTIALLY CLOSED** — Windows full workspace completed; Ubuntu 24.04.1 re-run blocked by hung WSL VM (no elevation to reset `WSLService`/`vmmemWSL`)

---

## 1. Environment diagnosis

### Windows 11 Pro (10.0.26300)

| Item | Observed |
| :--- | :--- |
| Physical RAM | ~15.3 GiB total; free physical during gates ~2.2–2.7 GiB |
| Page file | `C:\pagefile.sys` AllocatedBaseSize ≈ 16855 MB |
| C: free disk | Critically low at start (~0–15 MB); reclaimed via unused toolchain uninstall + temp/cargo cache cleanup → **~2.1–3.5 GiB** during gates |
| D: free disk | ~38 GiB; `CARGO_TARGET_DIR=D:\RUSTORA\target`; `TEMP/TMP=D:\RUSTORA\.tmp` |
| Toolchain | `RUSTUP_TOOLCHAIN=1.100.1-x86_64-pc-windows-gnu` (MSVC `link.exe` absent; host default overridden) |
| Linker | MinGW via windows-gnu |
| Parallelism | `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` |
| PROTOC | Vendored `protoc-bin-vendored-win32-3.3.0\bin\protoc.exe` (required after registry refresh) |
| Error 1455 | **Not reproduced** on this successful `cargo test --workspace` run after disk reclaim + serial jobs |

### Ubuntu 24.04.1 (WSL)

| Item | Observed |
| :--- | :--- |
| Distro name | Registered as **`Ubuntu`** (not `Ubuntu-24.04`); `PRETTY_NAME="Ubuntu 24.04.1 LTS"` confirmed when briefly responsive |
| Kernel | `5.15.167.4-microsoft-standard-WSL2` |
| Memory (when up) | ~7.4 GiB total / ~6.6 GiB free in guest; 2 GiB swap |
| Toolchain | User `nikhil` had **no** `rustc`/`cargo`; passwordless sudo unavailable for `/root` toolchain; rustup 1.100.1 install **hung** on “downloading 6 components” |
| Host blocker | Repeated WSL hangs (`wsl -l -v` timeout); Docker Desktop: **WSL is unresponsive** / `CommandTimedOut`; host error **“The paging file is too small for this operation to complete”** |
| Result | **Environment-blocked** — no fresh Ubuntu fmt/clippy/deny/`cargo test --workspace` in WP 2C.6.10 |
| Prior evidence retained | Gate 2C.6.8/2C.6.9 Ubuntu: fmt/clippy/deny PASS; `cargo test --workspace` **168 passed / 0 failed / 65 ignored** (not re-executed here) |
| Unblock path | Host reboot + enlarge page file / free RAM; then install rustc 1.100.1 for `nikhil` (or use provisioned Ubuntu 24.04.1 host) and re-run B3/B4 commands |

---

## 2. Windows commands (executed)

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | **0** | **PASS** |
| `cargo deny check` | **0** | **PASS** (duplicate `base64` warning only) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **0** | **PASS** |
| `cargo test --workspace` | **0** | **PASS** — **164 passed / 0 failed / 71 ignored** |

Logs: `D:\RUSTORA\.tmp\wp2610-win-gates.log`, `D:\RUSTORA\.tmp\wp2610-win-test.log`

### Test accounting (Windows)

| Metric | Value |
| :--- | ---: |
| Passed (sum of crate `test result` lines) | **164** |
| Failed | **0** |
| Ignored | **71** |
| Exit code | **0** |
| Filtered / not compiled | None observed (all workspace members ran) |
| Environment-blocked targets | None on Windows this run |

Ignored tests are **intentionally** `#[ignore]` for live etcd / PostgreSQL — see §4. They are **not** counted as passed.

---

## 3. Ubuntu commands (attempted)

| Command | Result |
| :--- | :--- |
| WSL probe / `wsl --shutdown` | **HUNG** — VM not recoverable without elevated rights |
| `cargo fmt/clippy/deny/test --workspace` | **Not executed** this WP |

L-05 cannot be marked fully CLOSED.

---

## 4. Ignored-test classification (workspace `#[ignore]` attributes)

| Class | Count (approx.) | Reason |
| :--- | ---: | :--- |
| Requires live etcd 3.5.17 | ~66 | Documented `requires live etcd` / `RUSTORA_TEST_ETCD_ENDPOINTS` |
| Requires PostgreSQL (`RUSTORA_TEST_DATABASE_URL`) | 3 | WP9A durable audit |
| Unexpectedly ignored | **0** | All ignores document infra dependency |
| Obsolete | **0** | — |
| Platform-specific ignore attrs | **0** among these | Agent linux-only paths are `cfg`, not ignore |

**+1** vs prior 65-ignore Ubuntu aggregate: `t_l03_keepalive_same_socket_revoked_denied` (etcd) added in WP 2C.6.10-A.

Infrastructure-dependent suites executed separately with `--include-ignored` when etcd up (Windows cross-regression / L-03 keep-alive).

---

## 5. L-05 disposition

| Criterion | Status |
| :--- | :--- |
| Full workspace tests complete on Windows | **YES** (exit 0) |
| Full workspace tests complete on Ubuntu 24.04.1 | **NO** — WSL hung |
| Formatting both platforms | Windows YES; Ubuntu not re-run |
| Clippy both | Windows YES; Ubuntu not re-run |
| Cargo deny both | Windows YES; Ubuntu not re-run |
| Failures / ignores classified | YES |
| Critical/High regression unresolved | **None observed** on Windows WS |

→ **L-05 PARTIALLY CLOSED** (Windows closed; Ubuntu open/blocker documented).
