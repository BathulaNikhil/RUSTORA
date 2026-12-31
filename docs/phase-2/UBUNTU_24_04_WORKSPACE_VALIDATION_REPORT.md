# RUSTORA — Ubuntu 24.04.1 Full-Workspace Validation Report

- **Date:** 2026-12-22
- **Host path:** WSL2 distro `Ubuntu` (`PRETTY_NAME="Ubuntu 24.04.1 LTS"`)
- **Source identity:** Windows tree `D:\RUSTORA` at `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`; Linux worktree `/home/nikhil/rustora-linux-work` (native ext4)
- **Verdict:** **Ubuntu full-workspace validation SUCCESSFUL**
- **Application code:** not modified
- **Ignored tests:** not executed by `cargo test --workspace` and **not** counted as passed

---

## 1. WSL recovery and environment

WSL was initially unresponsive (`wsl --shutdown` and `wsl -l -v` timed out; Docker Desktop Linux engine was down). After the hung host recovered enough for Ubuntu to answer, the distro was confirmed as Ubuntu 24.04.1 LTS.

| Item | Observed |
| :--- | :--- |
| Distro | `Ubuntu` (WSL2), not `Ubuntu-24.04` |
| OS | Ubuntu 24.04.1 LTS (Noble Numbat) |
| Kernel | `5.15.167.4-microsoft-standard-WSL2` x86_64 |
| User | `nikhil` (uid 1000) |
| Guest memory during gates | 7.4 GiB total; ~6.6–6.7 GiB available at start of clippy/test |
| Guest disk | `/` on ext4 (`/dev/sdc`); 930 GiB avail at probe |
| Windows host RAM | ~15.3 GiB total; free physical as low as ~852 MB while WSL was up |
| Windows C: / D: after run | C: ~19.5 GiB free; D: ~27.7 GiB free |

### Toolchain repair

User `nikhil` had rustup proxies but a **partial** `1.100.1-x86_64-unknown-linux-gnu` install (`rustc` missing; `cargo-fmt`/`rustfmt` were 0-byte stubs). `rustup` recovery failed with `detected conflict: 'bin/cargo-fmt'`. The incomplete toolchain directory was removed and `1.100.1` was reinstalled with `rustfmt` and `clippy`. `cargo-deny` 0.22.3 Linux musl binary was installed to match the Windows deny version.

| Tool | Version |
| :--- | :--- |
| `rustc` | 1.100.1 (20ddd0171 2026-11-25) |
| `cargo` | 1.100.1 (3acc79c0c 2026-11-05) |
| `rustfmt` | 1.11.0-stable (20ddd01716 2026-11-25) |
| `clippy` | 0.1.100 (20ddd01716 2026-11-25) |
| `cargo-deny` | 0.22.3 |
| `protoc` | libprotoc 3.21.12 (`/usr/bin/protoc`) |
| `cc` | `/usr/bin/cc` (`build-essential`) |

Repo pin `rust-toolchain.toml` channel **1.100.1** with `rustfmt` and `clippy` was honored.

### Source sync

A full `rsync` of `D:\RUSTORA` onto ext4 stalled on NTFS `dashboard/node_modules`. The cargo worktree was rebuilt from the files required for the four gates:

- `Cargo.toml`, `Cargo.lock`, `deny.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`
- `crates/`, `apps/`, `tests/`, `api/`

Identity checks:

| Check | Result |
| :--- | :--- |
| `Cargo.lock` SHA-256 Windows vs Linux | `e84fd06d2dd9cd634f5b62eba2fec657372cd6c1be23c36e9693f1d3616e5fbf` (match) |
| `Cargo.toml` SHA-256 Windows vs Linux | `ccc15180a52dae8ecb306a7e0c676beb568973c9ca1c6af2aedecbbde3f3c670` (match) |
| `*.rs` files under crates/apps/tests | **83 / 83** |

Build artifacts used `CARGO_TARGET_DIR=/home/nikhil/rustora-linux-target` on ext4. `CARGO_BUILD_JOBS=2`. `PROTOC=/usr/bin/protoc`.

---

## 2. Gate commands and results

All four commands were run from `/home/nikhil/rustora-linux-work`.

| # | Command | Exit | Result |
| :---: | :--- | :---: | :--- |
| 1 | `cargo fmt --all -- --check` | **0** | **PASS** |
| 2 | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **0** | **PASS** (`Finished dev profile` in 2m 25s) |
| 3 | `cargo deny check` | **0** | **PASS** — `advisories ok, bans ok, licenses ok, sources ok` |
| 4 | `cargo test --workspace` | **0** | **PASS** |

`cargo deny check` emitted warnings only (duplicate crate versions such as `base64`; unmatched license allow-list entries; yanked crate notices). Those warnings did not fail the check.

Logs (local scratch, gitignored):

- `D:\RUSTORA\.tmp\ubuntu-fmt.log`
- `D:\RUSTORA\.tmp\ubuntu-clippy.log`
- `D:\RUSTORA\.tmp\ubuntu-deny.log`
- `D:\RUSTORA\.tmp\ubuntu-workspace-test.log`

### Test accounting (`cargo test --workspace`)

Aggregated from 41 `test result:` lines:

| Metric | Count |
| :--- | ---: |
| Passed | **168** |
| Failed | **0** |
| Ignored | **71** |
| Measured | **0** |
| Filtered | **0** |
| Exact exit code | **0** |

Windows MSVC workspace on the same source recorded **164 passed / 0 failed / 71 ignored**. The +4 Ubuntu passes are Linux/Unix-only tests (notably `rustora-node-agent` 25 vs Windows 22, and `rustora-security` 58 vs Windows 57).

Ignored tests remain `#[ignore]` for live etcd / PostgreSQL. They were **not** run in this workspace command and are **not** counted as passed. This pass did **not** re-execute `--include-ignored` lifecycle suites.

---

## 3. Failures diagnosed (environment only)

1. **Hung WSL at session start.** Ubuntu gates were not started until the distro answered and `PRETTY_NAME` confirmed 24.04.1.
2. **Broken rustup toolchain.** `rustc --version` failed until the partial 1.100.1 install was replaced. This was an environment repair, not a source change.
3. **Full-tree rsync from `/mnt/d`.** NTFS copy of dashboard modules was abandoned; cargo-relevant sources were copied and hash-checked instead.

No application source was edited. No `#[ignore]` attributes were added. No assertions were weakened.

---

## 4. Conclusion

Ubuntu 24.04.1 completed the same four workspace gates previously required on Windows:

- `cargo fmt --all -- --check` → exit 0
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0
- `cargo deny check` → exit 0
- `cargo test --workspace` → exit 0, **168 passed / 0 failed / 71 ignored**

This report does **not** claim Kubernetes conformance, production readiness, or that the 71 ignored infrastructure tests passed.
