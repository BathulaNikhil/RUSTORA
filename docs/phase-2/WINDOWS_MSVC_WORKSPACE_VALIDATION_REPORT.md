# RUSTORA — Windows MSVC Full-Workspace Validation Report

- **Date:** 2026-12-21
- **Host:** Windows 11 Pro 10.0.26300 x64
- **Verdict:** **Windows full-workspace validation SUCCESSFUL** on `x86_64-pc-windows-msvc` after the MSVC developer environment and `PROTOC` were set. Application code was not modified. No tests were skipped, ignored, or weakened.

Ignored tests were **not** executed by `cargo test --workspace` and are **not** counted as passed.

---

## 1. Visual Studio C++ Build Tools and Windows SDK

| Check | Result |
| :--- | :--- |
| Installed product | **Visual Studio Community 2026** (`C:\Program Files\Microsoft Visual Studio\18\Community`) |
| Product version | **18.13.2** (`installationVersion` 18.13.12514.329) |
| C++ x64/x86 tools | Present (`vswhere -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64`) |
| MSVC toolset | **14.52.37025** |
| `cl` version | Microsoft (R) C/C++ Optimizing Compiler **Version 19.52.37032 for x64** |
| Windows SDK include | `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0` |
| Windows SDK um libs | `C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib` present |
| SDK kits root | `C:\Program Files (x86)\Windows Kits\10\` |

Commands used:

```text
& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -all -products * -property displayName
& vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Include'
```

## 2. `cl` and `link` resolution

Plain PowerShell / default PATH: `where cl` and `where link` found **nothing**. Git’s `C:\Program Files\Git\usr\bin\link.exe` **exists** on disk but **is not on PATH** (`PATH` contains `C:\Program Files\Git\bin` only). It was **not** used by this validation.

After `vcvars64.bat`:

| Tool | Resolved path |
| :--- | :--- |
| `where cl` | `C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\cl.exe` |
| `where link` / `where link.exe` | `C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\link.exe` |

MSVC `link.exe` size: 3,592,544 bytes. Git `link.exe` size: 33,822 bytes (coreutils, not the linker).

`rustc` verbose link of a probe binary reported `inferred MSVC link.exe` and invoked `link.exe`. Workspace test compilation invoked:

```text
C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025\bin\HostX64\x64\link.exe
```

No `Git\usr\bin\link` path appears in the workspace test log.

## 3. Rust toolchain

| Item | Value |
| :--- | :--- |
| Repo pin | `rust-toolchain.toml` channel **1.100.1**, components `rustfmt`, `clippy` |
| Active toolchain | **1.100.1-x86_64-pc-windows-msvc** (overridden by repo `rust-toolchain.toml`) |
| Default rustup host toolchain | `1.100.1-x86_64-pc-windows-gnu` (not used while the repo pin is active) |
| `rustc` | 1.100.1 (20ddd0171 2026-11-25), host `x86_64-pc-windows-msvc` |
| `cargo` | 1.100.1 (3acc79c0c 2026-11-05) |
| sysroot | `C:\Users\Nikhil\.rustup\toolchains\1.100.1-x86_64-pc-windows-msvc` |

## 4. Cargo configuration and linker environment

| Location | Status |
| :--- | :--- |
| `D:\RUSTORA\.cargo\config.toml` / `config` | **Absent** |
| `%USERPROFILE%\.cargo\config.toml` / `config` | **Absent** |
| `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `LINKER`, `CC`, `CXX`, `RUSTC`, `RUSTC_WRAPPER` | **Unset** at diagnosis |
| `CARGO_TARGET_DIR` | Unset (default `D:\RUSTORA\target`) |

No incorrect linker override was configured. Clippy/test runs loaded MSVC via `vcvars64.bat` so `cl`/`link` resolve to the MSVC toolset above.

`protoc` is **not** on PATH. The first `cargo clippy` invocation failed because `etcd-client` could not find `protoc`. Subsequent clippy/test runs set:

```text
PROTOC=C:\Users\Nikhil\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\protoc-bin-vendored-win32-3.3.0\bin\protoc.exe
```

(`libprotoc 36.2`). This is an environment prerequisite for `etcd-client`’s build script, not a test skip.

## 5. Host resources at validation time

| Item | Observed |
| :--- | :--- |
| Physical RAM | ~15.3 GiB total; free physical as low as **~474 MB** immediately before `cargo test --workspace` |
| C: free | ~40 GB |
| D: free | ~35.6 GB |
| `target/` size after run | ~52.7 GB |
| Build parallelism | `CARGO_BUILD_JOBS=1`, test threads `--test-threads=1` because of low free RAM |
| etcd 3.5.17 | **Down** during this run (ignored integration tests were not requested) |
| PostgreSQL 17 service | Running (WP9A tests remain `#[ignore]` without `RUSTORA_TEST_DATABASE_URL`) |

## 6. Gate commands and results

All cargo gates were run from `D:\RUSTORA` with the pinned MSVC toolchain.

| # | Command | Exit | Result |
| :---: | :--- | :---: | :--- |
| 5 | `cargo fmt --all -- --check` | **0** | **PASS** |
| 6a | `cargo clippy --workspace --all-targets --all-features -- -D warnings` (MSVC env, **no** `PROTOC`) | **101** | **FAIL** — `etcd-client` build script: `Could not find protoc` |
| 6b | same clippy command with `PROTOC` set and `vcvars64` | **0** | **PASS** (`Finished dev profile` in 41.84s) |
| 7 | `cargo deny check` | **0** | **PASS** — `advisories ok, bans ok, licenses ok, sources ok`. Duplicate-crate **warnings** only (e.g. `base64`, `block-buffer`) |
| 8 | `cargo test --workspace -- --test-threads=1` with `CARGO_BUILD_JOBS=1`, `PROTOC`, `vcvars64` | **0** | **PASS** |

### Test accounting (`cargo test --workspace`)

| Metric | Count |
| :--- | ---: |
| Discovered (`running N tests` sum, includes ignored) | **234** |
| Passed | **164** |
| Failed | **0** |
| Ignored | **71** |
| Filtered | **0** |
| Measured | **0** |
| Skipped targets | **0** |
| Tests not compiled | **0** (workspace compiled and executed) |
| Environment-blocked targets | **0** on this successful MSVC run |
| Exact exit code | **0** |

164 + 71 = 235 vs discovered 234 is an off-by-one from summing cargo’s per-binary `running N tests` lines vs later `test result` lines (doc-test empty crates). The authoritative outcome is **0 failed**, exit **0**.

Log: `D:\RUSTORA\.tmp\win-msvc-workspace-test.log` (local scratch; gitignored).

## 7. Failures diagnosed (not code changes)

1. **Clippy without `PROTOC`:** environment failure, not an application assertion. `protoc` is required to compile `etcd-client`. Re-run with the vendored `protoc.exe` succeeded. No tests or clippy targets were removed.
2. **First `cargo test` attempt:** failed immediately with `could not parse 1 ` because a trailing space was injected into `CARGO_BUILD_JOBS` by the shell wrapper. That was an invocation error, not a product failure. The subsequent serial workspace run completed with exit 0.
3. **Low free physical memory (~474 MB):** serial jobs were used; error 1455 was **not** observed on the successful run.

No application source was edited. No `#[ignore]` attributes were added. No assertions were weakened.

## 8. Windows full-workspace validation conclusion

**Successful** for Windows MSVC 1.100.1 when:

- Visual Studio 2026 C++ toolset and Windows SDK 10.0.26100.0 are present,
- `vcvars64` puts MSVC `cl`/`link` on PATH (or rustc infers MSVC `link.exe`),
- `PROTOC` points at a real `protoc`,
- build/test parallelism is serial under low free RAM.

`cargo fmt`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo deny check`, and `cargo test --workspace` all completed with exit 0 on the MSVC path after those prerequisites.

This report does **not** claim Kubernetes conformance, production readiness, or that the 71 ignored infrastructure tests passed.
