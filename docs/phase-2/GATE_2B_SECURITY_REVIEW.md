# RUSTORA — Gate 2B Security Review

- **Review Date:** 2026-12-04
- **Scope:** Gate 2B worker daemon foundation (`crates/rustora-core/src/node.rs`, `crates/rustora-node-agent/`, `apps/rustora-agent/`, `crates/rustora-observability/src/metrics.rs`, workspace manifests)
- **Status:** **PASS WITH LIMITATIONS** (0 unresolved CRITICAL/HIGH findings; Linux `#[cfg(unix)]` runtime permission verification pending native Linux execution)

---

## 1. Threat Surface Reviewed

Gate 2B introduces the local worker daemon process (`rustora-agent` / `rustora-node-agent`), its local filesystem checkpoint store, its local diagnostics HTTP server, its configuration/CLI parser, and worker metrics. No network client credentials, CA private keys, or mTLS identities are issued yet (deferred to Gate 2C).

Attack vectors audited:
1. **Unauthenticated diagnostics network exposure** (`/healthz`, `/readyz`, `/metrics`).
2. **Information & secret leakage** via HTTP diagnostics responses, CLI output, structured logs, or embedded URL credentials.
3. **Local filesystem attacks** (symlink traversal, world-readable state files, TOCTOU directory permissions, oversized checkpoint memory exhaustion, cross-node state directory hijacking).
4. **Resource exhaustion / DoS** (unbounded task spawning, unbounded Prometheus metric cardinality, unbounded metadata/collection sizes, unbounded HTTP request bodies or slow requests).
5. **Privilege / architecture boundary violations** (accidental coupling of worker binary to `etcd-client`, `rustora-state`, `rustora-events`, or PostgreSQL).

---

## 2. Security Findings & Remediation Verification

| ID | Severity | Security Vector | Remediation & Verification | Status |
| :--- | :---: | :--- | :--- | :---: |
| **G2B-F05** | **HIGH** | Unauthenticated diagnostics listener allowed non-loopback bind (`0.0.0.0`) by default; `/readyz` leaked `node_uid` and raw OS/filesystem errors (`err.to_string()`); `/metrics` error handler exposed internal error strings. | `AgentConfig::validate()` now fails closed on any non-loopback `diagnostics_bind` unless `allow_non_loopback_diagnostics = true` (`--allow-non-loopback-diagnostics`). `/readyz` returns static sanitized details (`checkpoint_loaded` / `local state unavailable`); `/metrics` returns generic error message on failure and logs detail internally. Verified in unit, live HTTP daemon, and CLI `--preflight` tests. | **FIXED & VERIFIED** |
| **G2B-F06** | **HIGH** | `control_plane_url` accepted embedded credentials (`https://user:pass@host`) and query tokens (`?token=...`), which were logged verbatim in `WorkerDaemon` startup logs and printed by `--preflight`. | Strict HTTPS origin validation now rejects `@`, `?`, `#`, whitespace, control chars, invalid hostnames/IPs, and invalid ports; added `sanitized_control_plane_url()` for logging/CLI output. Verified in config tests and CLI `--preflight`. | **FIXED & VERIFIED** |
| **G2B-F03** | **HIGH** | Local checkpoint store followed symlinks on `state_dir` / `agent-checkpoint.json`, read arbitrarily large files into memory (`fs::read_to_string`), and accepted nil `node_uid`. | Added `fs::symlink_metadata` symlink/non-regular-file rejection, `MAX_CHECKPOINT_BYTES` (4 MiB) ceiling checked prior to read, and nil `node_uid` rejection. | **FIXED & VERIFIED** (Unix symlink test pending Linux run) |
| **G2B-F04** | **HIGH** | Unix `state_dir` had a brief TOCTOU permission window (`create_dir_all` before `set_permissions(0o700)`); existing `agent-checkpoint.json` permissions were not tightened to `0600` on open; Windows DACL behavior undocumented. | Switched Unix creation to `DirBuilderExt::mode(0o700)` + post-open `0700`/`0600` tightening + cleanup on error; explicitly documented Windows inherited-DACL dev/test limitation in `state.rs` and `P2-LIM-08`. | **FIXED & VERIFIED** (Unix mode test pending Linux run) |
| **G2B-F07** | **HIGH** | `PlatformMetrics::record_cri_operation` accepted arbitrary `&str` labels, enabling unbounded Prometheus memory growth. | Enforced closed 17-value allowlist (`normalize_cri_operation()`) collapsing unknown strings to `"other"`; verified with 1,000 arbitrary strings test. | **FIXED & VERIFIED** |
| **G2B-F09** | **MEDIUM** | Unbounded collection sizes (`labels`, `annotations`, `conditions`, `command`, `args`, `env`) and nil `node_uid` in `rustora-core::node` and `AgentConfig`. | Added strict count, byte-length, and control-character validation across all Gate 2B structs. | **FIXED & VERIFIED** |
| **G2B-F11** | **MEDIUM** | Diagnostics router lacked body limit, request timeout, and `Cache-Control: no-store`. | Added `RequestBodyLimitLayer(16 KiB)`, `TimeoutLayer(5s)`, and `Cache-Control: no-store` header on all responses. | **FIXED & VERIFIED** |

---

## 3. Architectural Security Controls Verified

- **Memory Safety & Panic Policy:** Workspace `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `todo = "deny"`, `unimplemented = "deny"` all pass with zero warnings (`clippy --workspace --all-targets -- -D warnings`).
- **Supply Chain Hygiene:** `cargo deny check` passed (`advisories ok, bans ok, licenses ok, sources ok`).
- **Control-Plane / Data-Store Isolation (`ADR-007`, `ADR-008`, `ADR-013`, `ADR-022`):** `cargo tree -p rustora-agent` and `cargo tree -p rustora-node-agent --edges normal` confirm zero transitive or direct links to `rustora-state`, `etcd-client`, `rustora-events`, or any PostgreSQL driver.
- **No Hardcoded Credentials or Insecure Fallbacks:** Confirmed zero hardcoded tokens, keys, certificates, or plaintext HTTP control-plane fallbacks across all Gate 2B code.

---

## 4. Residual Security Risks & Limitations

1. **Native Linux Verification Pending:** The `#[cfg(unix)]` `0700`/`0600` and symlink-rejection unit test (`enforces_unix_0700_dir_0600_file_and_rejects_symlinks`) must be executed on a native Linux kernel (`ubuntu-24.04` CI or Linux host) to confirm runtime POSIX enforcement.
2. **Opt-In Non-Loopback Diagnostics:** Operators who explicitly pass `--allow-non-loopback-diagnostics` expose unauthenticated `/healthz`, `/readyz`, and `/metrics` on the chosen interface and MUST enforce host firewall / network-policy isolation (`P2-LIM-09`).
3. **Windows Dev/Test Hosts (`P2-LIM-08`):** Windows builds do not set NTFS ACLs on `state_dir` or `agent-checkpoint.json`; production worker deployment is Linux-only.
