# RUSTORA — Gate 2C.3 Implementation Report: Bootstrap Token & Secure Enrollment

- **Increment:** Gate 2C.3 — Bootstrap Token and Secure Enrollment
- **Date:** 2026-12-04
- **Status:** **IMPLEMENTED, FORENSICALLY REVIEWED & VERIFIED (Windows + Native Ubuntu 24.04.1 LTS + Real `etcd v3.5.17`) — Awaiting Explicit Acceptance Before Gate 2C.4**
- **Owned Crates / Modules:**
  - `crates/rustora-security/src/enrollment.rs` (NEW)
  - `crates/rustora-security/src/lib.rs` (exports)
  - `crates/rustora-api/src/enrollment_store.rs` (NEW)
  - `crates/rustora-api/src/lib.rs` (exports)
  - `crates/rustora-state/src/etcd.rs` (minimal transport-cancel error-classification hardening discovered during real-`etcd` TCP disconnect testing)
  - `tests/tests/gate2c_bootstrap_enrollment.rs` (NEW — real `etcd v3.5.17` security & reliability suite)
  - `Cargo.toml`, `crates/rustora-security/Cargo.toml`, `crates/rustora-api/Cargo.toml`
- **Companion Reviews:** `docs/phase-2/GATE_2C_3_SECURITY_REVIEW.md`, `docs/phase-2/GATE_2C_3_RELIABILITY_REVIEW.md`
- **Traces to:** `ADR-020`, `ADR-022`, `ADR-023`, `GATE_2C_SECURITY_DESIGN.md`, `GATE_2C_ENROLLMENT_PROTOCOL.md`, `GATE_2C_CERTIFICATE_LIFECYCLE.md`, `GATE_2C_ACCEPTANCE_MATRIX.md`

---

## 1. Implementation Summary

### 1.1 Zero-New-External-Crate Dependency Hygiene
- Exposed two already-locked crates from `Cargo.lock` in `[workspace.dependencies]` (`Cargo.toml`) and `crates/rustora-security/Cargo.toml`:
  - `subtle = "2.6.1"` for compiler-barrier constant-time SHA-256 digest comparison (`subtle::ConstantTimeEq`, avoiding deprecated `ring::constant_time`).
  - `zeroize = "1.9.2"` for explicit zeroization of raw 256-bit secret stack buffers and intermediate secret strings during token minting.
- Exposed existing workspace crate `jiff = { workspace = true }` in `crates/rustora-api/Cargo.toml` for UTC epoch timestamps.
- **Zero new external crates** were added to `Cargo.lock`; `cargo deny check` passes cleanly (`advisories ok, bans ok, licenses ok, sources ok`).

### 1.2 Cryptographic Bootstrap & Poll Token Primitives (`crates/rustora-security/src/enrollment.rs`)
1. **256-Bit CSPRNG Secret Generation (`generate_bootstrap_token`, `generate_poll_token`):**
   - Draws 128-bit `token_id` (32 lowercase hex chars) and 256-bit secret (32 bytes encoded as 43-char unpadded base64url) directly from `ring::rand::SystemRandom`, failing closed on OS CSPRNG error.
   - Enforces canonical format `rbt_<token_id>.<secret>` for bootstrap tokens and `ept_<enrollment_uuidv4>.<secret>` for enrollment status polling tokens.
   - Immediately zeroizes stack byte buffers (`secret_bytes.zeroize()`) and intermediate `String` buffers (`secret.zeroize()`), wrapping returned raw secrets in `Redacted<String>` (`Debug`, `Display`, `Serialize` always emit `[REDACTED]`).
2. **Digest-Only Persistence & Constant-Time Verification (`sha256_token_secret_hex`, `verify_token_secret_constant_time`):**
   - Computes lowercase SHA-256 hex digest (`secret_sha256_hex`) via `ring::digest::SHA256`; raw secrets are NEVER included in `BootstrapTokenRecord` or `EnrollmentRecord`.
   - Verifies candidate secrets by decoding the stored 32-byte digest and comparing via `subtle::ConstantTimeEq::ct_eq`.
   - Enforces strict canonical base64url parsing (exact 43-char length + canonical zero trailing 2 bits on the 43rd character).
3. **Policy Enforcement (`BootstrapTokenPolicy`, `BootstrapTokenCreateRequest`):**
   - Defaults to manual approval (`allow_global_auto_approve = false`), `default_ttl_secs = 900`, `min_ttl_secs = 2`, `max_ttl_secs = 86400`.
   - Rejects out-of-bounds TTLs, invalid RFC 1123 `allowedNodeName`, and `auto_approve = true` whenever global cluster policy is disabled.
4. **Authoritative Records (`BootstrapTokenRecord`, `EnrollmentRecord`, `EnrollmentState`, `IssuedCertificateRecord`):**
   - Records `allowed_node_name`, explicit `auto_approve_granted` on the token, `auto_approve_effective` on the enrollment, full revocation/consumption metadata, and `IssuedCertificateRecord` for cluster-wide serial uniqueness.

### 1.3 Atomic `etcd`-Transactional Enrollment Service (`crates/rustora-api/src/enrollment_store.rs`)
1. **Token Creation (`create_bootstrap_token`):**
   - Fail-closed pre-flight `AuditStage::RequestReceived`, policy validation, `CompareAndSwap::MustNotExist` `etcd` persistence of SHA-256 digest-only `BootstrapTokenRecord`, and completion `AuditStage::ResponseComplete`.
   - Rolls back (`store.delete(key, rv)`) if post-write completion audit fails.
2. **Token Revocation (`revoke_bootstrap_token`):**
   - Optimistic CAS (`CompareAndSwap::ExpectedVersion(rv)`) revocation of unconsumed tokens with sanitized reason validation and full pre-flight + completion auditing.
3. **Atomic Single-Use Consumption & Enrollment Creation (`consume_bootstrap_token_and_enroll`):**
   - Eliminates unauthenticated `token_id` existence/timing oracles: runs dummy constant-time SHA-256 verification on missing `token_id`, and runs real constant-time digest verification BEFORE `NodeIdentity`, lifecycle, `allowedNodeName`, or CSR checks.
   - Executes ONE atomic `etcd` `StateTransaction` conditioned on `ModRevisionEquals(token_key, token_rv)` AND `KeyNotExists(enrollment_key)`, atomically marking `bootstraptokens/<token_id>` consumed (`consumed = true`, `enrollment_id = Some(id)`) AND creating `enrollments/<enrollment_id>` in the same transaction.
   - When BOTH global policy `allow_global_auto_approve` AND per-token `auto_approve_granted` are `true`, also issues the worker certificate through `AuditedNodeCa` and atomically writes `issuedcertificates/<serial_hex>` in the SAME `etcd` transaction guarded by `KeyNotExists(cert_key)` AND `KeyNotExists(revocation_key)`.
   - On post-commit audit failure for `Pending` enrollments (no cert signed), executes a guarded compensating rollback transaction (`ModRevisionEquals` on both keys at `commit_rv`) restoring the token and deleting the un-audited enrollment before failing closed. On `Issued` enrollments, preserves `issuedcertificates/<serial_hex>` (never violating serial uniqueness) and fails closed without returning the un-audited certificate.
4. **Carry-Forward CA Serial Uniqueness Invariant (`persist_issued_certificate_unique` & `commit_auto_approved_enrollment`):**
   - Enforces `KeyNotExists(issuedcertificates/<serial_hex>)` AND `KeyNotExists(revocations/<serial_hex>)` on every certificate persistence.
   - On detected collision where the bootstrap token revision is untouched, retries bounded certificate issuance with a fresh 128-bit CSPRNG serial without ever overwriting existing certificate or revocation records; on concurrent token modification, fails immediately with `ErrorCode::Conflict`.

### 1.4 Minimal Justified Transport Hardening (`crates/rustora-state/src/etcd.rs`)
- During live TCP disconnection testing (`real_etcd_disconnection_during_consumption_leaves_state_consistent`), severing an active HTTP/2 TCP connection to `etcd` caused `tonic`/`hyper` to emit `tonic::Code::Cancelled` (`"operation was canceled"`), which `map_etcd_error` previously mapped to `ErrorCode::Internal` instead of `ErrorCode::Unavailable`.
- Updated `map_etcd_error` and `is_transient_etcd_error` to classify `tonic::Code::Cancelled` and `tonic::Code::Aborted` as transient `ErrorCode::Unavailable`, preserving clean `503` fail-closed semantics on mid-flight `etcd` disconnects across the entire control plane.

---

## 2. Second-Pass Forensic Verification Summary

An independent second-pass forensic review identified and remediated **4 findings** before final verification (full details in `GATE_2C_3_SECURITY_REVIEW.md` and `GATE_2C_3_RELIABILITY_REVIEW.md`):
1. **Finding F-1 (HIGH — Secret Hygiene):** Added explicit `zeroize` scrubbing of raw 256-bit `secret_bytes` and temporary `secret` strings in `generate_bootstrap_token()` and `generate_poll_token()`.
2. **Finding F-2 (HIGH — Token-ID Existence & Timing Oracle):** Moved constant-time SHA-256 verification ahead of `NodeIdentity::new(...)` and added dummy constant-time SHA-256 verification on missing `token_id` lookups. Verified by dedicated test `unauthenticated_wrong_secret_never_reveals_token_id_existence_oracle`.
3. **Finding F-3 (HIGH — Post-Commit Audit Failure Consistency):** Added guarded `commit_rv`-conditioned compensating rollback for `Pending` enrollments when post-commit `ResponseComplete` auditing fails, while preserving `issuedcertificates/<serial_hex>` and failing closed on `Issued` enrollments. Verified by `post_commit_audit_failure_rolls_back_pending_enrollment_atomically`.
4. **Finding F-4 (MEDIUM — Canonical Base64url Bijection):** Enforced canonical zero trailing 2 bits on the 43rd base64url character in `is_valid_token_secret_b64`, verified by negative unit test.

---

## 3. Mandatory Security Test Coverage Matrix

| Mandatory Requirement | Automated Test Evidence | Real `etcd` Verified | Result |
| :--- | :--- | :---: | :---: |
| Valid token consumption | `real_etcd_valid_consumption_replay_prevention_and_secret_non_leakage` | Yes (`etcd v3.5.17`) | **PASS** |
| Invalid token (malformed / unknown) | `real_etcd_invalid_token_digest_mismatch_and_wrong_node_rejected`, `generates_parses_and_verifies_256bit_bootstrap_and_poll_tokens` | Yes | **PASS** |
| Expired token | `real_etcd_expired_and_revoked_tokens_are_rejected` (real 2s TTL + 3s wait) | Yes | **PASS** |
| Revoked token | `real_etcd_expired_and_revoked_tokens_are_rejected` | Yes | **PASS** |
| Reused token (replay) | `real_etcd_valid_consumption_replay_prevention_and_secret_non_leakage`, `real_etcd_audit_failure_and_control_plane_restart_durability` | Yes | **PASS** |
| Concurrent consumption by two workers (exact 1 winner) | `real_etcd_concurrent_consumption_has_exactly_one_winner` (`tokio::sync::Barrier` + `tokio::join!`) | Yes | **PASS** |
| Token digest mismatch + oracle prevention | `real_etcd_invalid_token_digest_mismatch_and_wrong_node_rejected`, `unauthenticated_wrong_secret_never_reveals_token_id_existence_oracle` | Yes | **PASS** |
| Wrong `allowedNodeName` | `real_etcd_invalid_token_digest_mismatch_and_wrong_node_rejected` | Yes | **PASS** |
| Token creation with invalid policy | `real_etcd_invalid_policy_token_creation_rejected`, `enforces_bootstrap_token_policy_and_record_lifecycle_checks` | Yes | **PASS** |
| `etcd` transaction failure | `failed_transaction_leaves_token_unconsumed_and_zero_orphan_enrollment` | Unit fault-injection + real `etcd` | **PASS** |
| `etcd` disconnection during consumption | `real_etcd_disconnection_during_consumption_leaves_state_consistent` (live TCP proxy kill mid-flow), `etcd_disconnection_fails_closed_cleanly_without_panicking` | Yes (`etcd v3.5.17`) | **PASS** |
| Control-plane restart during enrollment | `real_etcd_audit_failure_and_control_plane_restart_durability` (drop service + `etcd` client, reconnect, verify enrollment & block replay) | Yes | **PASS** |
| Secret leakage inspection | `real_etcd_valid_consumption_replay_prevention_and_secret_non_leakage` (raw `etcd` payloads, `AuditEvent` JSON, `Debug`/`Display`/`Serialize`, private keys) | Yes | **PASS** |
| Audit sink failure (pre-flight & post-commit) | `real_etcd_audit_failure_and_control_plane_restart_durability`, `audit_sink_failure_blocks_token_creation_and_consumption_fail_closed`, `post_commit_audit_failure_rolls_back_pending_enrollment_atomically` | Yes | **PASS** |
| Atomic enrollment-record consistency | Verified in valid, concurrent, disconnect, transaction-failure, and post-commit audit rollback tests | Yes | **PASS** |
| Carry-forward CA serial collision preservation | `real_etcd_serial_collision_never_overwrites_cert_or_revocation`, `certificate_serial_collision_never_overwrites_cert_or_revocation_records` | Yes | **PASS** |

---

## 4. Changed & Added Files

- `Cargo.toml` — exposed existing lockfile crates `subtle = "2.6.1"` and `zeroize = "1.9.2"` in `[workspace.dependencies]`.
- `crates/rustora-security/Cargo.toml` — added `subtle` and `zeroize` workspace deps.
- `crates/rustora-security/src/enrollment.rs` (NEW) — 256-bit bootstrap/poll tokens, constant-time SHA-256 verification, zeroization, policy & records + 2 comprehensive unit tests.
- `crates/rustora-security/src/lib.rs` — exported `pub mod enrollment;` and public symbols.
- `crates/rustora-api/Cargo.toml` — added `jiff = { workspace = true }`.
- `crates/rustora-api/src/enrollment_store.rs` (NEW) — `EnrollmentService` atomic `etcd` transaction lifecycle, serial collision preservation, fail-closed audit + 5 unit/fault-injection/forensic tests.
- `crates/rustora-api/src/lib.rs` — exported `pub mod enrollment_store;` and public symbols.
- `crates/rustora-state/src/etcd.rs` — mapped `tonic::Code::Cancelled | tonic::Code::Aborted` to transient `ErrorCode::Unavailable`.
- `tests/tests/gate2c_bootstrap_enrollment.rs` (NEW) — 9 integration tests (8 live `etcd v3.5.17` + 1 unreachable-`etcd` test).
- `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` — updated with Gate 2C.3 verified evidence.
- `docs/phase-2/GATE_2C_IMPLEMENTATION_PLAN.md` — updated Gate 2C.2 `ACCEPTED` and Gate 2C.3 `VERIFIED — AWAITING ACCEPTANCE`.
- `docs/phase-2/GATE_2C_3_REPORT.md`, `GATE_2C_3_SECURITY_REVIEW.md`, `GATE_2C_3_RELIABILITY_REVIEW.md` (NEW).

---

## 5. Exact Executed Commands & Verification Results

### 5.1 Windows Workspace (`stable-x86_64-pc-windows-gnu`, Rust `1.100.1`, Real `etcd v3.5.17`)
```powershell
$env:PROTOC = "C:\Users\Nikhil\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\protoc-bin-vendored-win32-3.3.0\bin\protoc.exe"
$env:RUSTORA_ETCD_ENDPOINTS = "http://127.0.0.1:2379"
cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check
cargo +stable-x86_64-pc-windows-gnu clippy --workspace --all-targets -- -D warnings
cargo +stable-x86_64-pc-windows-gnu test --workspace
cargo +stable-x86_64-pc-windows-gnu test -p rustora-integration-tests -- --include-ignored
cargo deny check
cargo +stable-x86_64-pc-windows-gnu tree -p rustora-agent | Select-String -Pattern "etcd-client|sqlx|rustora-state|rustora-api|rustora-events|rustora-control-plane"
```
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **PASS — 86 passed, 0 failed, 18 ignored (live `etcd`)**
  - `rustora-security`: **26 passed** (2 new Gate 2C.3 + 8 Gate 2C.2 + 5 Gate 2C.1 + 11 Phase 1)
  - `rustora-api`: **11 passed** (5 new Gate 2C.3 + 6 Phase 1)
  - `rustora-node-agent`: **15 passed**; `rustora-core`: **15 passed**; `rustora-state`: **4 passed**; `rustora-observability`: **3 passed**; `rustora-events`: **2 passed**; `rustora-integration-tests` (non-ignored): **10 passed**
- `cargo test -p rustora-integration-tests -- --include-ignored` (live `quay.io/coreos/etcd:v3.5.17`): **PASS — 28 passed, 0 failed, 0 ignored**
  - `gate2c_bootstrap_enrollment`: **9/9 passed**
  - `control_plane_api_security_events`: **8/8 passed**
  - `etcd_persistence_and_watch`: **6/6 passed**
  - `foundation_contracts`: **4/4 passed**
  - `leader_election_multi_instance`: **1/1 passed**
  - **Total unique passing tests on Windows + real `etcd`: 104 passed, 0 failed**
- `cargo deny check`: **PASS** (`advisories ok, bans ok, licenses ok, sources ok`)
- `rustora-agent` forbidden dependency count: **0**

### 5.2 Native Linux (`Ubuntu 24.04.1 LTS`, WSL2 `ext4`, kernel `5.15.167.4`, Real `etcd v3.5.17`)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTORA_ETCD_ENDPOINTS=http://127.0.0.1:2379 cargo test -p rustora-integration-tests --locked -- --include-ignored
cargo tree -p rustora-agent --locked # 0 forbidden deps
```
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace --locked`: **PASS — 90 passed, 0 failed, 18 ignored (live `etcd`)**
  - `rustora-security`: **27 passed** (including Linux-only `0600`/symlink CA key guard)
  - `rustora-node-agent`: **18 passed** (including all 3 Linux-only symlink/mode/`fsync` tests)
  - `rustora-api`: **11 passed**; `rustora-core`: **15 passed**; `rustora-state`: **4 passed**; `rustora-observability`: **3 passed**; `rustora-events`: **2 passed**; `rustora-integration-tests`: **10 passed**
- `cargo test -p rustora-integration-tests --locked -- --include-ignored` (live `etcd v3.5.17`): **PASS — 28 passed, 0 failed, 0 ignored** (`gate2c_bootstrap_enrollment`: **9/9 passed**)
- **Total unique passing tests on Native Ubuntu 24.04.1 LTS + real `etcd`: 108 passed, 0 failed**
- `rustora-agent` forbidden dependency count on Ubuntu 24.04.1: **0**

---

## 6. Known Scope Boundaries & Limitations (By Design for Gate 2C.3)

1. **HTTP REST Route Exposure & OIDC/RBAC Handlers:** Gate 2C.3 implements the authoritative cryptographic token primitives and `etcd`-transactional `EnrollmentService` core. Exposing the HTTP endpoints (`POST /bootstrap-tokens`, `POST /enrollments`, `GET /enrollments/:id`, `/approve`, `/reject`, `/renew`, `/revoke`), mTLS peer-cert extraction (`ClientCertAuthenticator`), watch-synchronized `EtcdRevocationCache`, and worker-side enrollment client remain cleanly scoped to **Gate 2C.4 – Gate 2C.6** and were intentionally NOT started prematurely.
2. **Post-Commit Audit Outage During Auto-Approved Issuance:** If the audit sink fails *after* `AuditedNodeCa` has signed a leaf certificate AND `etcd` has committed `issuedcertificates/<serial_hex>`, the service deliberately preserves `issuedcertificates/<serial_hex>` (maintaining cluster-wide serial uniqueness) and fails closed without returning the un-audited certificate to the worker.
3. **Bootstrap Token TTL Cleanup / Compaction:** Expired tokens are rejected authoritatively on read using `now_unix >= expires_at_unix` (never trusting client clocks); background TTL garbage-collection / `etcd` lease attachment for expired token pruning can be added in Gate 2C.5+ without altering token verification semantics.

---

## 7. Final Acceptance Recommendation

**RECOMMEND ACCEPTANCE OF GATE 2C.3.** All 12 functional/security requirements, all 15 mandatory security test scenarios, the carry-forward CA serial uniqueness invariant, second-pass forensic remediations, Windows + native Ubuntu 24.04.1 LTS regression suites, and real `etcd v3.5.17` integration suites pass with zero warnings and zero regressions. Ready for explicit user acceptance prior to beginning Gate 2C.4.
