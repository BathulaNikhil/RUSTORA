# RUSTORA — Gate 2C.3 Independent Security Review

- **Scope:** Gate 2C.3 — Bootstrap Token & Secure Enrollment (`crates/rustora-security/src/enrollment.rs`, `crates/rustora-api/src/enrollment_store.rs`, `crates/rustora-state/src/etcd.rs`, `tests/tests/gate2c_bootstrap_enrollment.rs`)
- **Date:** 2026-12-04
- **Reviewer Role:** Security Engineer (Independent Second-Pass Forensic Audit)
- **Verdict:** **PASS — ZERO OPEN CRITICAL OR HIGH FINDINGS**

---

## 1. Threat Model & Security Controls Verified

| Threat | Control Implemented | Verification Evidence |
| :--- | :--- | :--- |
| Brute-force or predictable bootstrap/poll secrets | 128-bit CSPRNG `token_id` + 256-bit CSPRNG secret from `ring::rand::SystemRandom`; fails closed on RNG failure | `generates_parses_and_verifies_256bit_bootstrap_and_poll_tokens` (32 distinct tokens verified) |
| Secret compromise via `etcd` snapshot/read access | Only SHA-256 hex digests (`secret_sha256_hex`, `poll_token_sha256_hex`) stored in `etcd`; raw secrets never serialized | `real_etcd_valid_consumption_replay_prevention_and_secret_non_leakage` inspects raw `etcd` byte payloads |
| Timing side-channel on digest verification | `subtle::ConstantTimeEq::ct_eq` over decoded 32-byte digests + dummy constant-time verify on missing `token_id` | `verify_token_secret_constant_time` + code review + `real_etcd_invalid_token_digest_mismatch_and_wrong_node_rejected` |
| Unauthenticated `token_id` existence/lifecycle oracle | Constant-time digest check runs strictly BEFORE `NodeIdentity`, revoked/consumed/expired, `allowedNodeName`, and CSR validation | `unauthenticated_wrong_secret_never_reveals_token_id_existence_oracle` |
| Single-use token replay & concurrent race | Single atomic `etcd` `StateTransaction` with `ModRevisionEquals(token_key, token_rv)` + `KeyNotExists(enrollment_key)` | `real_etcd_concurrent_consumption_has_exactly_one_winner` (exact 1 winner under `Barrier` race), replay tests |
| Unauthorized automatic certificate issuance | Default `allow_global_auto_approve = false`; auto-approval requires BOTH global cluster policy AND per-token `auto_approve_granted = true` | `real_etcd_invalid_policy_token_creation_rejected`, `enforces_bootstrap_token_policy_and_record_lifecycle_checks` |
| Cross-node bootstrap token misuse | Optional `allowedNodeName` validated against RFC 1123 `NodeIdentity` and CSR `CN=system:node:<node_name>` | `real_etcd_invalid_token_digest_mismatch_and_wrong_node_rejected` (`PermissionDenied`) |
| Secret leakage to logs, errors, `Debug`, or `AuditEvent`s | `Redacted<String>` wraps raw bootstrap/poll tokens; `zeroize` scrubs stack secret buffers & temporary strings; error messages never echo raw tokens | `real_etcd_valid_consumption_replay_prevention_and_secret_non_leakage` inspects every `AuditEvent` JSON + `Debug` redaction checks |
| Un-audited enrollment or token mutation | Pre-flight `RequestReceived` + completion `ResponseComplete` `AuditEvent`s fail closed; rollback on post-write audit failure | `real_etcd_audit_failure_and_control_plane_restart_durability`, `audit_sink_failure_blocks_token_creation_and_consumption_fail_closed`, `post_commit_audit_failure_rolls_back_pending_enrollment_atomically` |
| Certificate serial collision / revocation overwrite | `KeyNotExists(issuedcertificates/<serial>)` + `KeyNotExists(revocations/<serial>)` in atomic `etcd` transaction; bounded retry never overwrites existing records | `real_etcd_serial_collision_never_overwrites_cert_or_revocation`, `certificate_serial_collision_never_overwrites_cert_or_revocation_records` |
| Supply-chain / unsafe code regressions | `#![forbid(unsafe_code)]`, `unwrap/expect/panic = deny`, zero new external crates in `Cargo.lock`, `cargo deny check` clean | `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`, `cargo tree -p rustora-agent` (0 forbidden deps) |

---

## 2. Second-Pass Forensic Findings & Remediations

| ID | Severity | Finding | Remediation Applied | Re-Verification |
| :--- | :---: | :--- | :--- | :---: |
| **G2C3-SEC-F1** | **HIGH** | Raw 32-byte `secret_bytes` stack arrays and temporary `secret` `String`s in `generate_bootstrap_token()` and `generate_poll_token()` were not explicitly zeroized before drop. | Exposed already-locked `zeroize = "1.9.2"` (`Cargo.lock` unchanged) and called `secret_bytes.zeroize()` and `secret.zeroize()` immediately after formatting/hashing. | **CLOSED** (Code verified, Windows + Ubuntu suites green) |
| **G2C3-SEC-F2** | **HIGH** | In `validate_enrollment_submission`, `NodeIdentity::new` ran before constant-time secret verification, creating a `token_id` existence oracle (`InvalidArgument` for existing `token_id` + bad `node_name` vs. `Unauthenticated` for missing `token_id`); missing `token_id` also skipped SHA-256 work. | Extracted `fetch_and_authenticate_token` running dummy constant-time SHA-256 on missing `token_id` and real constant-time SHA-256 verification strictly BEFORE `NodeIdentity`, lifecycle, and CSR checks. | **CLOSED** (`unauthenticated_wrong_secret_never_reveals_token_id_existence_oracle` PASS) |
| **G2C3-SEC-F3** | **HIGH** | If `AuditSink::record` failed on post-commit `ResponseComplete` during `consume_bootstrap_token_and_enroll`, `etcd` remained mutated while returning `Err` to the caller. | Added `audit_enrollment_complete_or_rollback` executing a `commit_rv`-guarded compensating rollback txn for `Pending` enrollments; on `Issued` enrollments preserves `issuedcertificates/<serial>` and still fails closed without returning un-audited cert. | **CLOSED** (`post_commit_audit_failure_rolls_back_pending_enrollment_atomically` PASS) |
| **G2C3-SEC-F4** | **MEDIUM** | `is_valid_token_secret_b64` checked alphabet and 43-char length but did not reject non-canonical trailing padding bits on the 43rd base64url character. | Enforced canonical zero bottom-2-bit character set (`AEIMQUYcgkosw048`) on byte index 42. | **CLOSED** (Negative test added to `enrollment::tests`) |

---

## 3. Residual Security Considerations (Deferred by Design to Gate 2C.4–2C.6)

- Rate-limiting / brute-force throttling on unauthenticated `POST /enrollments` HTTP endpoints belongs to Gate 2C.5 HTTP router integration (256-bit secret entropy already renders online brute force cryptographically infeasible).
- Poll-token verification (`GET /enrollments/:id`) and `EtcdRevocationCache` enforcement belong to Gate 2C.4–2C.5.

---

## 4. Security Sign-Off

All Gate 2C.3 security invariants and second-pass forensic remediations are verified with repeatable automated evidence on Windows, native Ubuntu 24.04.1 LTS, and real `etcd v3.5.17`. **Security Review Status: APPROVED.**
