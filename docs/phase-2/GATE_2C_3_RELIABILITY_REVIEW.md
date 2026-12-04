# RUSTORA — Gate 2C.3 Independent Reliability Review

- **Scope:** Gate 2C.3 — Atomic `etcd` Transaction Semantics, Failure Modes, Disconnection Recovery, Control-Plane Restart Durability & Serial Collision Safety
- **Date:** 2026-12-04
- **Reviewer Role:** Control Plane & Reliability Engineer
- **Verdict:** **PASS — ZERO OPEN CRITICAL OR HIGH RELIABILITY FINDINGS**

---

## 1. Failure-Mode & Atomicity Analysis

| Failure Mode | Expected Invariant | Observed Behavior & Automated Test Evidence |
| :--- | :--- | :--- |
| Concurrent consumption of same bootstrap token by 2 workers | Exactly 1 worker wins; loser gets `Conflict`/`Unauthenticated`; `etcd` contains exactly 1 consumed token + 1 enrollment (+ 1 `issuedcertificates/<serial>` if auto-approved) | Verified against real `etcd v3.5.17` with `tokio::sync::Barrier` (`real_etcd_concurrent_consumption_has_exactly_one_winner`): exact 1 winner, 1 enrollment, 1 cert serial record, token linked to winner's `enrollment_id`. |
| `etcd` transaction failure during commit | Token remains unconsumed; zero orphaned enrollment record; retry succeeds after recovery | Verified via `FaultInjectableStore` (`failed_transaction_leaves_token_unconsumed_and_zero_orphan_enrollment`): 0 enrollments, `consumed == false`, subsequent retry commits cleanly. |
| Mid-flight `etcd` TCP disconnection during enrollment | Operation fails closed with `ErrorCode::Unavailable` + `AuditOutcome::Failed`; no panic; `etcd` holds unconsumed token & 0 orphaned enrollments | Verified via live loopback TCP proxy kill against real `etcd v3.5.17` (`real_etcd_disconnection_during_consumption_leaves_state_consistent`) plus unreachable endpoint test (`etcd_disconnection_fails_closed_cleanly_without_panicking`). |
| Control-plane restart during/after enrollment | Persisted `EnrollmentRecord` and consumed token state survive full service + `etcd` client teardown/reconnect; token replay remains blocked | Verified against real `etcd v3.5.17` (`real_etcd_audit_failure_and_control_plane_restart_durability`). |
| Audit sink failure (pre-flight) | Blocks token creation and enrollment consumption before any `etcd` write | Verified on real `etcd` (`real_etcd_audit_failure_and_control_plane_restart_durability`) and unit store (`audit_sink_failure_blocks_token_creation_and_consumption_fail_closed`). |
| Audit sink failure (post-commit) | `create_bootstrap_token` deletes minted token at exact `rv`; `Pending` enrollment executes `commit_rv`-guarded rollback txn restoring token and deleting enrollment; `Issued` enrollment preserves `issuedcertificates/<serial>` and fails closed | Verified via `post_commit_audit_failure_rolls_back_pending_enrollment_atomically` (0 enrollments, `consumed == false`). |
| Certificate serial collision (against existing cert or revocation) | Existing cert or revocation record is NEVER overwritten; bounded retry issues fresh 128-bit CSPRNG serial only if token revision is unchanged; fails cleanly if token concurrently changed | Verified on real `etcd v3.5.17` (`real_etcd_serial_collision_never_overwrites_cert_or_revocation`) and unit store (`certificate_serial_collision_never_overwrites_cert_or_revocation_records`). |
| `etcd` unreachable on startup/request | Fails closed cleanly within bounded connect/request timeout without panicking | Verified via `etcd_disconnection_fails_closed_cleanly_without_panicking` and existing Phase 1 `unreachable_etcd_endpoint_fails_cleanly_and_records_unhealthy_metric`. |

---

## 2. Live-`etcd` Reliability Finding Discovered & Remediated

- **Finding G2C3-REL-F1 (HIGH — Misclassified Error Code on Mid-Flight `etcd` TCP Disconnect):**
  - During `real_etcd_disconnection_during_consumption_leaves_state_consistent`, abruptly severing the loopback TCP proxy to live `etcd v3.5.17` caused `tonic` to surface `tonic::Code::Cancelled` (`"operation was canceled"`).
  - `crates/rustora-state/src/etcd.rs::map_etcd_error` mapped `Cancelled` and `Aborted` to `ErrorCode::Internal` (HTTP `500`) instead of `ErrorCode::Unavailable` (HTTP `503`), and `is_transient_etcd_error` did not treat `Cancelled` as transient.
  - **Remediation:** Updated `map_etcd_error` and `is_transient_etcd_error` in `crates/rustora-state/src/etcd.rs` so `tonic::Code::Cancelled | tonic::Code::Aborted` map cleanly to `ErrorCode::Unavailable`.
  - **Re-Verification:** Re-ran all 28 real-`etcd` integration tests on both Windows and native Ubuntu 24.04.1 LTS — **28/28 PASS**, confirming clean `ErrorCode::Unavailable` classification and zero regressions in Phase 1 watch/CAS/election tests.

---

## 3. Regression & Cross-Platform Determinism

- **Windows (`stable-x86_64-pc-windows-gnu`):** 86 workspace tests + 28 real-`etcd` tests = **104 unique tests passed, 0 failed**.
- **Native Linux (`Ubuntu 24.04.1 LTS`, WSL2 `ext4`):** 90 workspace tests + 28 real-`etcd` tests = **108 unique tests passed, 0 failed**.
- **No flake observed** across sequential and concurrent barrier-synchronized `etcd` CAS tests on either OS.

---

## 4. Reliability Sign-Off

All Gate 2C.3 transactional atomicity, concurrency, disconnect, restart, and serial-collision reliability invariants are proven with repeatable real-`etcd` tests. **Reliability Review Status: APPROVED.**
