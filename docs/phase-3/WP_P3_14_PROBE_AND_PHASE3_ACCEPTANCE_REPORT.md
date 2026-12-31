# WP-P3-14 — Probe Contracts and Phase 3 Acceptance Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-14
- **Verdict:** **`WP_P3_14_ACCEPTED_WITH_EVIDENCE`**
- **Overall Phase 3 verdict:** **`PHASE3_COMPLETE_WITH_APPROVED_DEFERMENTS`**
- **Companion report:** `PHASE3_FINAL_COMPLETION_AND_ACCEPTANCE_REPORT.md`

---

## 1. Scope

WP-P3-14 implements typed liveness/readiness/startup probe contracts, injected probe-result condition transitions, Ready/observedGeneration rules, and the Phase 3 acceptance audit.

Probe execution is injected. Live probe execution is not claimed. Gate 2E/2F are incomplete.

## 2. Probe implementation

`crates/rustora-core/src/probe.rs` validates handler, initial delay, period, timeout, success/failure thresholds, and bounded exec argument vectors. No shell is invoked.

`WorkloadProbeController` reads annotation `probe.rustora.io/injected-result`, writes Ready True/False, refuses stale Ready for a new generation, and applies a 1-second transition backoff.

Condition caps: max 16 conditions, type 64, reason 128, message 256, secret-bearing messages rejected.

## 3. Recovery rows

| ID | Evidence | Verdict |
| :--- | :--- | :--- |
| P3-REC-05 | `etcd_outage_fails_closed_and_recovers` stopped real etcd 3.5.17, writes failed closed, surviving ConfigMap recovered after restart. Windows and Ubuntu 1/0/0. | PASS |
| P3-REC-06 | `stale_ready_cannot_mark_new_generation_ready` plus Workload status validator. | PASS |
| P3-REC-07 | `replicaset_finalizer_deletion_survives_leader_failover` used two managers and real etcd. | PASS |

## 4. Traceability

See the full matrix in `PHASE3_ACCEPTANCE_MATRIX.md` and `PHASE3_FINAL_COMPLETION_AND_ACCEPTANCE_REPORT.md`. No row is marked PASS without test evidence. Secret APIs remain NOT CLAIMED. Live execution remains NOT CLAIMED.

## 5. Platform evidence

| Gate | Windows MSVC | Ubuntu 24.04.1 |
| :--- | :---: | :---: |
| fmt / clippy / deny / workspace | 0 / 0 / 0 / 246-0-108 | 0 / 0 / 0 / 250-0-108 |
| Phase 3 include-ignored suites | PASS | PASS |
| Gate 2C.5/2C.6 73 | PASS | PASS |

## 6. Final verdict

**`WP_P3_14_ACCEPTED_WITH_EVIDENCE`**

Phase 3 desired-state APIs and controller recovery are proven. Live execution, Gate 2D–2H, and Secret APIs remain deferred by approved architecture.
