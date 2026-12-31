# WP-P3-00A — Architecture Decision Closure Report

- **Date:** 2026-12-22
- **Package:** WP-P3-00A documentation-only metadata contract closure
- **Verdict:** **`WP_P3_00A_READY_FOR_USER_APPROVAL`**
- **WP-P3-01:** remains **NOT AUTHORIZED**
- **Source code changed:** **No**

This package does not Accept ADR-031 or ADR-035, does not approve OD-P3-10 or OD-P3-11, and does not authorize WP-P3-01.

---

## 1. Starting branch and HEAD

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |
| Subject | Phase 2 Gate 2C.6: certificate lifecycle, durable audit, L-03/L-05 dispositions |

## 2. Initial working-tree status

Working tree was already dirty before WP-P3-00A. Pre-existing changes were preserved.

Modified:

- `.gitignore`
- `docs/architecture/05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md`
- `docs/architecture/adrs/ADR-013-rust-workspace-and-crate-boundaries.md`
- `docs/architecture/adrs/ADR-014-api-and-protocol-contract-conventions.md`
- `docs/architecture/adrs/ADR-021-event-engine-delivery-semantics.md`
- `docs/architecture/adrs/ADR-022-phase2-worker-agent-architecture-and-boundaries.md`
- `docs/architecture/adrs/ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md`
- `docs/architecture/adrs/ADR-030-revoked-session-connection-termination.md`
- `docs/architecture/adrs/README.md`
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md`

Untracked:

- `docs/architecture/adrs/ADR-031` … `ADR-037`
- `docs/phase-2/GATE_2C_6_FINAL_ACCEPTANCE_REVIEW.md`
- `docs/phase-2/UBUNTU_24_04_WORKSPACE_VALIDATION_REPORT.md`
- `docs/phase-2/WINDOWS_MSVC_WORKSPACE_VALIDATION_REPORT.md`
- `docs/phase-3/` including WP-P3-00 pack and `WP_P3_01_PREFLIGHT_BLOCKER_REPORT.md`

## 3. Documents inspected

Required Phase 3 / ADR documents were present and read:

- `PHASE3_WORK_PACKAGE_PLAN.md`
- `PHASE3_ACCEPTANCE_MATRIX.md`
- `PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- `PHASE3_IMPLEMENTATION_STATUS.md`
- `PHASE3_SCOPE_AND_BOUNDARIES.md`
- `PHASE3_DEPENDENCY_REGISTER.md`
- `PHASE3_RISK_REGISTER.md`
- `WP_P3_00_DECISION_LOCK_REPORT.md`
- `ADR-031-phase-3-decision-lock.md`
- `ADR-035-object-metadata-lifecycle.md`
- `docs/architecture/adrs/README.md`

Source evidence, not modified:

- `crates/rustora-core/src/resource.rs`: `ObjectMeta`, `Condition`, `ObjectEnvelope`, DNS helpers, camelCase serde, `jiff::Timestamp`, `Uuid`
- `crates/rustora-core/src/node.rs`: `NodeWorkloadSpec.deleted`, `NodeWorkloadStatus.observedGeneration`
- `crates/rustora-core/src/error.rs`: `RustoraError::invalid_argument`
- Tech spec §4.3 / §6 metadata and controller requirements

Pre-approval state confirmed:

- ADR-031 Proposed
- ADR-035 Proposed
- OD-P3-10 Proposed
- OD-P3-11 Proposed
- WP-P3-01 NOT AUTHORIZED

## 4. Files created and modified

**Created**

- `docs/phase-3/WP_P3_00A_ARCHITECTURE_DECISION_CLOSURE_REPORT.md`

**Modified**

- `docs/architecture/adrs/ADR-031-phase-3-decision-lock.md`
- `docs/architecture/adrs/ADR-035-object-metadata-lifecycle.md`
- `docs/architecture/adrs/README.md`
- `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`
- `docs/phase-3/PHASE3_SCOPE_AND_BOUNDARIES.md`

No `crates/**`, Cargo, API, worker, frontend, CI, or Gate 2C.6 files were modified.

## 5. ADR-035 contract summary

Status remains **Proposed**.

Proposed native contract:

- `OwnerReference { apiVersion, kind, name, uid, controller=false, blockOwnerDeletion=false }`
- No namespace on the reference; namespace derived from the dependent
- Same-namespace namespaced ownership; cluster-to-cluster only
- Cross-namespace and cross-scope ownership rejected in Phase 3
- Max 16 owner references; at most one controller owner
- Duplicate `uid` or `(apiVersion, kind, name)` rejected
- Finalizers: DNS subdomain, max length 253, max count 16
- `deletionTimestamp: Option<jiff::Timestamp>`; clients cannot set or clear it
- Generation starts at 1; increments only on spec change; overflow errors
- `observedGeneration` valid in `0..=generation`
- Core helpers cannot enforce history-dependent generation or HTTP/etcd delete
- CAS resolves delete vs finalizer-removal races

These numeric limits and cross-scope exclusions are recommendations. The repository did not previously define them.

## 6. OD-P3-10 proposal

Status: **PROPOSED — AWAITING USER APPROVAL**

Catalog status subresource; generation++ only on spec change; `observedGeneration` bounds; core helpers in WP-P3-01; API/CAS enforcement in WP-P3-04. Full 12-field record is in the open-decision register.

## 7. OD-P3-11 proposal

Status: **PROPOSED — AWAITING USER APPROVAL**

Add `ownerReferences` and `deletionTimestamp`; validate finalizers; WP-P3-01 owns types/validators; WP-P3-04 owns RBAC, HTTP delete, and etcd CAS. Full 12-field record is in the open-decision register.

## 8. ADR-031 changes

Status remains **Proposed**. WP-P3-00A added a status taxonomy that distinguishes Proposed decisions, Accepted decisions (none among ADR-031..037), deferred items, WP authorization, Phase 2 gates, Phase 3 desired-state work, and Phase 4 scheduling. OD-P3-10/11 now point at the refined ADR-035 contract. Documentation completion is explicitly not authorization.

## 9. WP-P3-01 contract changes

The work-package plan now names permitted files, types, defaults, validators, serde/legacy rules, unit-test matrix, Windows/Ubuntu gates, exclusions, rollback, and required approvals. Authorization remains **NOT AUTHORIZED**. WP-P3-00A does not complete WP-P3-01.

## 10. Risk and acceptance updates

Added R-P3-29..R-P3-38 for spoofed owners, cross-namespace ownership, multiple controllers, finalizer deadlock, unauthorized finalizer removal, deletion races, generation drift, stale observedGeneration, legacy serde, and concurrent metadata mutations.

Added P3-C23..P3-C30 for WP-P3-01. All remain **NOT STARTED**.

## 11. Consistency review results

| Check | Result |
| :--- | :--- |
| ADR-031 and ADR-035 both Proposed | PASS |
| ADR-035 and OD-P3-10/11 use the same field names and limits | PASS |
| OD-P3-10/11 and WP-P3-01 split core vs API enforcement | PASS |
| WP-P3-01 and P3-C23..C30 aligned | PASS |
| Dependency register traces OD-P3-10/11 to ADR-035 and new risks/rows | PASS |
| Risk mitigations stay inside WP-P3-01/04 boundaries | PASS |
| ADR index statuses match ADR files | PASS |
| No source implementation claimed | PASS |
| WP-P3-01 still unauthorized | PASS |

## 12. Unresolved questions

These remain Proposed choices for the user, not silent facts:

1. Accept max 16 owner references and max 16 finalizers?
2. Exclude namespaced-to-cluster-scoped ownership in Phase 3?
3. Include `blockOwnerDeletion`?
4. Use DNS-subdomain finalizer identifiers rather than a `group/name` pair?
5. Keep legacy finalizer deserialize lenient, validating only on write?
6. Reject generation overflow rather than saturating?

## 13. Exact decisions requiring user approval

| Decision | Proposed resolution | Status |
|---|---|---|
| ADR-031 | Phase 3 decision lock | Proposed |
| ADR-035 | Object metadata lifecycle contract | Proposed |
| OD-P3-10 | Status and generation semantics | Proposed |
| OD-P3-11 | Owner references and deletion lifecycle | Proposed |
| WP-P3-01 | Object metadata implementation | Not Authorized |

Unrelated OD-P3-01..09 and OD-P3-12..20 remain Proposed and were not approved.

## 14. Source-code statement

No application source code, tests, Cargo files, routes, schemas, or runtime behavior changed.

## 15. WP-P3-01 authorization statement

WP-P3-01 remains unauthorized. WP-P3-00A completion is not implementation authorization.

## 16. Final verdict

**`WP_P3_00A_READY_FOR_USER_APPROVAL`**

The Proposed contracts are complete enough for review. They are not Accepted. Implementation stays blocked until the user explicitly approves ADR-035, OD-P3-10, and OD-P3-11 and separately authorizes WP-P3-01.

STOP. Do not implement WP-P3-01. Do not start WP-P3-02.
