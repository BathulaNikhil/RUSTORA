# WP-P3-02 — Preflight Blocker Report

- **Date:** 2026-12-22
- **Package:** WP-P3-02 Workload API Contracts
- **Repository:** `D:\RUSTORA`
- **Verdict:** **`WP_P3_02_BLOCKED`**
- **Action taken:** Preflight failed. No source, OpenAPI, schema, Cargo, frontend, or worker-route files were modified. No architecture decision was approved by this package.

This prompt authorizes **WP-P3-02 only**. It is **not** treated as approval of ADR-031, ADR-032, or any still-Proposed OD-P3 decision.

---

## 1. Preflight results

| Gate item | Required | Observed | Result |
| :--- | :--- | :--- | :--- |
| Repository baseline established | Yes | Branch `main`, HEAD `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` | PASS |
| Working tree established | Yes | Dirty tree recorded in §3. Pre-existing files preserved. | PASS |
| ADR-031 Accepted where required | Yes for Phase 3 decision lock | Status **Proposed**. WP-P3-01 limited approval did not Accept ADR-031. | FAIL |
| ADR-032 Accepted | Yes. WP-P3-02 ADR dependency. | Status **Proposed**. Not Accepted. Registry matches. | FAIL |
| OD-P3-01 approved | Yes. Native `Workload` vs `Pod`. | `PROPOSED` | FAIL |
| OD-P3-02 approved | Yes. Groups, plurals, etcd keys. | `PROPOSED` | FAIL |
| OD-P3-03 approved | Yes. `Workload` vs `NodeWorkload`. | `PROPOSED` | FAIL |
| OD-P3-13 approved | Yes. OpenAPI 501 honesty. | `PROPOSED` | FAIL |
| OD-P3-17 approved | Yes. Generic CRUD catalog cutoff. | `PROPOSED` | FAIL |
| OD-P3-19 approved | Yes. Native controller kind names. | `PROPOSED` | FAIL |
| WP-P3-02 explicitly authorized | Yes | Current prompt authorizes WP-P3-02 only. Plan file still says `NOT AUTHORIZED`. | PARTIAL — WP named, contract ADRs unapproved |
| ADR-035 / WP-P3-01 metadata contract preserved | Yes | ADR-035 **Accepted for WP-P3-01**. `resource.rs` already has `OwnerReference`, `owner_references`, `deletion_timestamp`. | PASS as baseline; not a WP-P3-02 implementation |
| Approved WP-P3-02 scope unambiguous without inventing catalog | Yes | Catalog groups, plurals, keys, cutoff, and 501 honesty exist only as **Proposed** ADR-032 / OD text. | FAIL |

Any one of the ADR-032 or required OD failures is sufficient to stop. Implementation-critical API names cannot be taken from Proposed text.

## 2. Authorization evidence

Current request:

- User authorized **WP-P3-02 only**.
- WP-P3-03 and later remain unauthorized.
- The request did **not** explicitly approve ADR-031, ADR-032, OD-P3-01, OD-P3-02, OD-P3-03, OD-P3-13, OD-P3-17, or OD-P3-19.

Existing approval record `docs/phase-3/WP_P3_01_APPROVAL_RECORD.md` remains limited to WP-P3-01 and explicitly does **not** approve ADR-032 or WP-P3-02.

WP-P3-01 authorization of ADR-035 / OD-P3-10 / OD-P3-11 does not extend to WP-P3-02 API catalog decisions.

## 3. Branch, HEAD, and working-tree status

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |
| Subject | Phase 2 Gate 2C.6: certificate lifecycle, durable audit, L-03/L-05 dispositions |

Working tree was already dirty **before** this preflight. WP-P3-02 did not change source. After the gate failed, this report and `WP_P3_02_WORKLOAD_API_CONTRACTS_REPORT.md` were added.

Modified, pre-existing:

- `.gitignore`
- `crates/rustora-core/src/resource.rs` (WP-P3-01)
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

Untracked, pre-existing:

- `docs/architecture/adrs/ADR-031-phase-3-decision-lock.md` through `ADR-037-worker-stream-policy.md`
- `docs/phase-2/GATE_2C_6_FINAL_ACCEPTANCE_REVIEW.md`
- `docs/phase-2/UBUNTU_24_04_WORKSPACE_VALIDATION_REPORT.md`
- `docs/phase-2/WINDOWS_MSVC_WORKSPACE_VALIDATION_REPORT.md`
- `docs/phase-3/`

## 4. Documents read

- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`
- `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`
- `docs/architecture/adrs/ADR-031-phase-3-decision-lock.md`
- `docs/architecture/adrs/ADR-032-native-workload-model-and-api-catalog.md`
- `docs/architecture/adrs/ADR-035-object-metadata-lifecycle.md`
- `docs/architecture/adrs/README.md`
- `docs/phase-3/WP_P3_01_APPROVAL_RECORD.md`
- `docs/phase-3/WP_P3_01_OBJECT_METADATA_LIFECYCLE_REPORT.md`
- ADR-014 native REST conventions, for conflict check only

## 5. Exact blockers

### B-01 — ADR-032 is Proposed, not Accepted

WP-P3-02 depends on the native catalog: groups, kinds, plurals, paths, scopes, and etcd keys. ADR-032 §3 is still **Decision (Proposed)**. Implementing `workloads.rustora.io`, `nodeworkloads`, controller kinds, or key prefixes from that text would invent an unapproved public contract.

Required approval: explicit user or Principal Architect acceptance of ADR-032 for WP-P3-02.

### B-02 — ADR-031 remains Proposed

ADR-031 is the Phase 3 decision lock. Its status line remains **Proposed**. WP-P3-01 recorded only a limited append-only approval of ADR-035 / OD-P3-10 / OD-P3-11. ADR-031 §13 still states that OD-P3-01..09 and OD-P3-12..20 remain Proposed, and that ADR-032 remains Proposed.

Required approval: explicit acceptance of ADR-031, or an explicit limited approval of the ADR-031 dispositions that WP-P3-02 needs, without treating unrelated Proposed decisions as accepted.

### B-03 — Required OD-P3 decisions remain Proposed

| OD | Why WP-P3-02 needs it | Status |
| :--- | :--- | :--- |
| OD-P3-01 | Native kind `Workload`, not `Pod` | PROPOSED |
| OD-P3-02 | Catalog groups, plurals, key prefixes | PROPOSED |
| OD-P3-03 | User `Workload` vs worker `NodeWorkload` | PROPOSED |
| OD-P3-13 | OpenAPI must document worker HTTP 501 | PROPOSED |
| OD-P3-17 | Catalog plurals rejected on generic `/resources/{plural}` | PROPOSED |
| OD-P3-19 | Familiar controller names as native kinds | PROPOSED |

Each of these records still says user approval is required.

### B-04 — Approved WP-P3-02 contract scope cannot be locked

The work-package plan lists WP-P3-02 blockers as future user approval of WP-P3-00 dispositions and ADR-032, plus WP-P3-02 authorization. Authorization of the work package without catalog approval leaves the API contract ambiguous. Preflight therefore stops rather than publishing Proposed names as implemented contracts.

### B-05 — Plan authorization row is stale relative to this prompt, and still blocked on ADR approval

The current prompt authorizes WP-P3-02. `PHASE3_WORK_PACKAGE_PLAN.md` still says `Authorization | **NOT AUTHORIZED**`. That documentation lag is not itself an implementation license. Even after recording WP authorization, ADR-032 and the ODs above remain unapproved.

## 6. Conflict check against accepted ADR-014 and WP-P3-01

No source change was made, so no new conflict was introduced.

Preserved accepted constraints:

- ADR-014: native `/api/<version>/...` and `*.rustora.io`; no Kubernetes conformance claim; discovery remains `unverified-foundation`.
- ADR-035 / WP-P3-01: `ObjectMeta` and `OwnerReference` must be reused, not redefined.
- etcd remains SoT; PostgreSQL remains audit/reporting.
- Gate 2C.6 remains unchanged.
- Secrets remain deferred under Proposed ADR-036 / OD-P3-08.

Proposed ADR-032 does not currently conflict with those accepted constraints. It is still unapproved, so it cannot be implemented.

## 7. What was not done

- No OpenAPI catalog published
- No typed Workload / NodeWorkload DTOs added
- No keyspace or generic-CRUD cutoff implemented
- No worker 501 OpenAPI honesty change
- No WP-P3-03 authorization work
- No controllers, scheduler, CNI, CSI, Secrets, or streams
- No Windows or Ubuntu cargo gates, because no implementation WP started
- Phase 3 remains incomplete
- WP-P3-01 evidence is unchanged

## 8. Required approvals to unblock

An authorized decision-maker must explicitly approve, for WP-P3-02:

1. **ADR-032** — Native Workload Model, API Groups, etcd Keys, Compatibility Honesty
2. **OD-P3-01** — Native kind `Workload`, not Kubernetes `Pod`
3. **OD-P3-02** — Distinct catalog groups, plurals, and etcd keys
4. **OD-P3-03** — User/controller `Workload` versus worker `NodeWorkload`
5. **OD-P3-13** — OpenAPI documents HTTP 501 on unimplemented worker routes
6. **OD-P3-17** — Catalog plurals rejected on generic `/resources/{plural}`
7. **OD-P3-19** — Familiar controller names as native kinds under `*.rustora.io`
8. **ADR-031**, or an explicit limited approval of the ADR-031 dispositions required by WP-P3-02, without accepting unrelated Proposed decisions
9. Confirmation that WP-P3-02 authorization remains limited to contract publication and does not start WP-P3-03, WP-P3-04 handlers, or controllers

WP-P3-02 authorization alone is not sufficient.

## 9. Final verdict

**`WP_P3_02_BLOCKED`**

STOP. Do not start WP-P3-03. Wait for explicit ADR/OD approval and a new implementation pass.
