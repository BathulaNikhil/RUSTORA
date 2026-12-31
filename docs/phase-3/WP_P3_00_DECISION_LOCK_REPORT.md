# WP-P3-00 — Architecture Decision Lock Report

- **Date:** 2026-12-22
- **Branch / commit:** `main` @ `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Authorization:** User authorized WP-P3-00 only
- **Gate 2C.6:** `GATE_2C_6_ACCEPTED_WITH_LIMITATIONS` (unchanged)
- **L-05:** CLOSED
- **L-03:** RISK-ACCEPTED under ADR-030 Option B
- **Phase 3 planning:** `PHASE3_PLANNING_READY_WITH_LIMITATIONS`
- **Phase 3 implementation:** NOT STARTED
- **This WP verdict:** **`WP_P3_00_READY_FOR_REVIEW`**

WP-P3-00 is documentation only. No application source, crate, route, schema, Cargo file, controller, worker behavior, or Gate 2C.6 document was changed. Proposed ADRs are **not** Accepted. WP-P3-01 was **not** started.

Do not treat this report as user or Principal Architect approval of OD-P3-01..20.

---

## 1. Inspection performed

Read in full:

- `docs/phase-3/PHASE3_ENTRY_READINESS_REVIEW.md`
- `docs/phase-3/PHASE3_ARCHITECTURE_DISCOVERY.md`
- `docs/phase-3/PHASE3_SCOPE_AND_BOUNDARIES.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`
- `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`

Inspected ADRs: ADR-003, 007, 008 (`06-ARCHITECTURE-DECISIONS.md`); ADR-013, 014, 018, 019, 020, 021, 022, 025, 027, 028, 029, 030; ADR registry; roadmap Phase 3.

Verified against source (documentation evidence only; no cargo run):

| Claim | Source |
| :--- | :--- |
| `ObjectMeta` has `finalizers`, no `ownerReferences` / `deletionTimestamp` | `crates/rustora-core/src/resource.rs` |
| Generic PUT always increments generation | `crates/rustora-api/src/rest.rs` ~1083 |
| Worker business routes 501 | `crates/rustora-api/src/worker_routes.rs` |
| Unknown worker op → `ListWorkloads` | `crates/rustora-api/src/worker_authz.rs` |
| Empty API group → `core` key segment | `crates/rustora-state/src/keyspace.rs` |
| CRI adapter is version + pull only | `crates/rustora-adapters/src/runtime.rs` |
| No `rustora-controller` crate | `Cargo.toml` |
| OpenAPI worker list documents 200 | `api/openapi/v1alpha1/platform.openapi.yaml` |
| Phase 2 NodeWorkload key unimplemented | `docs/phase-2/PHASE2_API_AND_PROTOCOL_CONTRACTS.md` |
| P2-LIM-04 claims NodeWorkload execution | `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md` vs 501/stub source |

Kickoff defaults were re-checked. Two refinements vs a naive kickoff reading:

1. Worker HTTPS paths stay ADR-025 `/nodes/{name}/workloads*`; they serve assigned **NodeWorkload** objects. etcd/catalog plural is Proposed as `nodeworkloads`.
2. Familiar controller names are kept as native kinds (OD-P3-19), not Kubernetes groups.

---

## 2. Decision disposition table

All rows are **PROPOSED**. None are approved.

| ID | Disposition | ADR | User approval |
| :--- | :--- | :--- | :---: |
| OD-P3-01 | Native kind `Workload`, not `Pod` | ADR-031/032 | Required |
| OD-P3-02 | Distinct `*.rustora.io` groups/plurals/keys; no Phase 1 overload | ADR-032 | Required |
| OD-P3-03 | User/controller `Workload`; worker assignment `NodeWorkload` / `nodeworkloads` | ADR-032 | Required |
| OD-P3-04 | Desired-state Phase 3 parallel with 2D–2H; no absorption; live execution stays 2D–2F | ADR-031 | Required |
| OD-P3-05 | New ADR-gated `rustora-controller` | ADR-033 | Required |
| OD-P3-06 | Co-located in CP, leader-only | ADR-033 | Required |
| OD-P3-07 | Explicit `nodeName` until Phase 4 | ADR-031 | Required |
| OD-P3-08 | Defer Secrets | ADR-036 | Required |
| OD-P3-09 | Include ConfigMaps; mount waits 2F | ADR-032 | Required |
| OD-P3-10 | Status subresource; generation++ only on spec change | ADR-035 | Required |
| OD-P3-11 | Add ownerReferences/deletionTimestamp; honor finalizers | ADR-035 | Required |
| OD-P3-12 | Keep gRPC loopback | ADR-031 | Required |
| OD-P3-13 | OpenAPI documents worker 501 | ADR-032 | Required |
| OD-P3-14 | No worker SSE until ADR-037 | ADR-037 | Required |
| OD-P3-15 | StatefulSet identity only | ADR-032 | Required |
| OD-P3-16 | Probe specs + injected tests only | ADR-031 | Required |
| OD-P3-17 | Generic catalog cutoff | ADR-032 | Required |
| OD-P3-18 | Unknown worker ops Deny | ADR-025 review | Required |
| OD-P3-19 | Familiar names as native kinds | ADR-032 | Required |
| OD-P3-20 | Exit = typed API + controller recovery; not live execution | ADR-031 | Required |

Full nine-field records: `PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`.

---

## 3. Proposed ADR summaries

| ADR | Summary | Status |
| :--- | :--- | :--- |
| ADR-031 | Phase 3 decision lock: OD table, 2D–2H split, exit honesty, invariants | Proposed |
| ADR-032 | Native catalog, keys, Workload vs NodeWorkload, generic cutoff, OpenAPI 501 | Proposed |
| ADR-033 | `rustora-controller` deps, co-located leader-only manager, agent isolation | Proposed |
| ADR-034 | list_page + watch listRV+1, leader fencing, queues, ReplicaSet first | Proposed |
| ADR-035 | ownerReferences, deletionTimestamp, finalizers, spec/status/generation | Proposed |
| ADR-036 | Defer Secret APIs until encryption or explicit risk acceptance | Proposed |
| ADR-037 | CONN-08: no long-lived worker watch; poll interim; 5s re-check or cancel | Proposed |

---

## 4. Append-only ADR review summaries

Historical ADR text was not rewritten.

| ADR | Review | Effect |
| :--- | :--- | :--- |
| ADR-013 | R1 | Points to Proposed ADR-033 crate boundary |
| ADR-014 | R1 | Records OpenAPI 200 vs runtime 501; Proposed typed native catalog |
| ADR-021 | R1 | Reaffirms Event Engine is not SoT for controllers |
| ADR-022 | R1 | Reaffirms agent isolation; notes 2D–2H not in source; SSE deferred |
| ADR-025 | R1 | Records ListWorkloads fallthrough; Proposed Deny; gRPC leftover naming |
| ADR-030 | R1 | Points to Proposed ADR-037; Option B / L-03 unchanged |

ADR-037 is a **Proposed** CONN-08 amendment pointer, not an Accepted change to ADR-030.

---

## 5. Capability ownership (short)

| Track | Owns |
| :--- | :--- |
| Gate 2D | Node registration, heartbeat, NodeHealth |
| Gate 2E | Real CRI/containerd |
| Gate 2F | Container lifecycle and runtime reconciliation |
| Gate 2G | Node telemetry |
| Gate 2H | Multi-node reliability |
| Phase 3 | Native workload APIs and controller desired-state |
| Phase 4 | Scheduling and placement |

Phase 2 worker execution does not exist in source. Desired-state Phase 3 work can be designed/tested on etcd only after ADRs are approved and WPs authorized, and only with honest non-claims.

Full matrix: `PHASE3_SCOPE_AND_BOUNDARIES.md`.

---

## 6. Phase 3 exit criteria (Proposed)

Typed API lifecycle; desired vs observed; generation/RV; etcd consistency; leader fencing; ReplicaSet convergence; restart recovery; watch compaction recovery; namespace isolation; mutation audit; failure/retry; cross-platform regression; honest live-execution and Kubernetes non-claims. Live container execution is not Phase 3 evidence until 2D–2F.

Detail: `PHASE3_ACCEPTANCE_MATRIX.md`.

---

## 7. Unresolved decisions requiring user approval

All of OD-P3-01 through OD-P3-20. None are approved by WP-P3-00.

Especially sensitive:

- OD-P3-01/19 native names vs Kubernetes vocabulary
- OD-P3-04/20 sequencing and exit honesty
- OD-P3-08 Secrets RISK-ACCEPT vs defer
- OD-P3-14 / ADR-037 CONN-08
- OD-P3-12 leftover gRPC mTLS
- ADR-032 Proposed revision of unimplemented Phase 2 NodeWorkload key plural

UD-01 remains OPEN.

---

## 8. Scope and architecture risks

- Treating Proposed ADRs as Accepted (R-P3-26)
- Absorbing Gates 2D–2H (R-P3-27)
- False live-execution claims (R-P3-03); P2-LIM-04 doc still contradicts source
- Untyped generic CRUD (R-P3-01)
- Worker authz fallthrough still in source (R-P3-08)
- CONN-08 streams (R-P3-09)
- Plaintext Secrets if later included (R-P3-10)
- Split-brain controllers (R-P3-06)
- Gate 2C.6 regression (R-P3-17)
- Key plural revision without later contract update (R-P3-28)

Invariants preserved in the proposal: etcd SoT; PostgreSQL never workload SoT; native `*.rustora.io`; no `/api/v1`; OIDC deny-by-default; worker identity from peer cert; no worker etcd; controllers via StateStore; Event Engine not SoT; leader-only CAS; no Phase 4 scoring; no Phase 5 CNI; no Phase 6 CSI; no Secrets API before approval; no live-execution claims; no Gate 2C.6 weakening.

---

## 9. Files created or modified by WP-P3-00

**Created**

- `docs/architecture/adrs/ADR-031-phase-3-decision-lock.md`
- `docs/architecture/adrs/ADR-032-native-workload-model-and-api-catalog.md`
- `docs/architecture/adrs/ADR-033-controller-crate-boundary.md`
- `docs/architecture/adrs/ADR-034-controller-reconciliation-runtime.md`
- `docs/architecture/adrs/ADR-035-object-metadata-lifecycle.md`
- `docs/architecture/adrs/ADR-036-secrets-before-encryption.md`
- `docs/architecture/adrs/ADR-037-worker-stream-policy.md`
- `docs/phase-3/WP_P3_00_DECISION_LOCK_REPORT.md`

**Modified**

- `docs/architecture/adrs/README.md`
- `docs/architecture/adrs/ADR-013-rust-workspace-and-crate-boundaries.md` (append-only)
- `docs/architecture/adrs/ADR-014-api-and-protocol-contract-conventions.md` (append-only)
- `docs/architecture/adrs/ADR-021-event-engine-delivery-semantics.md` (append-only)
- `docs/architecture/adrs/ADR-022-phase2-worker-agent-architecture-and-boundaries.md` (append-only)
- `docs/architecture/adrs/ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md` (append-only)
- `docs/architecture/adrs/ADR-030-revoked-session-connection-termination.md` (append-only)
- `docs/architecture/05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md`
- `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- `docs/phase-3/PHASE3_SCOPE_AND_BOUNDARIES.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`

**Not modified:** application source, `Cargo.toml`, `Cargo.lock`, OpenAPI, Gate 2C.6 acceptance documents.

Pre-existing uncommitted Phase 2 validation docs and `.gitignore` were left untouched by this WP.

---

## 10. Validation evidence

Documentation checks only:

- ADR numbers 031–037 are new and sequential after ADR-030
- Registry lists ADR-031..037 as **Proposed**, not Accepted
- Proposed ADR files contain Status: Proposed
- Append-only reviews did not rewrite historical ADR sections
- OD-P3-01..20 each have a Proposed disposition
- WP-P3-01..14 marked NOT AUTHORIZED
- No cargo / backend / npm run in this WP
- No claim of code validation

---

## 11. Acceptance checklist

| Criterion | Result |
| :--- | :--- |
| All 20 decisions have explicit dispositions | PASS (Proposed) |
| Proposed ADRs complete and consistent | PASS |
| Existing ADR history preserved | PASS |
| Phase 2 / Phase 3 ownership unambiguous | PASS |
| Security and compatibility risks documented | PASS |
| Work package dependencies consistent | PASS |
| Phase 3 acceptance criteria measurable | PASS |
| Planning documents agree | PASS |
| No application source or runtime behavior changed | PASS (docs-only) |
| No later work package started | PASS |

---

## 12. Final verdict

**`WP_P3_00_READY_FOR_REVIEW`**

STOP. Do not implement WP-P3-01. Wait for explicit user review and authorization.
