# RUSTORA — Phase 3 Entry Readiness Review

- **Date:** 2026-12-22
- **Branch / commit:** `main` @ `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Authorization:** User authorized Phase 3 planning. This kickoff does **not** implement workload features.
- **Phase 2 Gate 2C.6:** `GATE_2C_6_ACCEPTED_WITH_LIMITATIONS` (unchanged)
- **L-05:** CLOSED (Windows MSVC + Ubuntu 24.04.1 workspace gates PASS)
- **L-03:** RISK-ACCEPTED under ADR-030 Option B
- **Planning verdict:** **`PHASE3_PLANNING_READY_WITH_LIMITATIONS`**
- **Implementation verdict:** **BLOCKED** until open decisions are answered and WP-P3-00 is explicitly authorized

This review is architecture and planning only. No backend was started. No application source was modified. No compilation baseline was required to establish Phase 3 entry status. Historical Phase 0/1/2 acceptance reports were not overwritten.

**Naming lock:** Product Phase 3 is **Workload APIs and controllers** (`docs/architecture/05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md`). Historical Gate 2C.5 WP3 is `ClientCertAuthenticator`. Phase 1/2 documents that assign gRPC mTLS or operational hardening to “Phase 3” are a separate leftover track, not this product phase.

---

## 1. Actual repository identity

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| Commit | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |
| Subject | Phase 2 Gate 2C.6: certificate lifecycle, durable audit, L-03/L-05 dispositions |
| Working tree | Uncommitted Phase 2 validation/review docs exist; implementation source matches HEAD |

## 2. Phase 3 documentation discovered

| Path | Status |
| :--- | :--- |
| `docs/phase-3/` before this kickoff | **Absent** |
| Phase 3 implementation plan / acceptance matrix / ADRs | **Absent** (highest ADR is ADR-030) |
| Roadmap Phase 3 | Design list only: pod/workload models, Deployment/replica, StatefulSet/DaemonSet, Jobs/CronJobs, ConfigMaps/Secrets, probes/lifecycle. Exit: workload lifecycle and controller recovery tests |
| `docs/architecture/01`–`03` | Product/architecture/spec intent; no Phase 3 design freeze |
| `.github/ISSUE_TEMPLATE/feature_request.yml` | Label only |

## 3. Actual Phase 3 implementation already present

**None.** Source evidence:

- No `rustora-controller` crate (`Cargo.toml`)
- No Deployment / ReplicaSet / StatefulSet / DaemonSet / Job / CronJob / ConfigMap / Secret types
- `ObjectMeta` has `finalizers` and **no** `ownerReferences` or `deletionTimestamp` (`crates/rustora-core/src/resource.rs`)
- Worker register/heartbeat/workload routes return HTTP **501** after mTLS authz (`crates/rustora-api/src/worker_routes.rs`, `GATE_2D_DEFERRED`)
- `ContainerRuntimeAdapter` is still `version` + `pull_image` (`crates/rustora-adapters/src/runtime.rs`)
- `rustora-node-agent` modules: `config`, `credentials`, `daemon`, `diagnostics`, `executor`, `state` only
- `node.proto` `NodeLifecycleService` is **not compiled** (`crates/rustora-api/build.rs` compiles `control_plane.proto` only)

Partial foundations that Phase 3 may reuse, not Phase 3 delivery:

- Native envelope `ObjectEnvelope` / `ObjectMeta` / `Condition`
- Phase 2 `NodeWorkloadSpec` / `NodeWorkloadStatus` / `ContainerSpec` types
- Generic untyped REST CRUD under `platform.rustora.io`
- etcd CAS, `list_page`, watch, leader election
- OIDC/RBAC operator path and worker mTLS self-scope
- OpenAPI worker workload contracts that currently advertise HTTP 200 while runtime returns 501

## 4. Existing architecture reused

etcd SoT (ADR-007/019); PostgreSQL audit/management only (ADR-008/029); Event Engine advisory (ADR-021); control-plane crate boundaries (ADR-013/018); native `/api/v1alpha1` (ADR-014); deny-by-default OIDC/RBAC (ADR-020); worker HTTPS+mTLS identity from peer cert (ADR-023/025); request-level revoke (ADR-028/030). Kubernetes-compatible APIs remain a long-term objective only. `UD-01` is OPEN. Native APIs stay `*.rustora.io`. Discovery remains `unverified-foundation`.

## 5. Confirmed Phase 3 scope

See `PHASE3_SCOPE_AND_BOUNDARIES.md`. In short: native typed workload APIs, etcd persistence, leader-elected controllers, explicit `nodeName` until Phase 4, security/audit preservation. Live container execution is **not** a Phase 3 claim until Phase 2 Gates 2D–2F exist.

## 6. Explicit exclusions and later-phase dependencies

Kubernetes `/api/v1` and conformance; Phase 4 scheduler; Phase 5 CNI; Phase 6 CSI; Phase 7 HPA/PDB; Phase 8 secret encryption/KMS; leftover external gRPC mTLS unless separately authorized; claiming Gates 2D–2H complete; mock runtime in production paths.

## 7. Proposed work package sequence

`WP-P3-00` decision lock → `WP-P3-01` metadata → `WP-P3-02` contracts → `WP-P3-03` authz hardening → `WP-P3-04` typed APIs → `WP-P3-05` controller runtime → `WP-P3-06` ReplicaSet → later controllers/config. Full fields: `PHASE3_WORK_PACKAGE_PLAN.md`.

## 8. ADRs that must be created or amended

Proposed only; **not approved** by this kickoff. See `PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`. Create ADR-031 through ADR-037. Append-only review notes for ADR-013, 014, 021, 022, 025, 030. Do not rewrite ADR-027/028/029/030 historical decisions.

## 9. Security and reliability risks

See `PHASE3_RISK_REGISTER.md`. Highest: untyped generic CRUD status forgery; worker authz fallthrough (`worker_authz.rs` maps unknown operations to `ListWorkloads`); CONN-08 streams; split-brain controllers; unencrypted Secrets; false live-execution claims; Gate 2C.6 regression.

## 10. Test and validation strategy

See `PHASE3_ACCEPTANCE_MATRIX.md`. Real etcd v3.5.17 for Critical/High acceptance. Ignored infra tests are not passes. Windows MSVC and Ubuntu 24.04.1 four workspace gates remain required. CRI-Live is not Phase 3 evidence until Gates 2E–2F.

## 11. Files created or modified by this kickoff

**Created:**

- `docs/phase-3/PHASE3_ENTRY_READINESS_REVIEW.md`
- `docs/phase-3/PHASE3_ARCHITECTURE_DISCOVERY.md`
- `docs/phase-3/PHASE3_SCOPE_AND_BOUNDARIES.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`
- `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`

**Modified:**

- `docs/architecture/05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md` (Phase 3 kickoff pointer only)

## 12. Unresolved decisions requiring user approval

`OD-P3-01` through `OD-P3-20` in `PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`. Especially: native kind names and groups; 2D–2H sequencing; Secrets without encryption; CONN-08; leftover gRPC mTLS; Phase 3 exit honesty.

## 13. Recommended first work package

**Authorize WP-P3-00** (decision lock and Proposed ADR drafts).  
**First implementation WP after that lock:** **WP-P3-01** (`ObjectMeta` lifecycle fields and generation/status rules).

Do **not** start `rustora-controller` or typed routes before the catalog, metadata, and crate-boundary ADRs are approved.

---

## Entry limitations (planning may proceed; implementation may not)

1. Gates 2D–2H are not started in source. Phase 2 exit (“authenticated worker executes and reports workloads”) is unmet.
2. `P2-LIM-04` claims Phase 2 executes `NodeWorkload`. Source contradicts that claim (types exist; routes 501; no CRI client; no agent reconciler).
3. `UD-01` Kubernetes freeze is OPEN.
4. CONN-08 blocks long-lived worker streams.
5. OpenAPI documents 200 success on worker routes that return 501.
6. Generic REST accepts untyped `workloads` JSON, including caller `status`, and increments `generation` on every PUT.

## Stop condition

This kickoff stops here. Do not implement workload features. Do not begin Phase 4. Do not auto-approve ADRs. Do not change Gate 2C.6 status. Wait for explicit authorization of WP-P3-00.
