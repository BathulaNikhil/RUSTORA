# ADR-031 — Phase 3 Decision Lock (Scope, Gates 2D–2H Boundary, Exit Honesty)

- **Status:** **Accepted** (user approval 2026-12-22). Historical Proposed text remains in §§1–13.
- **Date:** 2026-12-22
- **Owner:** Principal Architect
- **Traces to:** ADR-001, ADR-003, ADR-007, ADR-014, ADR-022, ADR-025, ADR-030, `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- **Review Date:** Before any Phase 3 implementation work package

---

## 1. Context

Phase 3 is the product phase **Workload APIs and controllers**. Gate 2C.6 is `GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`. Phase 3 planning is `PHASE3_PLANNING_READY_WITH_LIMITATIONS`. Implementation has not started.

Source at `59ae98a` shows no `rustora-controller` crate, no typed Phase 3 kinds, worker business routes returning HTTP 501, and Gates 2D–2H unimplemented. Roadmap Phase 2 exit (“authenticated worker executes and reports workloads”) is unmet. `P2-LIM-04` claims NodeWorkload execution; that claim is false against source.

Historical Gate 2C.5 WP3 is `ClientCertAuthenticator` and is unrelated. Leftover Phase 1/2 “Phase 3” labels for gRPC mTLS and operational hardening are a separate track.

## 2. Problem

Without a decision lock, Phase 3 could silently adopt Kubernetes APIs, absorb unfinished Phase 2 runtime gates, claim live execution, or start crates before catalog and metadata decisions exist.

## 3. Decision (Proposed)

WP-P3-00 records the following **proposed** dispositions. They remain Proposed until explicit user and Principal Architect approval.

| ID | Proposed disposition |
| :--- | :--- |
| OD-P3-01 | Native execution kind is `Workload`, not Kubernetes `Pod`. |
| OD-P3-02 | Native groups/plurals/keys in ADR-032. Do not overload `platform.rustora.io/workloads`. |
| OD-P3-03 | User/controller API is `Workload`. Worker assignment object is `NodeWorkload` (`nodes.rustora.io/nodeworkloads`). |
| OD-P3-04 | Phase 3 may persist desired state after ADR approval. Live execution stays Gates 2D–2F. Do not absorb 2D–2H into Phase 3. |
| OD-P3-05 | Introduce `rustora-controller` only after ADR-033 approval. |
| OD-P3-06 | Co-locate controller manager in the control-plane process, leader-only. |
| OD-P3-07 | Explicit `nodeName` assignment only until Phase 4. |
| OD-P3-08 | Defer Secret APIs until encryption or explicit risk acceptance (ADR-036). |
| OD-P3-09 | Include ConfigMap APIs; container mount waits Gate 2F. |
| OD-P3-10 | Separate spec and status writes; `generation` increments only on spec change. Exact contract: Proposed ADR-035 §3.6. |
| OD-P3-11 | Add `ownerReferences` and `deletionTimestamp`; honor `finalizers`. Exact contract: Proposed ADR-035 §§3.2–3.5. |
| OD-P3-12 | Keep `--grpc-bind` loopback. External gRPC mTLS is not product Phase 3. |
| OD-P3-13 | OpenAPI must document HTTP 501 on unimplemented worker routes. |
| OD-P3-14 | No long-lived worker watch until CONN-08 policy (ADR-037). |
| OD-P3-15 | StatefulSet identity/ordinals only; no CSI claims. |
| OD-P3-16 | Probe specs and injected condition tests only; no live probe claims. |
| OD-P3-17 | Catalog plurals rejected on generic `/resources/{plural}`. |
| OD-P3-18 | Unknown worker operations Deny; never default to `ListWorkloads`. |
| OD-P3-19 | Familiar controller names are native kinds under `*.rustora.io`, not Kubernetes groups. |
| OD-P3-20 | Phase 3 exit = typed desired-state APIs + controller recovery on real etcd. Live execution is not Phase 3 evidence. |

Companion Proposed ADRs: ADR-032, ADR-033, ADR-034, ADR-035, ADR-036, ADR-037.

## 4. Alternatives considered

1. Implement Kubernetes `Pod`/`apps/v1` now. Rejected: `UD-01` OPEN; ADR-003/014 honesty.
2. Finish Gates 2D–2H before any Phase 3 desired-state work. Viable, not selected as the only path: desired-state APIs and controllers can be tested on real etcd without CRI if claims stay honest.
3. Absorb 2D–2H into Phase 3. Rejected: silently rewrites Phase 2 ownership.
4. Treat kickoff defaults as already approved. Rejected: ADRs remain Proposed.

## 5. Consequences

- Implementation WPs stay blocked until this ADR and dependents are approved.
- Phase 3 cannot close on container-run evidence.
- Documentation must keep 2D–2H as Phase 2 close-out.

## 6. Security considerations

Preserve OIDC, deny-by-default RBAC, worker identity from verified peer certificates, fail-closed revoke, and Gate 2C.6 behavior. Do not weaken ADR-027/028/029/030.

## 7. Reliability considerations

Controllers recover from etcd list+watch. Event Engine is not SoT. etcd remains authoritative. PostgreSQL is never workload SoT.

## 8. Compatibility considerations

Native `*.rustora.io` and `/api/v1alpha1` only. Discovery remains `unverified-foundation`. No `/api/v1` or `/apis/` claims.

## 9. Dependencies

UD-01, Gates 2D–2H, ADR-013 crate rule, CONN-08, Phase 4/5/6/8 boundaries.

## 10. Acceptance criteria

1. OD-P3-01..20 have recorded Proposed dispositions.
2. ADR-032..037 exist and remain Proposed.
3. No implementation WP is marked authorized by this ADR.
4. Exit criteria in `PHASE3_ACCEPTANCE_MATRIX.md` match OD-P3-20.

## 11. Supersession / amendment history

- WP-P3-00 (2026-12-22): first Proposed draft.
- WP-P3-00A (2026-12-22): Proposed clarification of status taxonomy and ADR-035 relationship. Status remains **Proposed**. Not Accepted.

## 12. Status taxonomy (Proposed clarification)

This ADR does **not** mean Phase 3 architecture decisions are Accepted.

| Class | Current state |
| :--- | :--- |
| Proposed architecture decisions | OD-P3-01..20; ADR-031..037 |
| Accepted architecture decisions | None among ADR-031..037 |
| Explicitly deferred | Secrets (ADR-036); long-lived worker streams until ADR-037; live execution until Gates 2D–2F; scheduler scoring until Phase 4; CNI Phase 5; CSI Phase 6 |
| Work-package implementation authorization | None. WP-P3-01..14 remain unauthorized. Documentation completion is not authorization. |
| Phase 2 gate dependencies | Gates 2D–2H remain Phase 2 close-out. Gate 2C.6 unchanged. |
| Phase 3 desired-state work | Native APIs and controllers after approvals and WP authorization |
| Phase 4 | Scheduling and placement only |

Preserved boundaries: etcd SoT; PostgreSQL audit/reporting only; native `*.rustora.io` groups; no Kubernetes API/conformance claim; OIDC/RBAC for users; worker mTLS identity; workers must not access etcd; controllers use StateStore; controller mutations require leader safety and fencing; Event Engine advisory; scheduler/CNI/CSI/Secret APIs outside WP-P3-01; Gate 2C.6 unchanged.

ADR-035 is the Proposed metadata contract for OD-P3-10 and OD-P3-11. Approving ADR-031 alone does not implement metadata fields and does not authorize WP-P3-01.

## 13. WP-P3-01 limited approval (2026-12-22) [Append-Only]

**ADR-031 remains Proposed.** The user did not approve ADR-031 as a whole.

Approved only for WP-P3-01:

- ADR-035
- OD-P3-10
- OD-P3-11
- WP-P3-01 implementation authorization

OD-P3-01..09 and OD-P3-12..20 remain Proposed. ADR-032..034 and ADR-036..037 remain Proposed. WP-P3-02 and later remain unauthorized.

Historical §§1–12 are not rewritten. Current authorization state is this section, not a rewrite of §12.

## 14. Phase 3 architecture approval (2026-12-22) [Append-Only]

The user approved ADR-031 and all then-Proposed Phase 3 ADRs and ODs. See `docs/phase-3/PHASE3_ARCHITECTURE_APPROVAL_RECORD.md`.

ADR-031 is **Accepted**. WP-P3-02 is authorized. WP-P3-03 and later remain unauthorized. Approval of controller, Secret, and stream ADRs does not authorize those implementation packages.
