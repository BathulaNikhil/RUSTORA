# Phase 3 Architecture Approval Record

- **Date:** 2026-12-22
- **Actor:** User, explicit chat approval
- **Nature:** Architecture approval of all currently Proposed Phase 3 ADRs and ODs, plus limited implementation authorization for WP-P3-02
- **Append-only:** Earlier Proposed drafts, WP-P3-00 / WP-P3-00A records, and WP-P3-01 limited approvals remain historical evidence.

## Explicit user approval statement

The user approved all currently Proposed Phase 3 Architecture Decision Records and all currently Proposed Phase 3 Open Decisions. This is architecture approval, not merely WP-P3-02 execution authorization.

Implementation authorization remains limited to **WP-P3-02**. **WP-P3-03 and all subsequent work packages remain unauthorized.**

## Previously accepted decisions and existing scopes

| Item | Existing approval | Scope retained |
| :--- | :--- | :--- |
| ADR-035 | Accepted for WP-P3-01 on 2026-12-22 | Core metadata lifecycle. Historical WP-P3-01 limitation is preserved. This record expands ADR-035 acceptance to the approved Phase 3 architecture without rewriting WP-P3-01 history. |
| OD-P3-10 | Approved for WP-P3-01 | Core generation / observedGeneration helpers. API status-subresource enforcement remains later work. |
| OD-P3-11 | Approved for WP-P3-01 | Core owner / deletion / finalizer metadata. HTTP/etcd deletion remains later work. |
| WP-P3-01 | Authorized and implemented | Core `resource.rs` only |
| ADR-014, ADR-013, ADR-021, ADR-022, ADR-025, ADR-030 | Previously accepted | Unchanged |

## ADRs approved by this record

| ID | Title | New status |
| :--- | :--- | :--- |
| ADR-031 | Phase 3 Decision Lock (Scope, Gates 2D–2H Boundary, Exit Honesty) | Accepted |
| ADR-032 | Native Workload Model, API Groups, etcd Keys, Compatibility Honesty | Accepted |
| ADR-033 | `rustora-controller` Crate Boundary | Accepted |
| ADR-034 | Controller Reconciliation Runtime | Accepted |
| ADR-035 | Object Metadata Lifecycle | Accepted |
| ADR-036 | Secrets Before Encryption | Accepted |
| ADR-037 | Worker Stream Policy (CONN-08) | Accepted |

Acceptance of ADR-033, ADR-034, ADR-036, and ADR-037 does **not** authorize their implementation work packages.

## ODs approved by this record

| ID | Decision description | New status |
| :--- | :--- | :--- |
| OD-P3-01 | Native kind `Workload`, not Kubernetes `Pod` | Approved |
| OD-P3-02 | Distinct catalog groups/plurals/keys; no `platform.rustora.io/workloads` overload | Approved |
| OD-P3-03 | User/controller `Workload`; worker assignment `NodeWorkload` (`nodeworkloads`) | Approved |
| OD-P3-04 | Desired-state Phase 3 may proceed in parallel with 2D–2H; live execution stays 2D–2F | Approved |
| OD-P3-05 | New ADR-gated `rustora-controller` crate | Approved |
| OD-P3-06 | Co-locate controller manager in CP process, leader-only | Approved |
| OD-P3-07 | Explicit `nodeName` only until Phase 4 | Approved |
| OD-P3-08 | Defer Secret APIs | Approved |
| OD-P3-09 | Include ConfigMap APIs; mount waits Gate 2F | Approved |
| OD-P3-10 | Status subresource; generation++ only on spec change | Approved; WP-P3-01 limited approval retained |
| OD-P3-11 | Add `ownerReferences` and `deletionTimestamp`; honor `finalizers` | Approved; WP-P3-01 limited approval retained |
| OD-P3-12 | Keep `--grpc-bind` loopback | Approved |
| OD-P3-13 | OpenAPI documents HTTP 501 on unimplemented worker routes | Approved |
| OD-P3-14 | No long-lived worker watch until ADR-037 | Approved |
| OD-P3-15 | StatefulSet identity only; no CSI claims | Approved |
| OD-P3-16 | Probe specs + injected condition tests only | Approved |
| OD-P3-17 | Catalog plurals rejected on generic `/resources/{plural}` | Approved |
| OD-P3-18 | Unknown worker operations Deny | Approved |
| OD-P3-19 | Familiar controller names as native kinds under `*.rustora.io` | Approved |
| OD-P3-20 | Exit = typed desired-state APIs + controller recovery; not live execution | Approved |

## Approval scope and limitations

- Architecture decisions above are approved.
- WP-P3-02 may implement typed contracts, catalog, OpenAPI honesty, and contract tests.
- WP-P3-03 authorization hardening is not authorized.
- WP-P3-04 live typed handlers, CAS delete, and runtime generic-route cutoff after typed APIs ship remain unauthorized.
- Controllers, scheduler, CNI, CSI, Secret APIs, long-lived worker streams, and live execution remain unauthorized.
- Gate 2C.6 remains unchanged.
- No Kubernetes `/api/v1` or conformance claim is approved.
- UD-01 remains OPEN.

## Technical clarifications required before WP-P3-02 implementation

These clarifications do not change approved names or invariants. They fill implementation-critical gaps that ADR-032 left unspecified.

1. **Canonical operator paths.** Namespaced catalog resources use `/api/v1alpha1/namespaces/{namespace}/{plural}` and `/{name}`. Status contract path is `/{name}/status`. Cluster-scoped reserved `Node` uses `/api/v1alpha1/nodes` and `/api/v1alpha1/nodes/{name}` after Gate 2D.
2. **Worker paths remain ADR-025.** `/api/v1alpha1/nodes/{name}/workloads`, watch, and status continue to address assigned `NodeWorkload` objects. Those paths are not the user `Workload` catalog.
3. **WorkloadSpec.** Reuse existing `ContainerSpec` and `RestartPolicy`. Fields: `containers` (1..=32), `restartPolicy`, optional explicit `nodeName`. `NodeWorkloadSpec.deleted` is not copied onto `Workload` and is not a deletion SoT.
4. **WorkloadStatus.** `observedGeneration`, `phase`, and `conditions`. Unassigned objects remain `Pending`. Live `Running` is not claimed by WP-P3-02.
5. **NodeWorkload contract.** Distinct envelope: `nodes.rustora.io/v1alpha1`, kind `NodeWorkload`, existing `NodeWorkloadSpec` / `NodeWorkloadStatus`, WP-P3-01 `ObjectMeta`.
6. **Controller and ConfigMap kinds.** Catalog identity, paths, and keys are published. Full typed specs remain later work packages.
7. **List pagination contract.** `limit` default 500, maximum 1000, matching current REST bounds. `continue` is an opaque token in the typed contract. Runtime list handlers remain WP-P3-04.
8. **Generic CRUD cutoff.** Catalog reservation is implemented and tested in WP-P3-02. Live generic REST rejection of catalog plurals ships with typed APIs in WP-P3-04, matching ADR-032 acceptance criterion 3. Phase 1 generic `platform.rustora.io/workloads` remains until that cutoff.
9. **OpenAPI honesty.** Unimplemented worker register/heartbeat/workload/watch/status operations document HTTP 501. Typed catalog paths are published as contract definitions and are not documented as mounted runtime handlers.
10. **Secret.** Remains reserved and not enabled.

No material conflict required a new architecture decision.

## Work-package authorization

- **WP-P3-02:** Authorized
- **WP-P3-03 through WP-P3-14:** Unauthorized

## WP-P3-03 through WP-P3-06 implementation authorization (2026-12-22) [Append-Only]

Historical WP-P3-02-only authorization above is retained. The later user master execution prompt explicitly authorized sequential implementation of WP-P3-03, WP-P3-04, WP-P3-05, and WP-P3-06. WP-P3-07 and later remain unauthorized.

WP-P3-03 is accepted with evidence in `WP_P3_03_WORKER_AUTHORIZATION_HARDENING_REPORT.md`. The next authorized package is WP-P3-04.
