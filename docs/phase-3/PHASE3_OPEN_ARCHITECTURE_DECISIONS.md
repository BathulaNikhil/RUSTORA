# RUSTORA — Phase 3 Open Architecture Decisions

- **Date:** 2026-12-22
- **Package:** WP-P3-00; OD-P3-10/11 refined by WP-P3-00A; WP-P3-01 limited approval; Phase 3 architecture approval 2026-12-22
- **Status:** **OD-P3-01..20 APPROVED.** WP-P3-01 historical limited approvals for OD-P3-10/11 are retained.
- **Owner:** Principal Architect
- **Source:** `main` @ `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Companion ADRs:** ADR-031..037 **Accepted**. Implementation WPs remain independently authorized.

WP-P3-02 is authorized. WP-P3-03 is accepted with evidence. WP-P3-04 through WP-P3-06 are authorized by the 2026-12-22 master execution prompt. WP-P3-07 and later remain unauthorized. See `PHASE3_ARCHITECTURE_APPROVAL_RECORD.md`.

**Append 2026-12-22:** The later master completion prompt authorized WP-P3-07 through WP-P3-14. OD-P3-08 Secret deferral is unchanged. OD-P3-20 exit remains typed desired-state APIs plus controller recovery, not live execution.

Do not invent `UD-01`. Native APIs stay `*.rustora.io`.

---

## Disposition index

| ID | Proposed disposition | Status | User approval required | Primary ADR |
| :--- | :--- | :--- | :---: | :--- |
| OD-P3-01 | Native kind `Workload`, not Kubernetes `Pod` | APPROVED | Recorded 2026-12-22 | ADR-031, ADR-032 |
| OD-P3-02 | Distinct catalog groups/plurals/keys; no `platform.rustora.io/workloads` overload | APPROVED | Recorded 2026-12-22 | ADR-032 |
| OD-P3-03 | User/controller `Workload`; worker assignment `NodeWorkload` (`nodeworkloads`) | APPROVED | Recorded 2026-12-22 | ADR-032 |
| OD-P3-04 | Desired-state Phase 3 may proceed in parallel with 2D–2H; live execution stays 2D–2F | APPROVED | Recorded 2026-12-22 | ADR-031 |
| OD-P3-05 | New ADR-gated `rustora-controller` crate | APPROVED | Recorded 2026-12-22 | ADR-033 |
| OD-P3-06 | Co-locate controller manager in CP process, leader-only | APPROVED | Recorded 2026-12-22 | ADR-033 |
| OD-P3-07 | Explicit `nodeName` only until Phase 4 | APPROVED | Recorded 2026-12-22 | ADR-031 |
| OD-P3-08 | Defer Secret APIs | APPROVED | Recorded 2026-12-22 | ADR-036 |
| OD-P3-09 | Include ConfigMap APIs; mount waits Gate 2F | APPROVED | Recorded 2026-12-22 | ADR-032 |
| OD-P3-10 | Status subresource; generation++ only on spec change | APPROVED | WP-P3-01 limited approval retained; Phase 3 approval 2026-12-22 | ADR-035 |
| OD-P3-11 | Add `ownerReferences` and `deletionTimestamp`; honor `finalizers` | APPROVED | WP-P3-01 limited approval retained; Phase 3 approval 2026-12-22 | ADR-035 |
| OD-P3-12 | Keep `--grpc-bind` loopback | APPROVED | Recorded 2026-12-22 | ADR-031 |
| OD-P3-13 | OpenAPI documents HTTP 501 on unimplemented worker routes | APPROVED | Recorded 2026-12-22 | ADR-032 |
| OD-P3-14 | No long-lived worker watch until ADR-037 | APPROVED | Recorded 2026-12-22 | ADR-037 |
| OD-P3-15 | StatefulSet identity only; no CSI claims | APPROVED | Recorded 2026-12-22 | ADR-032 |
| OD-P3-16 | Probe specs + injected condition tests only | APPROVED | Recorded 2026-12-22 | ADR-031 |
| OD-P3-17 | Catalog plurals rejected on generic `/resources/{plural}` | APPROVED | Recorded 2026-12-22 | ADR-032 |
| OD-P3-18 | Unknown worker operations Deny | APPROVED | Recorded 2026-12-22 | ADR-025 review |
| OD-P3-19 | Familiar controller names as native kinds under `*.rustora.io` | APPROVED | Recorded 2026-12-22 | ADR-032 |
| OD-P3-20 | Exit = typed desired-state APIs + controller recovery; not live execution | APPROVED | Recorded 2026-12-22 | ADR-031 |

---

## OD-P3-01 — Native Workload versus Pod naming

1. **Problem.** Roadmap Phase 3 says “Pod and workload models.” Shipping `kind: Pod` before UD-01 would look like Kubernetes compatibility.
2. **Evidence.** ADR-003 approved direction, exact release pending. ADR-014 native `*.rustora.io` separated from `/api/v1`. Source has no Pod type. `Keyspace` empty group → `core` does not authorize Pod keys.
3. **Recommended decision.** Native execution kind is `Workload`. Do not use `Pod`.
4. **Alternatives.** Use `Pod` on native paths (rejected: honesty). Wait for UD-01 and implement Kubernetes Pod (rejected as Phase 3 default). Native synonym such as `Unit` (rejected: roadmap and Phase 2 types already say workload).
5. **Security.** Avoids a fake Kubernetes authz surface and client confusion.
6. **Compatibility.** No Kubernetes API claim. Discovery stays `unverified-foundation`.
7. **Dependencies.** UD-01; ADR-003/014.
8. **Consequences.** Docs and APIs use `Workload`. Future compatibility layer may map later.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-02 — API groups, plurals, and etcd key prefixes

1. **Problem.** Three current “workloads” names: generic `platform.rustora.io/workloads`; unimplemented Phase 2 key `nodes.rustora.io/workloads`; worker authz plural `nodeworkloads`.
2. **Evidence.** `rest.rs` hardcodes `platform.rustora.io`. `PHASE2_API_AND_PROTOCOL_CONTRACTS.md` NodeWorkload key unimplemented. `worker_authz.rs` / OpenAPI worker paths. ADR-007/019 keyspace.
3. **Recommended decision.** Catalog in ADR-032. User `workloads.rustora.io/workloads`. Assignment `nodes.rustora.io/nodeworkloads`. Do not persist Phase 3 objects under Phase 1 generic keys.
4. **Alternatives.** Keep Phase 1 generic plural (rejected: untyped status forgery). Keep Phase 2 plural `workloads` (rejected: meaning collision). Kubernetes groups (rejected: UD-01).
5. **Security.** One key per object; RBAC resource strings match catalog.
6. **Compatibility.** Native groups only.
7. **Dependencies.** Gate 2D before live Node objects; Phase 2 contract revision of unimplemented keys.
8. **Consequences.** Phase 2 unimplemented key plural is proposed to change to `nodeworkloads` before any persistence.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-03 — User-facing Workload versus worker-facing NodeWorkload

1. **Problem.** Controllers need a user object. Workers already have NodeWorkload types and mTLS routes.
2. **Evidence.** `node.rs` `NodeWorkloadSpec`/`NodeWorkloadStatus`. Worker routes 501. ADR-022/025.
3. **Recommended decision.** Operators/controllers own `Workload`. Assigned execution unit is `NodeWorkload`. Worker HTTPS paths stay ADR-025 `/nodes/{name}/workloads*` and serve assigned NodeWorkload objects.
4. **Alternatives.** One object for both (rejected: mixes tenant CRUD with node assignment). Rename worker HTTP paths now (not required; ADR-025 paths already mounted).
5. **Security.** Workers never write Workload spec. Status self-scoped.
6. **Compatibility.** No Kubernetes Pod/Node binding claim.
7. **Dependencies.** Gate 2D for live worker list/status. Phase 4 for scoring.
8. **Consequences.** Controllers copy observed assignment status upward.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-04 — Phase 2 Gates 2D–2H sequencing

1. **Problem.** Phase 2 exit is unmet. Phase 3 could wait for 2D–2H, run in parallel, or silently absorb them.
2. **Evidence.** Worker 501; CRI trait stub; no NodeHealthController. Gate 2C.6 accepted with limitations. Roadmap Phase 2 exit unmet.
3. **Recommended decision.** Do not absorb 2D–2H into Phase 3. Phase 3 may implement desired-state APIs/controllers on etcd after ADR approval. Live execution stays Gates 2D–2F. 2G telemetry and 2H multi-node reliability stay Phase 2 close-out.
4. **Alternatives.** Finish 2D–2H first (viable, not required for honest desired-state work). Absorb into Phase 3 (rejected).
5. **Security.** Worker identity and 501 stubs remain until Gate 2D.
6. **Compatibility.** No live-execution or conformance claim.
7. **Dependencies.** Gates 2D–2H remain Phase 2.
8. **Consequences.** Phase 3 tests cannot use container-run as evidence until 2E/2F.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-05 — `rustora-controller` crate boundary

1. **Problem.** No controller crate. ADR-013 requires an ADR to add one.
2. **Evidence.** `Cargo.toml` has no `rustora-controller`. ADR-013/018/022.
3. **Recommended decision.** After ADR-033 approval, add `crates/rustora-controller` with StateStore deps only.
4. **Alternatives.** Controllers in `rustora-api` (rejected). Controllers only in `main.rs` (rejected). Per-controller crates (rejected).
5. **Security.** Agent still cannot depend on state/controller.
6. **Compatibility.** Internal crate; no public API by itself.
7. **Dependencies.** ADR-013 review; WP-P3-05 unauthorized until approval.
8. **Consequences.** Cargo.toml unchanged in WP-P3-00.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-06 — Controller placement and packaging

1. **Problem.** Separate controller process vs co-located manager.
2. **Evidence.** Leader election already in CP process. UD-11 OPEN.
3. **Recommended decision.** Co-locate in `apps/rustora-control-plane`, leader-only. Separate binary deferred.
4. **Alternatives.** Separate process now (deferred: packaging open). Active-active (rejected).
5. **Security.** In-process trust boundary; named controller audit identity.
6. **Compatibility.** No packaging claim.
7. **Dependencies.** UD-11; ADR-019 election.
8. **Consequences.** Followers do not run active controllers.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-07 — Explicit `nodeName` before Phase 4 scheduling

1. **Problem.** Assignment without a scheduler.
2. **Evidence.** P2-LIM-04; Phase 4 not started. `NodeWorkloadSpec.nodeName` required in types.
3. **Recommended decision.** Explicit `nodeName` only. No filter/score. Unassigned Workloads stay Pending.
4. **Alternatives.** Minimal random placement (rejected: Phase 4 leakage). Wait for Phase 4 before any assignment records (rejected: desired-state can record explicit assignment).
5. **Security.** Authorized operator assignment; node existence checked when Gate 2D exists.
6. **Compatibility.** No scheduler claim.
7. **Dependencies.** Phase 4; Gate 2D for real nodes.
8. **Consequences.** No automatic placement in Phase 3.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-08 — Secrets deferral before encryption

1. **Problem.** Roadmap includes Secrets; encryption is Phase 8.
2. **Evidence.** No Secret kind. P2-LIM-07. ADR-007 etcd SoT. ADR-029 PG is audit only.
3. **Recommended decision.** Defer Secret APIs unless user RISK-ACCEPTs plaintext etcd Secrets with compensating controls, or Phase 8 encryption is approved.
4. **Alternatives.** Ship Secrets now with redaction only (not selected). Store Secrets in PostgreSQL (forbidden). Block all Phase 3 until encryption (rejected).
5. **Security.** Avoids premature secret distribution.
6. **Compatibility.** No Kubernetes Secret claim.
7. **Dependencies.** Phase 8; WP-P3-13 remains unauthorized.
8. **Consequences.** Phase 3 exit does not require Secrets under this proposal.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-09 — ConfigMap inclusion and execution boundaries

1. **Problem.** ConfigMaps are roadmap Phase 3; mounting needs runtime.
2. **Evidence.** No ConfigMap kind. ContainerSpec has env map only.
3. **Recommended decision.** Include ConfigMap APIs. Same-namespace refs. Container mount waits Gate 2F. ConfigMaps are not Secrets.
4. **Alternatives.** Defer ConfigMaps with Secrets (rejected: non-secret config can be desired-state). Mount without 2F (rejected: live execution claim).
5. **Security.** Cross-ns 403; do not store secret values.
6. **Compatibility.** Native `config.rustora.io`.
7. **Dependencies.** Gate 2F for mount; WP-P3-12.
8. **Consequences.** API lifecycle can be tested without CRI.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-10 — Spec/status separation and generation semantics

1. **Decision statement.** Catalog kinds use a status subresource. `generation` starts at 1 and increments only when spec changes. `observedGeneration` is valid in `0..=generation`.
2. **Problem.** Generic PUT always increments generation (`rest.rs` ~1083). Caller status may persist. Controllers cannot tell spec changes from status writes.
3. **Existing repository evidence.** ADR-014 envelope. Tech spec §6. `Condition.observedGeneration` and `NodeWorkloadStatus.observedGeneration` are `u64`. Generic REST increments generation on every PUT. No status subresource exists.
4. **Recommended option.** Adopt Proposed ADR-035 §3.6. Core helpers only in WP-P3-01; API/CAS enforcement in WP-P3-04.
5. **Alternatives considered.** Keep generic generation++ (rejected: hot loops). Status as etcd sub-key (deferred). Saturating increment on overflow (rejected: silent stall). Allow `observedGeneration > generation` (rejected: false Ready).
6. **Exact contract.**
   - Initial generation: 1.
   - Spec change: +1, checked; `u64::MAX` overflow errors.
   - Status-only / labels-only / annotations-only / owner-only / finalizer-only / RV-only: generation unchanged.
   - Combined spec+metadata: increment once.
   - Catalog main-path spec+status combined write: rejected; status uses subresource.
   - `observedGeneration = 0`: valid, not yet observed.
   - `observedGeneration < generation`: valid stale observation.
   - `observedGeneration > generation`: reject.
   - Core cannot enforce history-dependent increments. WP-P3-01 implements `next_generation` and `validate_observed_generation` only.
7. **Security implications.** Status writers are controllers or assigned nodes, not arbitrary updaters. Generation is server-computed.
8. **Compatibility implications.** Additive native semantics. Not a Kubernetes claim. Generic Phase 1 PUT may keep old increment behavior until catalog cutoff.
9. **Implementation dependencies.** Proposed ADR-035 approval; WP-P3-01 authorization for core helpers; WP-P3-04 for API/CAS.
10. **Acceptance criteria.** WP-P3-01: P3-C26, P3-C27. Later: P3-C03, P3-REC-06.
11. **Consequences of deferral.** Controllers hot-loop on status writes; Ready can lie; WP-P3-01 remains blocked.
12. **Approval status.** **APPROVED FOR WP-P3-01** on 2026-12-22. Core helpers only. API status-subresource enforcement remains WP-P3-04. Unrelated ODs remain Proposed.

13. **Phase 3 architecture approval (2026-12-22) [Append-Only].** OD-P3-10 is **APPROVED** as part of the Phase 3 architecture approval. The WP-P3-01 limited approval and its historical scope remain unchanged. API status-subresource enforcement remains later work. See `PHASE3_ARCHITECTURE_APPROVAL_RECORD.md`.

## OD-P3-11 — ObjectMeta ownerReferences, deletionTimestamp, finalizers

1. **Decision statement.** Add `ownerReferences` and `deletionTimestamp`; validate `finalizers`; deletion lifecycle enforcement remains API/persistence work.
2. **Problem.** `finalizers` unused. No `ownerReferences` or `deletionTimestamp`. Delete is hard. WP-P3-01 was blocked by missing field/limit contracts.
3. **Existing repository evidence.** `resource.rs` `ObjectMeta` has `finalizers` only. `createdAt` uses `jiff::Timestamp`. `uid` is `Uuid`. Name uses DNS subdomain; namespace uses DNS label. `NodeWorkloadSpec.deleted` exists and must not become a second deletion SoT.
4. **Recommended option.** Adopt Proposed ADR-035 §§3.1–3.5 and §3.7.
5. **Alternatives considered.** Keep hard delete (rejected). Immediate GC without owners (rejected). Copy Kubernetes cross-scope ownership (excluded for Phase 3). Store namespace on each owner reference (rejected). Omit `blockOwnerDeletion` (rejected). Treat missing new JSON fields as errors (rejected: breaks legacy objects).
6. **Exact contract.**
   - `OwnerReference { apiVersion, kind, name, uid, controller=false, blockOwnerDeletion=false }`, camelCase, no namespace field.
   - Same-namespace namespaced ownership; cluster-to-cluster only; cross-namespace and cross-scope rejected.
   - Max 16 owner references; at most one `controller=true`.
   - Duplicate `uid` or `(apiVersion, kind, name)` rejected.
   - Owner `uid` immutable for a given identity; controller change only before deletion.
   - Finalizers: DNS subdomain, max length 253, max count 16, no empty/duplicates; deserialize remains lenient for legacy readability; write validation applies on create/update.
   - After deletion starts: finalizers may be removed, not added; ownerReferences frozen; spec frozen.
   - `deletionTimestamp: Option<jiff::Timestamp>`; clients cannot set or clear it; immutable once set.
   - Concurrent delete vs finalizer removal resolved by CAS, not clocks.
   - WP-P3-01: types, defaults, serde, validators. WP-P3-04: RBAC, HTTP delete, etcd CAS.
7. **Security implications.** Reject spoofed/cross-namespace owners. Authorize finalizer removal. Clients cannot forge deletion timestamps. Core validation is not authorization.
8. **Compatibility implications.** Additive camelCase fields. Legacy objects without new fields deserialize. Not a Kubernetes metadata claim.
9. **Implementation dependencies.** ADR-035 approval; WP-P3-01 authorization; WP-P3-04 for lifecycle enforcement.
10. **Acceptance criteria.** WP-P3-01: P3-C23, P3-C24, P3-C25, P3-C28, P3-C29, P3-C30. Later: P3-C05, P3-C13, P3-REC-07.
11. **Consequences of deferral.** Controllers cannot own children; deletes orphan future runtime objects; WP-P3-01 remains blocked.
12. **Approval status.** **APPROVED FOR WP-P3-01** on 2026-12-22. Core metadata types and validators only. HTTP/etcd deletion remains WP-P3-04. Unrelated ODs remain Proposed.

13. **Phase 3 architecture approval (2026-12-22) [Append-Only].** OD-P3-11 is **APPROVED** as part of the Phase 3 architecture approval. The WP-P3-01 limited approval and its historical scope remain unchanged. HTTP/etcd deletion remains later work. See `PHASE3_ARCHITECTURE_APPROVAL_RECORD.md`.

## OD-P3-12 — External gRPC mTLS scope

1. **Problem.** ADR-025 labels external gRPC mTLS as leftover “Phase 3” transport. Product Phase 3 is workload APIs.
2. **Evidence.** `--grpc-bind` loopback guard. P2-LIM-01. ADR-022 HTTPS+mTLS worker path.
3. **Recommended decision.** Keep gRPC loopback in product Phase 3. Do not open external gRPC mTLS unless separately authorized.
4. **Alternatives.** Implement external gRPC mTLS inside product Phase 3 (rejected unless user expands scope).
5. **Security.** Avoids plaintext cross-node gRPC.
6. **Compatibility.** Workers stay HTTPS+mTLS.
7. **Dependencies.** Leftover transport track; UD-13 if proto is served later.
8. **Consequences.** No gRPC bind change in Phase 3 WPs.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-13 — OpenAPI documentation of worker 501 routes

1. **Problem.** OpenAPI documents 200; runtime returns 501.
2. **Evidence.** `platform.openapi.yaml` worker list 200. `worker_routes.rs` 501. ADR-014 honesty.
3. **Recommended decision.** OpenAPI must document 501 until handlers exist.
4. **Alternatives.** Leave 200 “future success” (rejected). Implement handlers in WP-P3-00 (unauthorized).
5. **Security.** 501 only after authz; unauthenticated never 501.
6. **Compatibility.** Contract honesty.
7. **Dependencies.** WP-P3-02; Gate 2D to rewrite when live.
8. **Consequences.** OpenAPI change is implementation-WP work, not this docs WP.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-14 — CONN-08 and worker streaming

1. **Problem.** Long-lived worker watch would outlive request-level revoke.
2. **Evidence.** ADR-030 CONN-08. Watch route 501. OpenAPI describes SSE watch.
3. **Recommended decision.** No long-lived worker watch until ADR-037 is approved and implemented. Interim after Gate 2D: list polling.
4. **Alternatives.** SSE with auth only at start (rejected). TCP kill (not reopened). Permanent 501 (not product end-state).
5. **Security.** Revoke fail-closed; no TCP-kill claim; L-03 unchanged.
6. **Compatibility.** OpenAPI must not advertise live watch 200 while 501/polling.
7. **Dependencies.** ADR-030; Gate 2D.
8. **Consequences.** ADR-022 planned SSE remains deferred.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-15 — StatefulSet identity versus actual CSI storage

1. **Problem.** StatefulSet roadmap item vs Phase 6 CSI.
2. **Evidence.** No StatefulSet type. CSI absent. P2-LIM-03.
3. **Recommended decision.** Identity/ordinals only. No volume execution claims. Reserved unused `serviceName` allowed if locked later; DNS is Phase 5.
4. **Alternatives.** Defer StatefulSet entirely (not selected). Implement CSI (forbidden in Phase 3).
5. **Security.** No storage credential path.
6. **Compatibility.** No PVC/CSI claim.
7. **Dependencies.** Phase 5/6; WP-P3-11.
8. **Consequences.** Tests prove unique ordinals only.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-16 — Probe specifications versus actual runtime execution

1. **Problem.** Probes are roadmap Phase 3; execution needs Gate 2F.
2. **Evidence.** ContainerSpec has no probes. CRI stub.
3. **Recommended decision.** Probe spec bounds and injected condition tests only. No live probe claims.
4. **Alternatives.** Defer probe fields (weaker API completeness). Execute probes with mock CRI in production (forbidden).
5. **Security.** Exec probe commands bounded if specified.
6. **Compatibility.** No live health-check claim.
7. **Dependencies.** Gate 2F; WP-P3-14.
8. **Consequences.** Ready from injected results is labeled non-CRI.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-17 — Generic CRUD catalog cutoff

1. **Problem.** Generic `/resources/{plural}` accepts any kind and caller status.
2. **Evidence.** Phase 1 tests persist untyped `workloads`. ADR-014 typed envelope intent.
3. **Recommended decision.** Once a plural is catalogued, generic routes reject it.
4. **Alternatives.** Keep dual surface (rejected: R-P3-01). Cut off all generic REST immediately (rejected: Phase 1 objects still exist).
5. **Security.** Prevents status forgery and admission bypass.
6. **Compatibility.** Generic non-catalog plurals remain Phase 1.
7. **Dependencies.** WP-P3-02/04.
8. **Consequences.** Phase 1 `workloads` tests must migrate when cutoff ships.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-18 — Unknown worker-operation authorization behavior

1. **Problem.** Unknown worker ops default to `ListWorkloads`.
2. **Evidence.** `worker_authz.rs` `unwrap_or(ListWorkloads)`.
3. **Recommended decision.** Deny unknown worker operations.
4. **Alternatives.** Keep fallthrough (rejected). Map unknown to 501 after allowing ListWorkloads (rejected: wrong authz).
5. **Security.** Fail closed; Gate 2C.6 tests must stay green.
6. **Compatibility.** No new worker routes.
7. **Dependencies.** WP-P3-03; ADR-025 review.
8. **Consequences.** Source remains defective until WP-P3-03 is authorized and implemented.
9. **User approval.** Required. Status: PROPOSED.
10. **Implementation note (2026-12-22, append-only).** OD-P3-18 is approved. WP-P3-03 implemented unknown-operation Deny. Historical Proposed text above is retained.

## OD-P3-19 — Native controller resource naming

1. **Problem.** Familiar names vs Kubernetes honesty.
2. **Evidence.** Roadmap uses Deployment/StatefulSet/DaemonSet/Jobs. UD-01 OPEN. ADR-014.
3. **Recommended decision.** Use familiar names ReplicaSet, Deployment, StatefulSet, DaemonSet, Job, CronJob as **native kinds** under `apps.rustora.io` / `batch.rustora.io`. Not Kubernetes groups or `/apis/apps/v1`.
4. **Alternatives.** Native synonyms only (ReplicaController, etc.) (not selected: extra translation). Kubernetes groups now (rejected).
5. **Security.** RBAC strings match native groups.
6. **Compatibility.** Name resemblance is not conformance.
7. **Dependencies.** UD-01; ADR-032.
8. **Consequences.** Docs must say native kinds, not Kubernetes APIs.
9. **User approval.** Required. Status: PROPOSED.

## OD-P3-20 — Phase 3 exit criteria

1. **Problem.** Roadmap exit is “workload lifecycle and controller recovery tests pass.” That can be misread as live execution.
2. **Evidence.** No controllers. Worker 501. CRI stub. Phase 2 exit unmet.
3. **Recommended decision.** Phase 3 exit = typed API lifecycle + desired vs observed + generation/RV + etcd consistency + leader fencing + ReplicaSet convergence + restart/compaction recovery + namespace isolation + mutation audit + retry + cross-platform regression + honest non-claims. Live container execution is not Phase 3 evidence until 2D–2F.
4. **Alternatives.** Require live execution for Phase 3 close (rejected unless user also requires Gates 2D–2F complete first). Close on documentation only (rejected).
5. **Security.** Gate 2C.6 regression remains required.
6. **Compatibility.** No Kubernetes conformance claim.
7. **Dependencies.** OD-P3-04; acceptance matrix.
8. **Consequences.** Phase 3 can close on etcd controller evidence with explicit live-execution non-claim.
9. **User approval.** Required. Status: PROPOSED.

---

## Phase 3 architecture approval (2026-12-22) [Append-Only]

Historical body text that still says `Status: PROPOSED` is retained as the pre-approval record. Current status is the disposition index above and `PHASE3_ARCHITECTURE_APPROVAL_RECORD.md`.

## Phase 3 ADRs

| ID | File | Status |
| :--- | :--- | :--- |
| ADR-031 | `docs/architecture/adrs/ADR-031-phase-3-decision-lock.md` | Accepted (2026-12-22) |
| ADR-032 | `docs/architecture/adrs/ADR-032-native-workload-model-and-api-catalog.md` | Accepted (2026-12-22) |
| ADR-033 | `docs/architecture/adrs/ADR-033-controller-crate-boundary.md` | Accepted (2026-12-22) |
| ADR-034 | `docs/architecture/adrs/ADR-034-controller-reconciliation-runtime.md` | Accepted (2026-12-22) |
| ADR-035 | `docs/architecture/adrs/ADR-035-object-metadata-lifecycle.md` | Accepted (WP-P3-01 history retained) |
| ADR-036 | `docs/architecture/adrs/ADR-036-secrets-before-encryption.md` | Accepted (2026-12-22; Secrets deferred) |
| ADR-037 | `docs/architecture/adrs/ADR-037-worker-stream-policy.md` | Accepted (2026-12-22; streams unimplemented) |

## Append-only reviews recorded

- ADR-013 R1 controller crate boundary
- ADR-014 R1 typed contracts and 501 honesty
- ADR-021 R1 Event Engine not SoT
- ADR-022 R1 controller and agent boundaries
- ADR-025 R1 assignment/status authorization
- ADR-030 R1 CONN-08 stream policy pointer to Proposed ADR-037

## Existing OPEN Phase 0 items that still constrain Phase 3

UD-01 Kubernetes freeze; UD-02/03 OS/runtime matrices; UD-06 etcd operations; UD-08 workload identity; UD-11 packaging; UD-13 protobuf governance; UD-10 license (release, not design).
