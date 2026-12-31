# Gate 2D Preflight Blocker Report

- **Date:** 2026-12-22
- **Re-inspection:** 2026-12-22, after the same Gate 2D implementation prompt was re-issued
- **Branch:** `main`
- **HEAD:** `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Work package:** Phase 2 — Gate 2D only
- **Implementation:** **STOPPED before source changes**
- **Verdict:** **`GATE_2D_NOT_ACCEPTED`**
- **Reason:** Essential Gate 2D contracts are missing, conflicting, or incomplete. Implementation would require inventing architecture.

This report is the mandatory preflight stop required by the Gate 2D authorization. No Gate 2D production handlers, NodeHealth controller, OpenAPI success contracts, or tests were implemented.

---

## 1. Baseline recorded before the stop

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |
| Working tree | Dirty. Existing Phase 3 and earlier uncommitted work preserved. No reset, clean, stash, or discard. |
| Rust toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`, pinned `rust-toolchain.toml` channel `1.100.1` |
| Phase 3 baseline | `PHASE3_COMPLETE_WITH_APPROVED_DEFERMENTS` |
| Gate 2C.6 | `GATE_2C_6_ACCEPTED_WITH_LIMITATIONS` |
| Prior Gate 2D report | `GATE_2D_NOT_COMPLETE` (`docs/phase-2/GATE_2D_NODE_REGISTRATION_REPORT.md`) |

Workspace crates inspected:

`rustora-core`, `rustora-observability`, `rustora-security`, `rustora-events`, `rustora-state`, `rustora-adapters`, `rustora-api`, `rustora-controller`, `rustora-node-agent`, `rustora-control-plane`, `rustora-agent`, `rustora-cli`, `tests`.

Existing modified files and untracked files at inspection time were the dirty Phase 3 / Gate 2C.6 / Phase 2 close-out tree already present before this Gate 2D task. This task added only this preflight report and the matching final-report stop record.

---

## 2. Current source truth

| Surface | Current state |
| :--- | :--- |
| `PUT /api/v1alpha1/nodes/{name}/register` | Mounted; mTLS authn/authz first; authorized callers still receive HTTP **501** (`GATE_2D_DEFERRED`) |
| `POST /api/v1alpha1/nodes/{name}/heartbeat` | Same 501 boundary |
| Workload list / watch / status | Remain 501; Gate 2E/2F |
| Operator `GET /api/v1alpha1/nodes` and `GET /api/v1alpha1/nodes/{name}` | Documented in OpenAPI; **not mounted** as typed handlers |
| Catalog `Node` | Reserved at `/rustora/v1/nodes.rustora.io/nodes/cluster/{name}`; **`enabled: false`** |
| `NodeHealthController` | Does not exist |
| Node-agent `client.rs` / `heartbeat.rs` | Absent. Present modules: `config`, `credentials`, `daemon`, `diagnostics`, `executor`, `state` |
| Phase 2 models | `NodeSpec`, `NodeStatus`, `NodeRegistrationInput`, `NodeHeartbeatInput`, `NodeHeartbeatResponse` exist in `rustora-core/src/node.rs` |
| Phase 3 inventory | `NodeRecord` in `daemonset.rs` is a separate fixture/eligibility shape |

Unauthenticated callers still cannot reach the 501 handlers. Gate 2C.5/2C.6 identity, self-scope, revocation, and OIDC/RBAC behavior were not changed.

---

## 3. Contracts that are sufficient

These approved contracts can be reused later. They do **not** close the gaps in §4.

| Concern | Approved source | Evidence |
| :--- | :--- | :--- |
| Node name validation | RFC 1123 DNS subdomain; no silent case folding | `validate_rfc1123_node_name`, ADR-023 §3.1 |
| Certificate identity | `CN=system:node:<name>`, SPIFFE URI `spiffe://rustora.local/node/<node-uid>` | ADR-023 §3.1 |
| Worker self-scope | `principal.subject == system:node:{name}` plus claimed `node_uid` | ADR-023 §3.4, ADR-025, Gate 2C.5 WP4 |
| Directory until Node registry | `IssuedCertificateRecord` + Issued enrollment | ADR-025 §3.2 |
| etcd key for Worker Node | `/rustora/v1/nodes.rustora.io/nodes/cluster/<node-name>` with CAS | Phase 2 API contracts §2; ADR-032 |
| etcd remains authoritative | Workers never access etcd | ADR-007, ADR-019, ADR-022 |
| Heartbeat timing bounds | `heartbeat_interval_secs` `1..=300` default `10`; `heartbeat_grace_secs` `>= 3 * interval` default `40` | Phase 2 API contracts §5; agent config already enforces interval |
| Domain phases | `Pending`, `Ready`, `NotReady`, `Unknown`, `Revoked` | Phase 2 API contracts §3; `NodePhase` |
| Canonical errors | `ApiErrorResponse` | Phase 2 API contracts §5; ADR-014 |
| Follower REST vs leader controllers | Followers may serve REST CRUD; controllers are leader-only and fenced | ADR-034 §3.2 |
| Workload routes stay out of Gate 2D business success | Watch remains 501 until ADR-037 bounds; workload execution is Gate 2F | ADR-025, ADR-031, ADR-037 |

---

## 4. Essential decisions that block implementation

Each item below is required by the Gate 2D preflight list. None may be invented by the implementer.

### G2D-PRE-01 — NodeHealth / readiness transition rules conflict with Gate 2D scope

**Status:** Conflicting approved texts; no Gate 2D-specific health policy.

Approved Phase 2 API contract (`PHASE2_API_AND_PROTOCOL_CONTRACTS.md` §3):

- `Ready` = fresh heartbeat **and** `RuntimeReady == True` **and** `Ready == True`
- `NotReady` = fresh heartbeat but worker-reported `RuntimeReady`/`Ready` is false (containerd or pressure)
- `Unknown` = stale heartbeat, set by leader-elected `NodeHealthController`

Conflicting Gate 2D plan / test strategy:

- `PHASE2_IMPLEMENTATION_PLAN.md` exit: missed heartbeat `Ready -> NotReady -> Unknown`
- `PHASE2_TEST_STRATEGY.md`: `Pending -> Ready -> NotReady -> Unknown -> Ready`

Current Gate 2D authorization:

- Health must not be trusted from a worker-supplied boolean
- Do not introduce container runtime state (Gate 2E/2F)
- Do not introduce host pressure metrics (Gate 2G)
- Use approved domain terminology, not a second vocabulary

**Impact:** A heartbeat-only `Ready`/`Unknown` machine would rewrite the approved Ready definition. Implementing `RuntimeReady`/`Ready`/`pressure` conditions would start Gate 2E/2G. The implementer cannot choose either path.

**Smallest decision needed:** A Principal Architect lock that states, for Gate 2D only:

1. Which phases Gate 2D may set (`Pending` / heartbeat-fresh / stale / `Revoked`).
2. Whether `RuntimeReady`, `Ready`, and pressure conditions are ignored, stored as untrusted observations, or deferred.
3. Whether stale heartbeat yields `Unknown` (API contract) or the plan’s `NotReady` then `Unknown`.
4. Whether a valid heartbeat restores which phase.

### G2D-PRE-02 — Authoritative Node persistence envelope is unspecified

**Status:** Two live models; catalog Node remains disabled.

- Phase 2 persistable models: `NodeSpec` + `NodeStatus` (`node.rs`), including `node_uid`, capacity, allocatable, conditions, `last_heartbeat_time`.
- Phase 3 DaemonSet eligibility reads `NodeRecord` (`metadata`/`spec.unschedulable`/`status.phase`) from catalog kind `Node`.
- ADR-032 reserves the Node key for Gate 2D and leaves catalog `Node` disabled. It does not lock the JSON envelope, `apiVersion`/`kind`, or `ObjectMeta` lifecycle.
- OpenAPI `GET /nodes` returns generic `ResourceListResponse` / `ResourceEnvelopeOutput`, not `NodeSpec`/`NodeStatus` or `NodeRecord`.

**Impact:** Writing the wrong envelope would break DaemonSet inventory or violate the Phase 2 node model. Enabling catalog `Node` is also an unapproved Phase 3 contract change unless explicitly locked for Gate 2D.

**Smallest decision needed:** One authoritative stored object for the Node key, including metadata, spec, status, and DaemonSet read compatibility.

### G2D-PRE-03 — Registration and heartbeat success API contracts are incomplete

**Status:** Request schemas exist; success semantics do not.

OpenAPI `registerNode` and `submitNodeHeartbeat` currently document only `400`/`401`/`403`/`501`. There is:

- no `200`/`201` registration response schema
- no success mapping for heartbeat beyond the unused `NodeHeartbeatResponse` component
- no documented `404` unknown-node, `409` UID conflict, or `503` StateStore mapping for these operations

`node.proto` `NodeRecordResponse` exists for internal Protobuf, but Phase 2 worker transport is HTTPS+mTLS JSON, and gRPC remains loopback-only.

**Impact:** Implementing success codes, bodies, and error classes would be speculative.

**Smallest decision needed:** Lock register/heartbeat success status, response body, and error matrix (`400`/`401`/`403`/`404`/`409`/`503`) for HTTPS JSON.

### G2D-PRE-04 — Registration lifecycle, duplicate identity, deletion, and re-registration are incomplete

**Status:** Identity binding is approved; Node-object lifecycle is not.

Approved fragments:

- OpenAPI summary: register is idempotent reconnect
- ADR-023: conflicting live `node_name` with a different unrevoked `node_uid` is rejected at CSR time
- Gate 2C.6: a node name bound to a different `node_uid` requires administrator revoke
- ADR-023 §3.5 end-state: revoke updates `Node.status.phase = Revoked` (Node objects do not exist yet)

Missing:

- First registration create vs reconnect update rules
- Same name + same UID reconnect: which fields may change
- Same name + different UID: HTTP code and whether the Node object is consulted
- Whether revoke deletes the Node object, marks `Revoked`, or retains it until re-enroll
- Re-registration after revoke / re-enroll
- Node deletion API (none is documented)
- Whether registration requires a prior Issued enrollment / IssuedCertificateRecord, or may create the Node from the cert alone

**Impact:** Duplicate and re-registration behavior cannot be made deterministic without this lock. Silent identity replacement is forbidden, but the replacement-denial response and post-revoke path are unspecified.

**Smallest decision needed:** A closed registration state table covering create, reconnect, UID mismatch, unknown/unenrolled worker, revoke, and re-enroll.

### G2D-PRE-05 — Heartbeat payload vs Gate 2D mutation boundary is unresolved

**Status:** Approved heartbeat body includes fields this Gate 2D authorization forbids treating as health.

`NodeHeartbeatInput` requires `nodeUid`, `capacity`, `allocatable`, `conditions`, and optional `runningContainers`. Registration also requires `systemInfo`, labels, annotations, capacity, allocatable, and conditions.

Current authorization:

- Do not allow heartbeat to update unrelated node metadata or privileged health fields
- Do not introduce host CPU/memory/disk/pressure or runtime state
- Capacity/allocatable validation (`allocatable <= capacity`) is in the approved Phase 2 contract and is closer to Gate 2G

**Impact:** Persisting worker capacity/conditions now would implement telemetry/runtime surfaces. Ignoring required OpenAPI fields without a lock would change the published contract. Rejecting those fields would also change the published contract.

**Smallest decision needed:** For Gate 2D, state which heartbeat/registration fields are accepted, persisted, ignored, or rejected, and whether `allocatable <= capacity` is enforced now or deferred to Gate 2G.

### G2D-PRE-06 — Staleness evaluation, clock skew, and restart policy are only partially defined

**Status:** Numeric defaults exist; evaluation strategy is incomplete.

Defined:

- grace default `40s`, lower bound `3 * interval`
- timestamp source for Unknown: control-plane wall clock
- `NodeHealthController` is leader-elected and uses list/watch + compaction relist

Missing:

- clock-skew assumption for heartbeat freshness (certificate skew `60s` is not a heartbeat policy)
- handling of missing/invalid stored `last_heartbeat_time`
- whether health evaluation is periodic, request-triggered, or both
- server restart: whether nodes remain last-known phase until the controller runs, or immediately become `Unknown`
- whether register/heartbeat handlers themselves perform freshness transitions
- production source of `heartbeat_grace_secs` (control-plane config is not present)

The Gate 2D authorization says not to invent a production timeout if architecture has not approved one. The `40s` default is approved as a contract default, but the evaluation/restart/skew rules above are not.

**Impact:** Stale/recovery tests cannot be written against an approved state machine.

**Smallest decision needed:** Lock Gate 2D freshness evaluation: evaluator, period, restart behavior, skew, missing timestamp, and config source for grace.

### G2D-PRE-07 — Concurrent heartbeat, fencing, and NodeHealth write authority are incomplete

**Status:** Generic etcd CAS exists; Gate 2D write authority does not.

ADR-019 provides `MustNotExist` / `ExpectedVersion` CAS. ADR-034 says REST mutations do not require leadership, while controllers are leader-only and fenced.

Missing for Gate 2D:

- whether register/heartbeat writes are allowed on followers
- whether `NodeHealthController` stale transitions may race heartbeat CAS, and which write wins
- retry/backoff policy after CAS conflict
- whether heartbeat updates must merge status without clobbering spec/identity
- watch compaction recovery tests required by the Gate 2D plan

**Impact:** “Concurrent updates are safe” and “CAS/fencing guarantees are preserved” cannot be implemented without specifying winner/merge/fencing rules.

**Smallest decision needed:** Lock follower-vs-leader write authority, CAS merge rules, and controller-vs-heartbeat conflict handling.

### G2D-PRE-08 — Operator list/get Node API is documented but not contracted as a live typed surface

**Status:** Phase 2 Gate 2D plan includes list/get nodes. OpenAPI documents them. Runtime does not mount them. Catalog Node is disabled. Generic `/resources/nodes` is not an approved typed Node API after catalog reservation.

**Impact:** Health “queryable through the approved internal/API contract” cannot be implemented without deciding whether Gate 2D enables typed operator Node reads.

**Smallest decision needed:** Whether Gate 2D mounts OIDC/RBAC `GET /api/v1alpha1/nodes` and `GET /api/v1alpha1/nodes/{name}`, and which envelope they return.

### G2D-PRE-09 — Worker reconnect client is in the Gate 2D plan and absent from source

**Status:** ADR-022 plans `client.rs` and `heartbeat.rs`. Source has neither. ADR-022 Review R1 says no agent crate change is authorized by that review. Current Gate 2D authorization emphasizes control-plane registration, heartbeat, and NodeHealth, and forbids Gate 2E–2H.

**Impact:** Implementing the agent client would expand into ADR-022 modules; omitting it would leave the approved Gate 2D plan’s reconnect recovery unimplemented.

**Smallest decision needed:** Whether Gate 2D includes the worker mTLS register/heartbeat client and reconnect loop, excluding workload watch/reconcile and CRI.

---

## 5. What was not done

- No source, OpenAPI, test, or ADR changes
- No register/heartbeat handler replacement
- No NodeHealthController
- No catalog Node enablement
- No Gate 2E–2H, Phase 4/5/6/8, or Kubernetes compatibility work
- No Windows/Ubuntu Gate 2D validation runs, because there is no implementation to validate
- Gate 2C.6 accepted behavior was not modified
- The Gate 2C.4 enrollment-approval incompatibility remains a separate tracked issue

---

## 6. Recommended smallest next task

**Documentation-only Gate 2D decision lock.** No code.

Produce and approve one ADR or equivalent Principal Architect lock covering G2D-PRE-01 through G2D-PRE-09, then re-authorize Gate 2D implementation.

The lock must be explicit, not inferred from this report’s analysis.

Until that lock exists:

- keep register/heartbeat HTTP 501 after mTLS authz
- keep catalog `Node` disabled
- keep workload routes 501
- do not start Gate 2E

---

## 7. Preflight stop verdict

**`GATE_2D_NOT_ACCEPTED`**

Gate 2D implementation is blocked on missing or conflicting approved contracts. Wait for explicit user review and separate authorization.

## 8. Re-inspection after re-issued authorization

The repository was inspected again after the same Gate 2D prompt was re-issued.

Unchanged:

- HEAD remains `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` on `main`
- No new Gate 2D ADR or decision-lock document exists
- Register/heartbeat handlers remain HTTP 501 after mTLS authz
- Catalog `Node` remains `enabled: false`
- G2D-PRE-01 through G2D-PRE-09 remain unresolved

Re-issuing the implementation prompt does not approve the missing contracts. Implementation remains stopped.
