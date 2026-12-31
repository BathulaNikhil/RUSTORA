# Gate 2D Architecture Decision Lock

- **Date:** 2026-12-22
- **Status:** Locked for Gate 2D implementation under explicit user authorization
- **Authorization basis:** User master prompt “Resolve Architecture Blockers + Complete Node Registration, Heartbeat & NodeHealth” (2026-12-22). This lock does not rewrite historical ADRs.
- **Historical blocker report (preserved):** `GATE_2D_PREFLIGHT_BLOCKER_REPORT.md`
- **Scope:** Phase 2 Gate 2D only. Gates 2E–2H, Phase 4+, and Kubernetes compatibility remain unauthorized.

This document is the Gate 2D decision lock for G2D-PRE-01 through G2D-PRE-09. It is an implementation contract, not a list of open questions.

---

## Shared invariants retained

- etcd remains authoritative (`ADR-007`, `ADR-019`).
- Workers never access etcd (`ADR-022`).
- Worker identity remains verified mTLS peer certificate + Issued directory (`ADR-023`, `ADR-025`).
- Followers may serve REST mutations; controllers are leader-only and fenced (`ADR-034`).
- Node etcd key remains `/rustora/v1/nodes.rustora.io/nodes/cluster/{node-name}` (`ADR-032`).
- Approved `Ready` meaning is unchanged: fresh heartbeat **and** `RuntimeReady == True` **and** `Ready == True`.
- Gate 2C.6 certificate lifecycle behavior is unchanged except that a successful admin revoke additionally marks an existing Node object `Revoked`.

---

## G2D-PRE-01 — NodeHealth and readiness semantics

**Problem:** Approved `Ready`/`NotReady` depend on runtime/readiness conditions. Gate 2D cannot invent those conditions. The Phase 2 plan’s `Ready -> NotReady -> Unknown` missed-heartbeat exit conflicts with the API contract’s `Unknown` stale state.

**Existing approved contracts:** `PHASE2_API_AND_PROTOCOL_CONTRACTS.md` §3; `NodePhase`; Gate 2D scope exclusion of runtime and pressure.

**Chosen resolution:**

| Phase | Gate 2D meaning |
| :--- | :--- |
| `Pending` | Registered, heartbeat fresh, runtime/readiness **not established**. A fresh heartbeat alone never yields `Ready`. |
| `Ready` | Unchanged approved definition. **Unreachable in Gate 2D.** |
| `NotReady` | Unchanged approved definition (fresh heartbeat with runtime/readiness false). **Unreachable in Gate 2D.** Missed heartbeats do **not** enter `NotReady`. |
| `Unknown` | Heartbeat stale (`now - lastHeartbeatTime > heartbeat_grace_secs`) or stored timestamp missing/invalid. Set by leader `NodeHealthController`. |
| `Revoked` | Sticky. Heartbeat, register reconnect, and health evaluation cannot clear it. Only a later Issued re-enrollment plus successful register of the bound UID may return the object to `Pending`. |

Separate liveness observation: `status.heartbeatLive` is a **server-computed** boolean (`true` iff heartbeat is fresh and phase is not `Revoked`). It is not a worker-supplied health claim and is not `Ready`.

Recovery: a valid register/heartbeat on a non-revoked `Unknown` node restores `Pending` and `heartbeatLive=true`.

**Alternatives considered:** Redefine `Ready` as heartbeat-only (rejected: rewrites approved contract). Set `NotReady` on missed heartbeat (rejected: contradicts API contract). Trust worker `Ready` conditions (rejected).

**Compatibility:** DaemonSet eligibility already treats `Pending` and `Ready` as eligible. That Phase 3 rule is preserved.

**Tests:** Fresh heartbeat keeps `Pending`; stale → `Unknown`; heartbeat restores `Pending`; `Revoked` sticky; `Ready` never set by Gate 2D.

**Deferred:** Runtime `Ready`/`NotReady` (Gate 2E/2F); pressure conditions (Gate 2G).

---

## G2D-PRE-02 — Authoritative Node persistence envelope

**Problem:** `NodeSpec`/`NodeStatus` and DaemonSet `NodeRecord` were two shapes. Catalog `Node` was disabled.

**Chosen resolution:** One stored object at the ADR-032 key:

```text
apiVersion: nodes.rustora.io/v1alpha1
kind: Node
metadata: ObjectMeta   # cluster-scoped; metadata.uid == spec.nodeUid
spec: NodeSpec
status: NodeStatus
```

`NodeRecord` is a **read-only projection**. Extra stored fields deserialize away. DaemonSet continues to list the same key prefix.

Catalog `Node` is **enabled** for typed Get/List only. Operator create/update/delete of Node is not mounted. Generic `/resources/nodes` remains rejected.

Schema: JSON camelCase; unknown status/spec fields ignored by the DaemonSet projection; `ObjectMeta` remains `deny_unknown_fields`.

**Tests:** Persist/load envelope; DaemonSet can read `NodeRecord` from a stored Node; no second key.

---

## G2D-PRE-03 — Registration and heartbeat API contracts

Transport: HTTPS+mTLS JSON only. Worker gRPC is not an alternative.

| Operation | Success |
| :--- | :--- |
| First `PUT .../register` | **201** + stored Node envelope |
| Reconnect `PUT .../register` same name+UID | **200** + stored Node envelope |
| `POST .../heartbeat` | **200** + `NodeHeartbeatResponse` |

Error matrix (`ApiErrorResponse`):

| Condition | HTTP |
| :--- | :--- |
| Invalid request / invalid JSON / UID nil / resource bounds | 400 |
| Missing/invalid/revoked/unenrolled certificate | 401 (existing authn) |
| Self-scope or unauthorized operation | 403 |
| Heartbeat for unknown node | 404 |
| UID/name conflict, revoked Node object, CAS conflict after retries | 409 |
| StateStore/etcd unavailable | 503 |

Idempotency: repeated reconnect with the same identity is 200. Repeated heartbeat is 200 and refreshes server time.

Body `nodeUid` must equal the authenticated session UID.

---

## G2D-PRE-04 — Registration lifecycle

| Case | Result |
| :--- | :--- |
| New node, Issued mTLS, body UID = cert UID, no Node key | Create `Pending` |
| Same name + same UID | Reconnect update; identity immutable |
| Same name + different UID | 409; no replacement |
| Unknown node on heartbeat | 404 |
| No Issued enrollment / bad cert | 401 at authn; handler never runs |
| Revoked certificate | 401 at authn |
| Revoked Node object | 409 unless the presented serial belongs to a later Issued enrollment of the bound UID; object retained as tombstone |
| Re-enrollment | Existing Gate 2C.6 rules. Recovery requires a later Issued enrollment whose current serial was issued after revocation. A remaining valid serial, including a grace serial, cannot clear `Revoked`. |
| Concurrent first registrations | `MustNotExist`; loser retries; same UID becomes reconnect; different UID 409 |
| Control-plane restart | Node objects remain in etcd; last stored phase retained until leader evaluation |
| Node deletion API | **Not added** |

Revoke retains the Node object and sets `phase=Revoked` when the object exists. If the node never registered, revoke still succeeds and writes no Node object.

Audit history remains in the existing audit architecture. Node tombstones are not deleted.

---

## G2D-PRE-05 — Mutation boundaries

Published request schemas are preserved.

| Field | Register | Heartbeat |
| :--- | :--- | :--- |
| `nodeUid` | Required; must match session; immutable after create | Required; must match stored `spec.nodeUid` |
| labels/annotations | Accepted after validation; stored on metadata | Not in heartbeat schema; unchanged |
| `systemInfo` | Accepted, validated, persisted | Unchanged |
| capacity/allocatable | Accepted; `allocatable <= capacity` **enforced now** | Accepted, validated, persisted as last inventory |
| conditions | Accepted as **untrusted observations**; never used to set phase | Same |
| `runningContainers` | n/a | Accepted as inventory only; not runtime truth |
| phase / timestamps / `heartbeatLive` | Server-owned | Server-owned |
| `unschedulable` | Server default `false`; worker cannot set | Unchanged |

Workers cannot mutate identity, ownership, phase, or server timestamps.

Gate 2G still owns host collection/hysteresis. Gate 2D only validates the published numeric bounds already in `node.rs`.

---

## G2D-PRE-06 — Staleness, clock, restart, evaluation

- Authoritative clock: control-plane wall clock (`jiff::Timestamp::now()`).
- Freshness uses **server receive time** written to `status.lastHeartbeatTime` on successful register/heartbeat.
- Worker timestamps are not accepted.
- Certificate 60s skew is **not** applied to heartbeats.
- Missing/invalid stored `lastHeartbeatTime`: treat as stale.
- Defaults: interval `10`, grace `40`, grace `>= 3 * interval`, interval `1..=300`.
- Control-plane config: `--heartbeat-interval-secs` / `RUSTORA_HEARTBEAT_INTERVAL_SECS`; `--heartbeat-grace-secs` / `RUSTORA_HEARTBEAT_GRACE_SECS`.
- Evaluation: **watch-driven plus periodic resync**. Not request-inline stale transitions. Health does not depend on an HTTP request arriving.
- Periodic resync uses the existing controller manager resync (`30s`). Stale detection latency is therefore at most `heartbeat_grace_secs + resync`.
- Restart: retain last stored phase until the leader lists and evaluates. Do not mass-flip all nodes on process start.
- `Revoked` is excluded from health recovery.
- Register/heartbeat may restore `Pending` from `Unknown` when they refresh the timestamp.

---

## G2D-PRE-07 — CAS, fencing, merge

| Writer | Leadership | CAS | Owned fields |
| :--- | :--- | :--- | :--- |
| Register / heartbeat REST | Followers allowed | Create `MustNotExist`; update `ExpectedVersion` | REST owns identity create, inventory, labels, heartbeat timestamp, `Pending` restore |
| `NodeHealthController` | Leader-only, fenced | `ExpectedVersion` via `FencedStore` | May set `Unknown` and `heartbeatLive=false` only after reread |
| Admin revoke | REST | Node `ExpectedVersion` if object exists | May set `Revoked` |

Rules:

1. Every mutation uses `StateStore`.
2. CAS conflict retries are bounded (8) and then return 409.
3. Heartbeat cannot overwrite `Revoked` or change `nodeUid`.
4. Controller rereads before writing `Unknown`; a newer heartbeat wins.
5. A stale leader cannot write controller state (`require_leader` + election-key fence).
6. Watch compaction uses existing list+watch relist.
7. Heartbeat vs controller: CAS, not clocks, decides the winner. The loser retries from a reread.

---

## G2D-PRE-08 — Operator Node list/get

Mount:

- `GET /api/v1alpha1/nodes`
- `GET /api/v1alpha1/nodes/{name}`

OIDC + RBAC resource `nodes.rustora.io/nodes`. Pagination uses existing list limit/continue conventions. Workers are denied operator RBAC. Responses return the authoritative Node envelope. No secrets or private keys.

These routes stay off the mTLS worker nest.

---

## G2D-PRE-09 — Worker client

Gate 2D adds agent `client.rs` and `heartbeat.rs` only:

- mTLS HTTPS register + heartbeat
- identity from local checkpoint/credentials
- reconnect with bounded backoff
- 401/403 stop and log; no etcd
- interval from `AgentConfig`
- graceful shutdown

Not included: workload watch/reconcile, CRI, host telemetry.

ADR-022 Review R1 did not itself authorize agent changes. This Gate 2D lock authorizes the minimum client above.

---

## Approval

Locked by the 2026-12-22 user authorization to resolve PRE-01..09 and implement Gate 2D. Historical ADRs remain unchanged. This lock is Gate 2D-specific.
