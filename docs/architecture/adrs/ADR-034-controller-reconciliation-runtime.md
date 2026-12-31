# ADR-034 — Controller Reconciliation Runtime

- **Status:** **Accepted** (user approval 2026-12-22). Historical Proposed text remains. WP-P3-05 and later controller packages are not authorized by this acceptance.
- **Date:** 2026-12-22
- **Owner:** Principal Architect & Control Plane Engineer
- **Traces to:** ADR-018, ADR-019, ADR-021, ADR-031, ADR-033
- **Review Date:** Before WP-P3-05 / WP-P3-06

---

## 1. Context

etcd CAS, `list_page`, compaction-aware watch, and lease election exist. Controllers do not. REST mutations do not require leadership. Event Engine queues do not survive process restart (ADR-021). Revocation cache already implements snapshot + watch + compaction relist.

## 2. Problem

Phase 3 needs a single runtime contract so every controller recovers, retries, and writes safely without treating Event Engine or PostgreSQL as SoT.

## 3. Decision (Proposed)

### 3.1 Source of truth

Informers:

1. `list_page` the collection; pin first-page revision; follow `more`.
2. Replace in-memory cache from the snapshot.
3. `watch(prefix, Some(snapshot_revision + 1))` because etcd `start_revision` is inclusive.
4. Enqueue keys; re-read the object at reconcile time (level-triggered).
5. On compaction `FailedPrecondition`, stream end, or process start: discard cache and restart at step 1.

Forbidden SoT: Event Engine, PostgreSQL, worker checkpoint, unpaginated REST list.

### 3.2 Leadership and fencing

- Only the elected control-plane leader runs reconcile loops.
- Every controller mutation calls `require_leader()` immediately before write.
- Writes use etcd CAS (`ExpectedVersion` / `MustNotExist`).
- Followers serve API reads/CRUD as today; they do not run active controllers.
- Stronger store-level fencing compare is optional later; not required to draft this ADR.

### 3.3 Queues and retry

- Queue key: namespace/name of the primary object.
- Coalesce duplicates; bounded workers; per-key exponential backoff with jitter.
- `Conflict` / `AlreadyExists`: re-get and requeue.
- Invalid spec: write condition; do not tight-loop.
- Leadership loss: abort in-flight mutations.

### 3.4 First business controller

ReplicaSet is the first business loop after the runtime WP. Deployment, Job, CronJob, DaemonSet, and StatefulSet identity follow. Assignment bridge uses explicit `nodeName` only.

### 3.5 Observability

Controller metrics: reconcile count, errors, duration, queue depth. No secret-bearing labels on unauthenticated metrics.

## 4. Alternatives considered

1. Event-driven reconcile as SoT. Rejected: ADR-021 crash loss.
2. Active-active controllers. Rejected: split-brain writes.
3. Start with Deployment. Rejected: ReplicaSet is the smaller owner→child loop.
4. REST list as snapshot. Rejected: no pagination/`more`.

## 5. Consequences

- Runtime WP can be tested on real etcd without CRI.
- Replica counts from live containers wait Gate 2F; injected child status is labeled controller/API lifecycle only.

## 6. Security considerations

Leader-only writes; no PG fallback when etcd is down; fail closed.

## 7. Reliability considerations

CP restart empties queues; recovery is full list+watch. Compaction never resumes a compacted revision.

## 8. Compatibility considerations

No Kubernetes controller-runtime claim.

## 9. Dependencies

ADR-019, ADR-021, ADR-033, ADR-035, real etcd v3.5.17.

## 10. Acceptance criteria

P3-REC-01..07 and P3-C07/C08/C12/C17/C18 in `PHASE3_ACCEPTANCE_MATRIX.md`.

## 11. Supersession / amendment history

None. First draft, WP-P3-00.

- Phase 3 architecture approval (2026-12-22): user Accepted ADR-034. Controller implementation WPs remain unauthorized.
- WP-P3-05 implementation (2026-12-22): leader-only manager, list/watch recovery, queues, and store-enforced election-key fencing are implemented. Historical §3.2 text that called stronger store fencing optional is retained; the authorized master prompt required store-enforced fencing, and WP-P3-05 implemented that stronger rule. ReplicaSet remains WP-P3-06.
