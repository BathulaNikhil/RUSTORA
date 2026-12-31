# RUSTORA — Phase 3 Scope and Boundaries

- **Date:** 2026-12-22
- **Status:** WP-P3-00 Proposed boundary. WP-P3-00A refined metadata contracts. WP-P3-01 was separately authorized and implemented at core scope. OD-P3-04/20 remain unapproved. WP-P3-02 and later remain unauthorized.
- **Current status (2026-12-22, append-only):** Phase 3 ADR-031..037 and OD-P3-01..20 are approved. WP-P3-02 is authorized and implemented as typed contracts. WP-P3-03 and later remain unauthorized. Historical Proposed body text below is retained.
- **Current status (2026-12-22, later append):** The master execution prompt authorized WP-P3-03 through WP-P3-06. WP-P3-03 is accepted with evidence. WP-P3-07 and later remain unauthorized.
- **Current status (2026-12-22, WP-P3-04 append):** WP-P3-04 typed Workload APIs are accepted with evidence. WP-P3-05 is the next authorized package.
- **Current status (2026-12-22, WP-P3-05 append):** WP-P3-05 controller runtime is accepted with evidence. WP-P3-06 ReplicaSet controller is the next authorized package. WP-P3-07 and later remain unauthorized.
- **Current status (2026-12-22, WP-P3-06 append):** WP-P3-06 ReplicaSet controller is accepted with evidence. WP-P3-07 and later remain unauthorized. Phase 3 is not complete.
- **Current status (2026-12-22, WP-P3-07..14 append):** The master completion prompt authorized WP-P3-07 through WP-P3-14. In-scope desired-state APIs and controllers are accepted with evidence. Secret APIs remain deferred. Gates 2D–2H remain a separate incomplete Phase 2 track. Overall Phase 3 verdict: `PHASE3_COMPLETE_WITH_APPROVED_DEFERMENTS`.
- **Source:** `59ae98a`

Phase 3 product scope from the roadmap: workload models, replica/Deployment controllers, StatefulSet and DaemonSet, Jobs and CronJobs, ConfigMaps and Secrets, probes and lifecycle. Exit gate: workload lifecycle and controller recovery tests pass.

WP-P3-00 proposes that exit **honestly**: controller/API lifecycle and recovery on real etcd (OD-P3-20, ADR-031 Proposed). Live container execution remains a Phase 2 Gate 2D–2F dependency. Gates 2D–2H are **not** absorbed into Phase 3.

Kubernetes-like names in the roadmap are product vocabulary. Implementation stays native `*.rustora.io` until `UD-01`. Proposed native kind is `Workload`, not `Pod` (OD-P3-01). Familiar controller names are native kinds (OD-P3-19).

---

## Capability ownership matrix (Proposed)

| Capability | Owner | Phase 3 may | Phase 3 must not claim |
| :--- | :--- | :--- | :--- |
| Gate 2D node registration, heartbeat, NodeHealth | Phase 2 close-out | Reserve Node key; keep worker routes 501; later poll assignment after 2D | Live node inventory, heartbeat, or NodeHealth |
| Gate 2E real CRI/containerd | Phase 2 close-out | Keep adapter boundary | Image pull or CRI client completion |
| Gate 2F container lifecycle and runtime reconciliation | Phase 2 close-out | Desired-state objects; injected status tests labeled non-CRI | Live start/stop, probes, mounts, orphans |
| Gate 2G node telemetry | Phase 2 close-out | None required for desired-state exit | Pressure eviction from fake telemetry |
| Gate 2H multi-node reliability | Phase 2 close-out | Multi-instance CP/controller tests on etcd | Multi-node worker execution evidence |
| Native workload APIs and controller desired-state | **Phase 3** | Typed catalog, etcd persistence, leader-only controllers, explicit `nodeName` records | Kubernetes APIs; scheduler scoring |
| Scheduling and placement | **Phase 4** | Explicit `nodeName` only | Filter/score/preemption |

Phase 2 worker execution **does not** already exist. Source: worker routes 501; CRI trait stub; no agent reconciler.

### Capabilities that can be developed safely before live execution exists

After the relevant Proposed ADRs are **approved** and the matching WP is authorized:

- ObjectMeta lifecycle fields (WP-P3-01)
- OpenAPI catalog and 501 honesty (WP-P3-02)
- Worker authz deny-unknown (WP-P3-03)
- Typed Workload/NodeWorkload **operator** APIs and etcd keys (WP-P3-04)
- Controller runtime, ReplicaSet/Deployment/Job/CronJob/StatefulSet identity, DaemonSet math on fixture nodes (WP-P3-05..11)
- ConfigMap APIs without mounts (WP-P3-12)
- Probe **specs** and injected conditions (WP-P3-14)

These remain honest only while tests are labeled API/controller lifecycle on real etcd, not CRI-Live.

### Capabilities that cannot be claimed before the named gate

- Worker register/heartbeat/list/status business handlers: Gate 2D
- Long-lived worker watch: ADR-037 approval + CONN-08 implementation
- CRI pull/lifecycle: Gates 2E–2F
- Probe/mount execution: Gate 2F
- DaemonSet on real Ready nodes: Gate 2D
- Secret APIs: OD-P3-08 / ADR-036
- Volumes: Phase 6
- Placement: Phase 4

---

## Capability evaluation (1–18)

For each capability: existing implementation, ADR/contract, dependencies, missing functionality, security implications, proposed WP, acceptance criteria, required tests.

### 1. Workload resource model and lifecycle

| Field | Record |
| :--- | :--- |
| Existing | `ObjectEnvelope`; Phase 2 `NodeWorkload*` types; no Phase 3 kinds |
| ADR/contract | ADR-014; tech spec §4.3; Phase 2 node contracts |
| Dependencies | OD-P3-01/02/03; metadata WP-P3-01 |
| Missing | Native `Workload` (Proposed, not `Pod`), controller kinds, lifecycle state machine, `Unknown` phase |
| Security | Reject unknown privileged fields; do not trust worker-invented desired state |
| WP | WP-P3-00, WP-P3-01, WP-P3-04 |
| Acceptance | Typed kinds round-trip; legal phase transitions documented and tested |
| Tests | Unit validators; JSON round-trip |

### 2. Create / read / update / delete contracts

| Field | Record |
| :--- | :--- |
| Existing | Generic untyped REST; worker CRUD 501 |
| ADR/contract | ADR-014/020/025; OpenAPI generic + worker stubs |
| Dependencies | Kind catalog; status subresource |
| Missing | Typed routes; reject client status; spec vs status writers |
| Security | Workers must not write spec; operators must not forge runtime status |
| WP | WP-P3-02, WP-P3-04 |
| Acceptance | Typed CRUD with CAS; generic catalog plurals rejected |
| Tests | Real etcd + OIDC; 400/401/403/409 |

### 3. Desired-state and observed-state representation

| Field | Record |
| :--- | :--- |
| Existing | Envelope `spec`/`status`; `observedGeneration` on conditions and NodeWorkloadStatus |
| ADR/contract | Tech spec §6; ADR-021 (events not SoT) |
| Dependencies | Generation semantics fix |
| Missing | Status write path that preserves spec and generation |
| Security | Status writers are controllers/nodes, not arbitrary updaters |
| WP | WP-P3-01, WP-P3-04, WP-P3-05 |
| Acceptance | Spec update preserves status; status update preserves spec and generation |
| Tests | Concurrent spec vs status CAS on real etcd |

### 4. Workload validation and admission boundaries

| Field | Record |
| :--- | :--- |
| Existing | DNS helpers; `ContainerSpec::validate`; generic kind non-empty only |
| ADR/contract | ADR-016/020 deny-by-default; Phase 8 admission engine later |
| Dependencies | Typed schemas |
| Missing | Kind `validate()`/`deny_unknown_fields`; defaulting; referential checks |
| Security | Schema admission in Phase 3; policy webhooks stay later |
| WP | WP-P3-04, WP-P3-12 |
| Acceptance | Invalid specs 400 with field details; unknown kinds 400 |
| Tests | Table-driven reject cases |

### 5. Resource versioning and optimistic concurrency

| Field | Record |
| :--- | :--- |
| Existing | etcd `mod_revision` as RV; REST update requires RV; delete RV optional |
| ADR/contract | ADR-019 |
| Dependencies | WP-P3-01 generation rules |
| Missing | Generation tracks spec only; Phase 3 delete requires RV |
| Security | Unconditioned delete can race recreation |
| WP | WP-P3-01, WP-P3-04 |
| Acceptance | Stale RV → 409; unconditioned Phase 3 delete rejected |
| Tests | CAS race exactly-one-winner |

### 6. Workload persistence in etcd

| Field | Record |
| :--- | :--- |
| Existing | Generic JSON keys under `platform.rustora.io`; NodeWorkload keys unimplemented |
| ADR/contract | ADR-007/019; Phase 2 key contract |
| Dependencies | OD-P3-02 Proposed catalog in ADR-032; still unapproved |
| Missing | Dedicated keys per native kind; no PG SoT |
| Security | No dual-write; agent must not talk to etcd |
| WP | WP-P3-02, WP-P3-04 |
| Acceptance | Keys match Proposed ADR-032 catalog after approval; no overload of Phase 1 `platform.rustora.io/workloads` |
| Tests | Real etcd key isolation |

### 7. Workload reconciliation architecture

| Field | Record |
| :--- | :--- |
| Existing | Spec only. No controller crate or loops |
| ADR/contract | ADR-013/018/021; tech spec §6 |
| Dependencies | ADR-033/034 Proposed; etcd watch recovery |
| Missing | Manager, informers, queues, ReplicaSet and later controllers |
| Security | Leader-only writes; Event Engine not SoT |
| WP | WP-P3-05 through WP-P3-11 |
| Acceptance | Level-triggered reconcile; compaction relist; failover converges |
| Tests | Real etcd controller recovery suite |

### 8. Controller lifecycle and leader-election integration

| Field | Record |
| :--- | :--- |
| Existing | Lease election in CP; controllers unwired |
| ADR/contract | ADR-019 |
| Dependencies | OD-P3-05/06 |
| Missing | `require_leader` before mutate; follower no-op; failover relist |
| Security | Split-brain controller writes |
| WP | WP-P3-05 |
| Acceptance | Only leader creates children; failover does not duplicate |
| Tests | Multi-instance real etcd |

### 9. Worker assignment interfaces

| Field | Record |
| :--- | :--- |
| Existing | OpenAPI + 501 stubs; `NodeWorkloadSpec.nodeName` |
| ADR/contract | ADR-022/025; Phase 2 contracts |
| Dependencies | Gate 2D for live worker consume; Phase 4 for scoring |
| Missing | Assignment store; Node existence; worker list |
| Security | Self-scope; identity from cert only; do not invent worker capabilities |
| WP | Assignment records may land after WP-P3-04; live worker handlers wait Gate 2D |
| Acceptance | Explicit `nodeName` creates assignment object; unassigned stays Pending |
| Tests | etcd assignment without claiming CRI |

### 10. Workload status and condition reporting

| Field | Record |
| :--- | :--- |
| Existing | Shared `Condition` type; NodeWorkloadStatus has no conditions |
| ADR/contract | Tech spec §6 |
| Dependencies | Status subresource OD-P3-10 |
| Missing | Condition vocabulary; worker status validator |
| Security | Bound messages; never echo secrets |
| WP | WP-P3-01, WP-P3-04 |
| Acceptance | Ready requires declared rules; stale observedGeneration cannot mark Ready |
| Tests | Condition caps; secret redaction fixtures |

### 11. Workload events and audit integration

| Field | Record |
| :--- | :--- |
| Existing | Event Engine CRUD/leadership events; audit sinks including PgAuditSink |
| ADR/contract | ADR-021, ADR-029 |
| Dependencies | Do not invent a second event system |
| Missing | Workload mutation audit on new routes; secret-read audit |
| Security | Fail closed on durable audit when PG URL configured for security-sensitive ops |
| WP | WP-P3-04 and later API WPs |
| Acceptance | Mutations audited; Event Engine remains advisory |
| Tests | Audit capture; etcd remains SoT if events drop |

### 12. Retry, backoff and failure handling

| Field | Record |
| :--- | :--- |
| Existing | `RetryPolicy`; no controller queues |
| ADR/contract | Tech spec §6 |
| Dependencies | Controller runtime |
| Missing | Per-key backoff, conflict requeue, hot-loop guard |
| Security | Unbounded retry DoS |
| WP | WP-P3-05 |
| Acceptance | Conflict re-gets; invalid spec sets condition and backs off |
| Tests | Unit backoff; etcd conflict retry |

### 13. Workload deletion and finalization semantics

| Field | Record |
| :--- | :--- |
| Existing | Hard delete; unused `finalizers`; `NodeWorkloadSpec.deleted` flag |
| ADR/contract | Tech spec §6 |
| Dependencies | OD-P3-11 metadata ADR |
| Missing | `deletionTimestamp`, owner GC, finalizer-aware delete |
| Security | Immediate delete orphans future runtime objects |
| WP | WP-P3-01, later GC in controllers |
| Acceptance | DELETE with finalizers leaves object; last finalizer CAS-deletes |
| Tests | Real etcd finalizer block |

### 14. Namespace and tenant boundaries

| Field | Record |
| :--- | :--- |
| Existing | Path namespace + RBAC isolation; no Namespace kind |
| ADR/contract | ADR-020 |
| Dependencies | Same-namespace refs |
| Missing | Catalog scope rules; cross-ns owner/secret refs rejected |
| Security | Cross-namespace deny must hold for new plurals |
| WP | WP-P3-03, WP-P3-04 |
| Acceptance | Cross-ns 403; worker list is node-scoped not tenant-admin |
| Tests | Existing RBAC suite extended |

### 15. Resource quotas and validation dependencies

| Field | Record |
| :--- | :--- |
| Existing | Node capacity types; container limits; no requests/quota |
| ADR/contract | PRD quotas; Phase 4 fit uses requests; Phase 8 governance |
| Dependencies | Requests fields; optional quota kind later in Phase 3 or deferred |
| Missing | `ResourceRequirements`; quota admission hook |
| Security | Namespace DoS without bounds |
| WP | Requests in WP-P3-04; full ResourceQuota may be a later slice if OD allows |
| Acceptance | request > limit rejected; replica/container caps enforced |
| Tests | Unit validation |

### 16. API compatibility and versioning

| Field | Record |
| :--- | :--- |
| Existing | `/api/v1alpha1`; `unverified-foundation`; no `/api/v1` |
| ADR/contract | ADR-003/014; UD-01 OPEN |
| Dependencies | OD-P3-01/02/19 |
| Missing | Kind catalog; wrong apiVersion reject |
| Security | Fake K8s paths would be honesty and confusion risk |
| WP | WP-P3-00, WP-P3-02 |
| Acceptance | No `/api/v1`; meta compatibility unchanged |
| Tests | 404 on `/api/v1`; 400 on wrong kind/apiVersion |

### 17. Observability and operational diagnostics

| Field | Record |
| :--- | :--- |
| Existing | Leader metrics; worker queue gauge unused by reconcile; no controller metrics family |
| ADR/contract | ADR-011/015; tech spec §10 |
| Dependencies | Controller runtime |
| Missing | Reconcile count/errors/duration/queue depth |
| Security | P2-LIM-09: no secret-bearing unauthenticated metrics |
| WP | WP-P3-05 |
| Acceptance | Controller metrics exist; no secret labels |
| Tests | Metric name presence; redaction |

### 18. Recovery after control-plane or worker restart

| Field | Record |
| :--- | :--- |
| Existing | etcd durability; revocation-cache relist pattern; agent checkpoint cache |
| ADR/contract | ADR-019/021 |
| Dependencies | Controller informers; Gate 2F for worker CRI adopt |
| Missing | Controller list_page+watch listRV+1; worker desired-state fetch |
| Security | Fail closed if etcd down |
| WP | WP-P3-05; worker recovery waits 2D–2F |
| Acceptance | CP restart rebuilds from etcd; no in-memory-only desired state |
| Tests | Process restart + compaction on real etcd |

---

## In scope for Phase 3 implementation after ADRs are approved and WPs authorized

- Native typed APIs and etcd persistence for the Proposed catalog in ADR-032
- Metadata lifecycle fields (ADR-035 Proposed)
- Leader-elected controller runtime and replica-style controllers (ADR-033/034 Proposed)
- ConfigMaps
- Probe **contracts** and condition vocabulary without live probe claims
- StatefulSet **identity** without CSI
- Explicit `nodeName` assignment records
- Windows + Ubuntu workspace gates plus real etcd suites

## Out of scope

- Kubernetes `/api/v1`, `/apis/apps/v1`, CRDs, conformance claims
- Phase 4 scheduler scoring
- Phase 5 CNI/Services/DNS
- Phase 6 CSI/PVC fencing
- Phase 7 HPA/PDB
- Phase 8 encryption/KMS
- Changing Gate 2C.6, ADR-027/028/029/030 security behavior
- External gRPC mTLS unless separately authorized
- Mock CRI in production paths
- Treating 501 stubs as completed worker business logic
- Absorbing Gates 2D–2H into Phase 3
- WP-P3-01 or later implementation until explicitly authorized

## Deferred / gated

| Item | Gate |
| :--- | :--- |
| Worker register/heartbeat/health | Gate 2D |
| Live list/watch/status execution truth | Gate 2D + 2F; watch also CONN-08 / ADR-037 |
| CRI pull/lifecycle | Gates 2E–2F |
| Node telemetry | Gate 2G |
| Multi-node worker reliability | Gate 2H |
| Secrets without encryption | OD-P3-08 / ADR-036 Proposed defer |
| Probe execution on containers | Gate 2F |
| DaemonSet on real Ready nodes | Gate 2D |
| StatefulSet volumes | Phase 6 |
| Leftover gRPC mTLS / admin port / OTLP | Separate authorization |
