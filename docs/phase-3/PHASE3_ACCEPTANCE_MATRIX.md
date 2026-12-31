# RUSTORA — Phase 3 Acceptance Matrix

- **Date:** 2026-12-22
- **Status:** WP-P3-01 through WP-P3-12 and WP-P3-14 in-scope rows are updated below. WP-P3-13 remains NOT CLAIMED. OD-P3-20 / ADR-031 are **approved**. Overall verdict: **`PHASE3_COMPLETE_WITH_APPROVED_DEFERMENTS`**. Live execution and Gates 2D–2H remain unclaimed.
- **Exit (Approved, OD-P3-20):** typed workload API lifecycle and controller recovery tests pass on real etcd. Live container execution is not claimed until Gates 2D–2F complete.
- **Rules:** Real etcd v3.5.17 for Critical/High. Ignored ≠ passed. No Kubernetes conformance claim. No mock-only production evidence. Do not use live container execution as evidence until required runtime gates are complete.

Environment keys: **Unit**, **Contract**, **etcd-Real**, **OIDC-Live**, **TLS-Live**, **CRI-Live** (not Phase 3 until 2E/2F).

Baseline workspace before WP-P3-02 (WP-P3-01 evidence, ignored not executed): Windows MSVC 176 passed / 0 failed / 71 ignored; Ubuntu 24.04.1 180 / 0 / 71. WP-P3-02 workspace evidence: Windows MSVC 190 / 0 / 71; Ubuntu 24.04.1 194 / 0 / 71. WP-P3-03 workspace evidence: Windows MSVC 205 / 0 / 71; Ubuntu 24.04.1 209 / 0 / 71. WP-P3-03 include-ignored Gate 2C.5/2C.6 security suites: Windows 73 / 0 / 0; Ubuntu 73 / 0 / 0 on real etcd 3.5.17. WP-P3-04 workspace evidence: Windows MSVC 210 / 0 / 73; Ubuntu 24.04.1 214 / 0 / 73. WP-P3-04 include-ignored typed API and regression suites passed on real etcd 3.5.17. WP-P3-05 workspace evidence: Windows MSVC 213 / 0 / 75; Ubuntu 24.04.1 217 / 0 / 75. WP-P3-05 include-ignored `phase3_controller_runtime` 2 / 0 / 0 and Gate 2C.5/2C.6 suites 73 / 0 / 0 on both platforms. WP-P3-06 workspace evidence: Windows MSVC 225 / 0 / 79; Ubuntu 24.04.1 229 / 0 / 79. WP-P3-06 include-ignored `phase3_replicaset_controller` 8 / 0 / 0 and Gate 2C.5/2C.6 suites 73 / 0 / 0 on both platforms. WP-P3-07..14 workspace evidence: Windows MSVC 246 / 0 / 108; Ubuntu 24.04.1 250 / 0 / 108. WP-P3-07..14 include-ignored Phase 3 suites and Gate 2C.5/2C.6 73 / 0 / 0 passed on both platforms against real etcd 3.5.17.

---

## Approved measurable exit criteria (OD-P3-20)

Phase 3 may be proposed for close only when all **in-scope** rows below PASS with recorded evidence, deferred rows remain **NOT CLAIMED**, and live-execution / Kubernetes claims are absent. OD-P3-20 is approved. Phase 3 close is not claimed by WP-P3-02.

| Exit item | Measurable pass condition | Rows |
| :--- | :--- | :--- |
| Typed workload API lifecycle | Create/get/list/watch/update/delete of native `Workload` on OIDC+RBAC+real etcd; 401/403/409 | P3-C01, P3-C02 |
| Desired versus observed | Spec update preserves status; status update preserves spec and generation | P3-C03 |
| Generation and resource-version | generation++ iff spec changed; stale RV → 409; catalog delete requires RV | P3-C03, P3-C05 |
| etcd consistency | Catalog keys only; CAS exactly-one-winner; no PostgreSQL SoT; no Phase 1 key overload | P3-C06 |
| Controller leader fencing | Only elected leader creates children; two instances do not double-create | P3-C08, P3-REC-01, P3-REC-02 |
| ReplicaSet convergence | Desired replica count of owned Workloads converges on etcd; labeled non-CRI | P3-C07 |
| Controller restart recovery | CP/controller process restart rebuilds from etcd list+watch | P3-C18, P3-REC-04 |
| Watch compaction recovery | Compaction triggers relist; no lost deletes | P3-REC-03 |
| Namespace isolation | Cross-namespace 403 on catalog plurals | P3-C14 |
| Mutation audit | Catalog mutations emit audit events; Event Engine drop does not lose etcd SoT | P3-C11 |
| Failure and retry | Conflict re-get/requeue; invalid spec conditions with backoff; etcd outage fails closed | P3-C12, P3-REC-05 |
| Cross-platform regression | Windows MSVC and Ubuntu 24.04.1 four workspace gates; ignored tests not counted as passes | Cross-platform table |
| Honest claims | No live container execution evidence until 2D–2F; no `/api/v1`; discovery remains `unverified-foundation`; worker routes 501 until Gate 2D | P3-C16, non-claims |

## Capability rows

| ID | Capability | Required evidence | Traces to | Status |
| :--- | :--- | :--- | :--- | :--- |
| P3-C01 | Native workload model and lifecycle | Unit validators; typed envelope round-trip | OD-P3-01, ADR-032, WP-P3-04 | PASS — live Workload create/get/list/watch/update/delete on real etcd |
| P3-C02 | Typed CRUD contracts | OIDC+RBAC+etcd create/get/update/delete; 401/403/409 | OD-P3-02/17, ADR-032, WP-P3-04 | PASS — typed handlers mounted; 401/403/409 proven |
| P3-C03 | Desired vs observed | Spec write preserves status; status write preserves spec/generation | OD-P3-10, ADR-035, WP-P3-01/04 | PASS — runtime status/spec split proven |
| P3-C04 | Validation / schema admission | Invalid spec 400; unknown fields rejected | WP-P3-04 | PASS — invalid spec 400; unknown fields rejected as HTTP 422 by Axum JSON |
| P3-C05 | RV / CAS | Stale RV 409; Phase 3 delete requires RV | OD-P3-11, ADR-035 | PASS — stale RV 409; delete requires resourceVersion |
| P3-C06 | etcd persistence | Approved catalog keys; no PG SoT; no Phase 1 key overload | OD-P3-02, ADR-007/032 | PASS — live objects persist on catalog keys only |
| P3-C07 | Reconciliation loops | ReplicaSet and later controllers converge on etcd | OD-P3-20, ADR-034, WP-P3-06..11 | PASS — ReplicaSet, Deployment, Job, CronJob, DaemonSet, and StatefulSet converge on real etcd; counts are child-object counts, not CRI |
| P3-C08 | Leader election | Only leader writes; failover no duplicates | ADR-019/034 | PASS — two-manager tests for ReplicaSet, Deployment, Job, CronJob, and StatefulSet keep children unique |
| P3-C09 | Worker assignment | Explicit nodeName assignment records; worker routes stay 501 until Gate 2D | OD-P3-03/07, Gate 2D | PASS — explicit `nodeName` is accepted on Workload; worker business routes remain HTTP 501 after authz. Live assignment is not claimed |
| P3-C10 | Status / conditions | Ready rules; condition caps; no secrets in messages | OD-P3-16 | PASS — condition caps and Ready/observedGeneration rules proven; injected probe Success/Failure updates Ready |
| P3-C11 | Events / audit | Mutations audited; Event Engine not SoT | ADR-021/029 | PASS — catalog mutations go through authz audit; ConfigMap create produced audit events; Event Engine publish remains advisory |
| P3-C12 | Retry / backoff | Conflict requeue; no hot loop | ADR-034, WP-P3-05 | PASS — bounded queue, coalescing, and exponential backoff implemented; conflict/unavailable errors requeue |
| P3-C13 | Deletion / finalizers | Finalizers block hard delete | OD-P3-11, ADR-035 | PASS — Workload delete sets deletionTimestamp; last finalizer removal hard-deletes |
| P3-C14 | Namespace isolation | Cross-ns 403 on new plurals | ADR-020, WP-P3-03/04/06 | PASS — typed Workload and ReplicaSet cross-namespace list is 403. 2026-12-28: that evidence did not cover `continueToken`, which leaked other namespaces on all nine kinds (`P3-SEC-01`, High). Fixed and re-verified by `phase3_cross_namespace_list_authorization` (68 tests, Windows and Ubuntu); see `PHASE_3_CROSS_NAMESPACE_AUTHORIZATION_SECURITY_REMEDIATION_REPORT.md` |
| P3-C15 | Requests / bounds | request≤limit; replica/container caps | WP-P3-04 | PASS — list limit and container caps enforced by catalog validators |
| P3-C16 | API versioning honesty | No `/api/v1`; meta `unverified-foundation`; OpenAPI 501 until handlers | OD-P3-13/19, ADR-014 | PASS — no `/api/v1`; live typed catalog OpenAPI 200 for implemented kinds; worker routes and catalog discovery remain 501; Secrets unmounted |
| P3-C17 | Controller observability | Reconcile metrics without secret labels | WP-P3-05 | PASS — controller reconcile/error/duration/queue/retry/leader/watch/relist/conflict metrics use controller name labels only |
| P3-C18 | CP restart / compaction recovery | list_page + watch listRV+1; relist on compact | ADR-034 | PASS — manager restart and etcd compaction relist proven on real etcd |
| P3-C19 | Unknown worker ops Deny | Unknown worker operation never authorized as ListWorkloads | OD-P3-18, WP-P3-03 | PASS — classifier deny, production 403, audit `unknown_operation`; Windows/Ubuntu include-ignored WP4/WP5 suites |
| P3-C20 | ConfigMap APIs | Same-namespace refs; no Secret values; no live mount claim | OD-P3-09, WP-P3-12 | PASS — typed ConfigMap CRUD/watch, same-namespace refs, missing-ref condition, CAS, RBAC |
| P3-C21 | StatefulSet identity | Unique stable ordinals; no CSI claim | OD-P3-15, WP-P3-11 | PASS — ordinals `db-0`/`db-1` unique across scale, restart, and two managers |
| P3-C22 | Secrets gated | No Secret routes/keys while OD-P3-08 defer stands | ADR-036, WP-P3-13 | NOT CLAIMED / GATED — Secret routes unmounted; ADR-036 deferral preserved |
| P3-C23 | OwnerReference type and validation | Valid empty/single/controller/non-controller lists accepted; multi-controller, duplicate, bad uid/kind/name/apiVersion, count>16 rejected | OD-P3-11, ADR-035, WP-P3-01 | PASS — unit tests in `resource.rs`; Windows 176/0/71; Ubuntu 180/0/71 |
| P3-C24 | deletionTimestamp representation | Absent→None; valid round-trip; malformed rejected; legacy JSON readable; core does not claim HTTP delete | OD-P3-11, ADR-035, WP-P3-01 | PASS — serde/helper unit tests; HTTP delete not claimed |
| P3-C25 | Finalizer validation | Empty ok; valid DNS subdomain ok; duplicate/invalid/count>16 rejected; legacy metadata readable | OD-P3-11, ADR-035, WP-P3-01 | PASS — unit tests; deserialize remains lenient |
| P3-C26 | Generation helpers | Initial 1; spec change +1; status/labels/annotations-only unchanged; overflow errors | OD-P3-10, ADR-035, WP-P3-01 | PASS — core helpers only; API enforcement remains WP-P3-04 |
| P3-C27 | observedGeneration bounds | 0 and `< generation` accepted; `> generation` rejected | OD-P3-10, ADR-035, WP-P3-01 | PASS — `validate_observed_generation` unit tests |
| P3-C28 | Legacy metadata serde | Fixtures omitting ownerReferences/deletionTimestamp deserialize | ADR-035, WP-P3-01 | PASS — legacy JSON fixture |
| P3-C29 | Existing core regressions | Existing ObjectMeta, ObjectEnvelope, NodeWorkload tests remain green | WP-P3-01 | PASS — workspace `cargo test --workspace` |
| P3-C30 | WP-P3-01 scope honesty | Only `resource.rs` (+ unit tests) changed; no REST/etcd delete claim | WP-P3-01 | PASS — source diff limited to `resource.rs`; later WPs unauthorized |

## Recovery rows

| ID | Case | Expected | Status |
| :--- | :--- | :--- | :--- |
| P3-REC-01 | Kill controller leader | One new leader; followers do not write children | PASS — after leader shutdown the remaining ReplicaSet manager recreates a missing owned child and the owned count stays at the desired replica count |
| P3-REC-02 | Two controller instances | No double-create | PASS — two ReplicaSet managers elect one leader and the owned child count remains 2 |
| P3-REC-03 | Watch compaction | Relist; no lost deletes | PASS — compaction forces relist and a later probe is acknowledged |
| P3-REC-04 | CP process restart | Rebuild from etcd | PASS — restarted manager lists authoritative probe state and writes the missing ack |
| P3-REC-05 | etcd outage | Writes fail closed | PASS — real etcd stop; ConfigMap create failed closed; surviving object recovered after restart on Windows and Ubuntu |
| P3-REC-06 | Stale observedGeneration | No Ready lie / no generation rollback | PASS — stale Ready status update rejected; probe controller refuses stale Ready |
| P3-REC-07 | Delete with finalizers during failover | Object remains until finalizers clear | PASS — two ReplicaSet managers; leader loss during deletion; new leader completed cleanup |

## Security negatives (when APIs exist)

- Anonymous 401; missing RBAC 403; cross-namespace 403
- `continueToken` naming another namespace or kind 400 with no foreign data; permission revoked between pages 403
- Worker principal on operator routes 403
- Bearer-only on worker routes 401
- Missing/revoked/expired cert 401
- Cross-node worker path 403, never 501-as-success
- Forged node identity headers ignored
- Unknown worker operation Deny
- Secret values absent from logs/audit/metrics/errors (if WP-P3-13 approved)
- Gate 2C.6 revoke/renew/self-scope regression remains green

## Must remain HTTP 501 until the named gate

Authorized workers: register, heartbeat, list workloads, watch workloads, report status. Unauthenticated callers must never receive 501. After real handlers ship, 501 tests must be rewritten; leaving them green would be a false pass.

## Cross-platform gates

| Gate | Windows MSVC | Ubuntu 24.04.1 |
| :--- | :---: | :---: |
| fmt / clippy WS / deny / workspace | Required | Required |
| Real etcd include-ignored | Required for acceptance | Required |
| rustls worker tests | Required if worker routes change | Required if worker routes change |
| Live containerd | Not claimed | Only after 2E/2F authorization |

## Reuse

`tests/tests/common/mod.rs`, `etcd_persistence_and_watch.rs`, `leader_election_multi_instance.rs`, `control_plane_api_security_events.rs`, `gate2c5_wp5_worker_route_mounts.rs`, `gate2c5_wp7_control_plane_wiring.rs`, `gate2c6_wp5_revocation_cache.rs`, `gate2c6_wp7_consolidated_security.rs`, `.github/workflows/ci.yml` etcd job.

## Evidence commands (for later WPs; not run in this kickoff)

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check
cargo test --workspace --locked
# RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:2379
cargo test --locked -p rustora-integration-tests -- --include-ignored
```

WP-P3-00 did **not** execute those commands and does not claim code validation. Prior Windows/Ubuntu workspace PASS evidence remains the L-05 baseline, not a Phase 3 acceptance. Live container execution is not Phase 3 evidence.

## WP-P3-02 workspace-gate evidence (2026-12-22)

| Command | Windows MSVC | Ubuntu 24.04.1 |
| :--- | :---: | :---: |
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | exit 0 | exit 0 |
| `cargo deny check` | exit 0 | exit 0 |
| `cargo test --workspace` | exit 0; 190 passed / 0 failed / 71 ignored | exit 0; 194 passed / 0 failed / 71 ignored |

Ignored tests were not executed and are not counted as passed. Real-etcd `--include-ignored` was not required for this contract package and was not run.
