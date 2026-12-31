# RUSTORA — Phase 3 Work Package Plan

- **Date:** 2026-12-22
- **Status:** Phase 3 ADR-031..037 and OD-P3-01..20 approved on 2026-12-22. WP-P3-01 through WP-P3-12 and WP-P3-14 accepted with evidence. WP-P3-13 deferred by ADR-036. Overall: `PHASE3_COMPLETE_WITH_APPROVED_DEFERMENTS`.
- **Rule:** Each WP is independently reviewable. Implementation WPs require explicit user approval of the relevant Proposed ADRs and of that WP. WP-P3-00A does **not** authorize WP-P3-01.

Shared gates for every **implementation** WP:

- Windows MSVC and Ubuntu 24.04.1: `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --all-features -- -D warnings`; `cargo deny check`; `cargo test --workspace` with passed/failed/**ignored** recorded
- Critical/High persistence and recovery: real etcd v3.5.17 `--include-ignored`
- Ignored tests are not passes
- No mock runtime in production paths
- etcd remains SoT; PostgreSQL audit only
- Do not change Gate 2C.6 behavior

Rollback pattern: revert the WP commit; unmount new routes; disable controller loops; no dual-write leftover keys.

---

## WP-P3-00 — Decision lock and Proposed ADR drafts

| Field | Content |
| :--- | :--- |
| Objective | Freeze Phase 3 decisions as **Proposed** ADRs for review. No source implementation. |
| Scope | Record Proposed dispositions for OD-P3-01..20; draft ADR-031..037; append-only review notes; catalog proposal |
| Exclusions | No crate, route, schema, or test code |
| Files | ADR-031..037 Proposed; ADR index; phase-3 pack; `WP_P3_00_DECISION_LOCK_REPORT.md` |
| Contracts | Proposed kind catalog only |
| ADR deps | ADR-003/013/014/018/021/022/025/030 |
| Security | Honesty, no K8s claim, Secrets default defer, CONN-08 |
| Persistence | Proposed keys; no PG SoT |
| Failure/recovery | Document controller recovery requirements |
| Unit / integration / etcd | None required |
| Win/Ubuntu | Not required for docs-only WP |
| Acceptance | User/PA review of Proposed dispositions and ADRs; ADRs remain unapproved until explicit approval |
| Blockers | User review of WP-P3-00 deliverables |
| Rollback | Revert draft docs |
| Authorization | Executed under explicit WP-P3-00 authorization. Deliverables await review. This WP does not approve itself. |

WP-P3-00 does **not** authorize WP-P3-01.

---

## WP-P3-00A — Architecture decision closure for object metadata

| Field | Content |
| :--- | :--- |
| Objective | Produce an approval-ready Proposed contract for ADR-035, OD-P3-10, and OD-P3-11 |
| Scope | Documentation only |
| Exclusions | Source, tests, WP-P3-01 implementation, ADR acceptance |
| Authorization | Documentation task. Does **not** authorize WP-P3-01. |

---

## WP-P3-01 — Object metadata lifecycle

| Field | Content |
| :--- | :--- |
| Objective | Implement Proposed ADR-035 core types, defaults, serde, and validators in `rustora-core` after approval |
| Exact permitted files | `crates/rustora-core/src/resource.rs` and directly associated unit tests in that module. No other crate, route, OpenAPI, or Cargo file. |
| Types to introduce | `OwnerReference { api_version, kind, name, uid, controller, block_owner_deletion }`; `ObjectMeta.owner_references`; `ObjectMeta.deletion_timestamp` |
| Constructor/default | `ObjectMeta::new` sets `owner_references=[]`, `deletion_timestamp=None`, `finalizers=[]`, `generation=1` |
| Validation | `OwnerReference::validate`; `ObjectMeta` owner-list validation (same derived namespace/scope, max 16, ≤1 controller, duplicate uid or identity rejected); `validate_finalizers` (DNS subdomain, max 253, max 16, no empty/duplicates); `validate_observed_generation`; `next_generation`; reject client-supplied `deletionTimestamp` in core helpers intended for later API use |
| Errors | `RustoraError::invalid_argument` with field details. No panics on invalid metadata. |
| Serialization | Existing camelCase serde. Empty `ownerReferences` skipped. `None` `deletionTimestamp` skipped. Missing fields default. Do not enable `deny_unknown_fields` unless a later approved contract requires it. |
| Legacy compatibility | JSON omitting `ownerReferences` and `deletionTimestamp` deserializes. Existing ObjectMeta/ObjectEnvelope/NodeWorkload tests remain. |
| Generation helpers | Core cannot enforce history-dependent increments. Provide helpers/validators only. Do not change generic REST PUT. |
| Unit-test matrix | ADR-035 / WP-P3-01 prompt cases: owners, deletion timestamp, finalizers, generation/observedGeneration, legacy fixtures, existing regressions |
| Windows gates | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --all-features -- -D warnings`; `cargo deny check`; `cargo test --workspace` |
| Ubuntu gates | Same four gates on Ubuntu 24.04.1 if available; report separately |
| Exclusions | Typed REST; controllers; worker routes; HTTP/etcd delete; generic REST PUT change; Gate 2D–2F; scheduler/CNI/CSI/Secrets/ConfigMaps; ADR history rewrite |
| Persistence | Fields live in existing envelope JSON. No schema migration WP. |
| Failure/recovery | Invalid writes rejected; old objects readable |
| Integration / etcd | Not in WP-P3-01 |
| Acceptance | P3-C23..P3-C30 PASS on WP-P3-01 unit-test and workspace-gate evidence. Phase 3 is not complete. |
| Required approvals | Explicit acceptance of ADR-035; explicit approval of OD-P3-10 and OD-P3-11; explicit user authorization of WP-P3-01 |
| Blockers | Cleared for WP-P3-01 only on 2026-12-22. Later WPs remain blocked. |
| Rollback | Revert `resource.rs` and its unit tests |
| Authorization | **AUTHORIZED** 2026-12-22 for WP-P3-01 only |

WP-P3-03 is accepted. WP-P3-04 is the next authorized package. WP-P3-07 and later remain unauthorized.

---

## WP-P3-02 — Typed contracts, key catalog, 501 honesty

| Field | Content |
| :--- | :--- |
| Objective | Publish OpenAPI/kind catalog; document worker 501 honestly; reserve generic plurals |
| Scope | OpenAPI typed schemas and paths as contracts; error codes; pagination/watch RV notes; keyspace comments |
| Exclusions | Mounting live handlers if later WPs own them; `/api/v1` |
| Files | `api/openapi/v1alpha1/platform.openapi.yaml`; `docs/developer/api-and-grpc-conventions.md`; maybe `keyspace.rs` tests for new groups |
| Contracts | Native `apiVersion` `{group}/v1alpha1`; no Kubernetes paths |
| ADR deps | ADR-032, OD-P3-13/17 |
| Security | Worker routes remain mTLS; 501 not advertised as 200 |
| Persistence | Locked key prefixes |
| Failure/recovery | Watch compaction 412 documented |
| Unit | Contract tests in `foundation_contracts.rs` as applicable |
| Integration | OpenAPI vs router inventory |
| etcd | Key prefix unit/integration as needed |
| Win/Ubuntu | Four gates if code/tests change |
| Acceptance | Catalog published; 501 honesty; no `/api/v1` |
| Blockers | Cleared 2026-12-22 by Phase 3 architecture approval and WP-P3-02 authorization |
| Rollback | Revert contract files |
| Authorization | **AUTHORIZED** 2026-12-22 for WP-P3-02 only |
| Implementation | Catalog, typed Workload/`NodeWorkload` contracts, OpenAPI 501 honesty, and contract tests delivered. Live handlers remain WP-P3-04. Verdict recorded in `WP_P3_02_WORKLOAD_API_CONTRACTS_REPORT.md`. |

---

## WP-P3-03 — Worker authz fallthrough and RBAC catalog

| Field | Content |
| :--- | :--- |
| Objective | Deny unknown worker operations; add RBAC resources for new kinds without granting by default |
| Scope | Fix `unwrap_or(ListWorkloads)`; status resource strings or dedicated verb; inventory tests |
| Exclusions | Implementing 501 business handlers; weakening revoke |
| Files | `crates/rustora-api/src/worker_authz.rs`; `crates/rustora-security/src/rbac.rs`; Gate 2C.5 tests |
| Contracts | Authorization matrix update |
| ADR deps | ADR-025 review; OD-P3-18 |
| Security | Unknown worker op → Deny; workers still cannot call operator APIs |
| Persistence | None |
| Failure/recovery | Fail closed |
| Unit | Classifier deny cases |
| Integration | mTLS 401/403 regression; 501 still after authz on deferred routes |
| etcd | Existing revocation tests remain green |
| Win/Ubuntu | Four gates + existing mTLS suites where runnable |
| Acceptance | Unknown path never authorized as ListWorkloads; Gate 2C.6 security tests still pass |
| Blockers | None remaining for WP-P3-03 |
| Rollback | Revert authz change |
| Authorization | **ACCEPTED_WITH_EVIDENCE** — `WP_P3_03_WORKER_AUTHORIZATION_HARDENING_REPORT.md` |

---

## WP-P3-04 — Typed Workload and NodeWorkload operator APIs

| Field | Content |
| :--- | :--- |
| Objective | Operator create/get/list/watch/update/delete for native Workload; assignment records with explicit `nodeName` |
| Scope | Typed admission; reject client status; status subresource for privileged writers; catalog cutoff on generic routes; CAS delete with finalizers |
| Exclusions | Worker 501 handlers; CRI; scheduler; Secrets |
| Files | `crates/rustora-core` workload types; `crates/rustora-api` routes; OpenAPI; integration tests |
| Contracts | `/api/v1alpha1/namespaces/{ns}/workloads` and status/watch; NodeWorkload operator read |
| ADR deps | ADR-032/035 approved; WP-P3-01..03 |
| Security | OIDC+RBAC; no worker desired-state writes; audit mutations |
| Persistence | etcd CAS via StateStore; locked keys |
| Failure/recovery | 409 stale RV; 412 deleting; etcd down 503 |
| Unit | Spec validation |
| Integration | OIDC CRUD + RBAC negatives |
| etcd | Real etcd CRUD/watch/CAS/finalizers |
| Win/Ubuntu | Four gates + etcd suite |
| Acceptance | Typed API live; generic `workloads` plural cannot bypass; worker routes still 501 |
| Blockers | WP-P3-03 accepted |
| Rollback | Unmount routes; leave keys unused |
| Authorization | **ACCEPTED_WITH_EVIDENCE** — `WP_P3_04_TYPED_WORKLOAD_APIS_REPORT.md` |

---

## WP-P3-05 — `rustora-controller` runtime

| Field | Content |
| :--- | :--- |
| Objective | ADR-gated controller library and leader-only manager runtime |
| Scope | Crate; informer list_page+watch listRV+1; compaction relist; queues/backoff; `require_leader`; metrics stubs; CP wiring |
| Exclusions | Business ReplicaSet logic beyond a no-op or test controller; CRI; PG |
| Files | new `crates/rustora-controller`; `Cargo.toml`; `apps/rustora-control-plane`; tests |
| Contracts | Internal only; controllers use StateStore not HTTP |
| ADR deps | ADR-033/034 approved; ADR-013/018/021 reviews |
| Security | Follower writes forbidden; agent must not depend on rustora-controller or rustora-state |
| Persistence | etcd only |
| Failure/recovery | Leadership loss aborts writes; CP restart relists |
| Unit | Queue/backoff |
| Integration | Manager start/stop |
| etcd | Failover, compaction, restart |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Leader-only runtime recovers from compaction/restart |
| Blockers | ADR-033/034 approved; WP-P3-01; WP-P3-05 authorized |
| Rollback | Remove crate wiring |
| Authorization | **AUTHORIZED** by the 2026-12-22 master execution prompt. Implemented and accepted with evidence in `WP_P3_05_CONTROLLER_RUNTIME_REPORT.md`. |

---

## WP-P3-06 — ReplicaSet controller

| Field | Content |
| :--- | :--- |
| Objective | First business loop: keep N owned Workloads |
| Scope | Selector; template; scale up/down; status counts from child objects; owner refs |
| Exclusions | Deployment rollout; CRI ready counts as live runtime |
| Files | `rustora-core` ReplicaSet types; `rustora-controller`; API; tests |
| Contracts | Typed ReplicaSet CRUD + status |
| ADR deps | WP-P3-04/05 |
| Security | Controller identity least privilege; leader-only |
| Persistence | Child Workloads via StateStore; MustNotExist creates |
| Failure/recovery | Failover no duplicate children |
| Unit | Replica math |
| Integration | API create RS |
| etcd | Scale and failover |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Desired replicas converge on etcd; labeled API/controller lifecycle, not CRI |
| Blockers | WP-P3-04 and WP-P3-05 accepted; WP-P3-06 accepted with evidence |
| Rollback | Disable controller |
| Authorization | **ACCEPTED_WITH_EVIDENCE** on 2026-12-22. See `WP_P3_06_REPLICASET_CONTROLLER_REPORT.md`. WP-P3-07 remains unauthorized. |

---

## WP-P3-07 — Deployment controller

| Field | Content |
| :--- | :--- |
| Objective | Own ReplicaSets; basic native rolling update |
| Scope | Template hash/revision; scale RS; conditions Progressing/Available |
| Exclusions | Blue-green/canary (Phase 9); live pod replace |
| Files | core types; controller; API; tests |
| Contracts | Typed Deployment CRUD |
| ADR deps | WP-P3-06 |
| Security | Same as ReplicaSet |
| Persistence | etcd |
| Failure/recovery | CP restart resumes from etcd generation |
| Unit | Revision rules |
| Integration / etcd | New RS on template change |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Template change creates/updates RS graph |
| Blockers | WP-P3-06 accepted; WP-P3-07 remains unauthorized |
| Rollback | Disable controller |
| Authorization | **ACCEPTED_WITH_EVIDENCE**. See `WP_P3_07_DEPLOYMENT_CONTROLLER_REPORT.md`. |

---

## WP-P3-08 — Job controller

| Field | Content |
| :--- | :--- |
| Objective | Run-to-completion desired Workloads from injected or later real status |
| Scope | completions, parallelism, backoffLimit; Never/OnFailure |
| Exclusions | CRI exit codes as live claim |
| Files | core; controller; API; tests |
| Contracts | Typed Job |
| ADR deps | WP-P3-04/05 |
| Security | Same controller rules |
| Persistence | etcd |
| Failure/recovery | Restart does not reset Job UID |
| Unit | Count math |
| etcd | Injected child status → Job complete |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Job completes from durable child status |
| Blockers | WP-P3-04/05; WP-P3-08 authorized |
| Rollback | Disable controller |
| Authorization | **ACCEPTED_WITH_EVIDENCE**. See `WP_P3_08_JOB_CONTROLLER_REPORT.md`. |

---

## WP-P3-09 — CronJob controller

| Field | Content |
| :--- | :--- |
| Objective | Schedule Jobs |
| Scope | 5-field cron UTC subset; Allow/Forbid/Replace; history limits |
| Exclusions | Timezone database claims beyond documented subset |
| Files | core; controller; API; tests |
| Contracts | Typed CronJob |
| ADR deps | WP-P3-08 |
| Security | Same |
| Persistence | lastScheduleTime CAS |
| Failure/recovery | No double-fire same tick |
| Unit | Schedule parse |
| etcd | Create Job at due time |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | One Job per due tick under Forbid |
| Blockers | WP-P3-08; WP-P3-09 authorized |
| Rollback | Disable controller |
| Authorization | **ACCEPTED_WITH_EVIDENCE**. See `WP_P3_09_CRONJOB_CONTROLLER_REPORT.md`. |

---

## WP-P3-10 — DaemonSet controller

| Field | Content |
| :--- | :--- |
| Objective | One Workload per eligible node |
| Scope | nodeSelector labels; create/delete children |
| Exclusions | Taints (Phase 4); live agents until 2D/2F |
| Files | core; controller; API; tests |
| Contracts | Typed DaemonSet |
| ADR deps | Gate 2D node records for **real** node lists; etcd fixtures allowed for controller math |
| Security | Same |
| Persistence | etcd |
| Failure/recovery | Node add/remove updates set |
| Unit | Eligibility |
| etcd | Fixture nodes |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Desired set matches eligible nodes; no live execution claim |
| Blockers | WP-P3-04/05; real node inventory waits Gate 2D; WP-P3-10 authorized |
| Rollback | Disable controller |
| Authorization | **ACCEPTED_WITH_EVIDENCE**. See `WP_P3_10_DAEMONSET_CONTROLLER_REPORT.md`. |

---

## WP-P3-11 — StatefulSet identity controller

| Field | Content |
| :--- | :--- |
| Objective | Stable ordinal Workload names and ordered identity create/delete |
| Scope | `sts-0..n-1`; identity only |
| Exclusions | PVC/CSI/DNS/fencing |
| Files | core; controller; API; tests |
| Contracts | Typed StatefulSet; reserved unused `serviceName` if locked |
| ADR deps | OD-P3-15 Proposed; ADR-032 |
| Security | Same |
| Persistence | etcd |
| Failure/recovery | Failover does not duplicate ordinals |
| Unit | Ordinal names |
| etcd | Scale preserves identity |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Ordinals unique and stable |
| Blockers | WP-P3-04/05; OD-P3-15 approved; WP-P3-11 authorized |
| Rollback | Disable controller |
| Authorization | **ACCEPTED_WITH_EVIDENCE**. See `WP_P3_11_STATEFULSET_CONTROLLER_REPORT.md`. |

---

## WP-P3-12 — ConfigMap APIs

| Field | Content |
| :--- | :--- |
| Objective | Namespaced ConfigMap CRUD and same-namespace refs |
| Scope | Key/size caps; Workload env configMapKeyRef validation |
| Exclusions | Mounting into live containers |
| Files | core; API; tests |
| Contracts | Typed ConfigMap |
| ADR deps | OD-P3-09 Proposed; ADR-032 |
| Security | Cross-ns 403; not a Secret |
| Persistence | etcd |
| Failure/recovery | Missing ref → condition, not crash |
| Unit | Validation |
| etcd | CRUD/watch |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Refs resolve same namespace only |
| Blockers | WP-P3-02..04; OD-P3-09 approved; WP-P3-12 authorized |
| Rollback | Unmount |
| Authorization | **ACCEPTED_WITH_EVIDENCE**. See `WP_P3_12_CONFIGMAP_API_REPORT.md`. |

---

## WP-P3-13 — Secret APIs (gated)

| Field | Content |
| :--- | :--- |
| Objective | Secret kind **only if** OD-P3-08 approved |
| Scope | Typed Secret; RBAC split; redaction; no generic CRUD |
| Exclusions | Encryption/KMS; default is **do not start** |
| Files | core; security redaction; API; tests |
| Contracts | Typed Secret; list may omit values |
| ADR deps | ADR-036 |
| Security | No secret values in logs/audit/metrics/errors |
| Persistence | etcd plaintext if accepted |
| Failure/recovery | Audit fail-closed on Secret Get when PG URL set |
| Unit | Redacted debug |
| etcd | CRUD with redaction tests |
| Win/Ubuntu | Four gates + etcd |
| Acceptance | Unauthorized Get 403; no leak in observability |
| Blockers | Explicit OD-P3-08 / ADR-036 change plus WP-P3-13 authorization |
| Rollback | Unmount; delete keys |
| Authorization | **`WP_P3_13_SECRET_API_DEFERRED_BY_ARCHITECTURE`**. See `WP_P3_13_SECRET_API_REPORT.md`. |

---

## WP-P3-14 — Probe contracts and Phase 3 acceptance package

| Field | Content |
| :--- | :--- |
| Objective | Probe spec bounds and condition transitions from **injected** results; close Phase 3 matrix for in-scope WPs |
| Scope | liveness/readiness/startup fields; no live probe execution claim |
| Exclusions | CRI-Live |
| Files | core Container/Workload spec; tests; acceptance report |
| Contracts | Probe timings caps |
| ADR deps | OD-P3-16/20 Proposed; ADR-031 |
| Security | Probe exec commands bounded |
| Persistence | Conditions on status |
| Failure/recovery | Stale probe status does not flap without backoff |
| Unit | Timing validation |
| etcd | Injected results update Ready |
| Win/Ubuntu | Four gates + etcd + include-ignored suite |
| Acceptance | In-scope matrix rows PASS; deferred rows remain NOT CLAIMED |
| Blockers | Prior in-scope WPs; WP-P3-14 authorized |
| Rollback | Revert probe fields |
| Authorization | **ACCEPTED_WITH_EVIDENCE**. See `WP_P3_14_PROBE_AND_PHASE3_ACCEPTANCE_REPORT.md`. |

---

## Sequence

```text
WP-P3-00
  └─ WP-P3-00A (docs only; does not authorize implementation)
WP-P3-00 / ADR-035 / OD-P3-10 / OD-P3-11 approval + WP-P3-01 authorization
  ├─ WP-P3-01
  ├─ WP-P3-02
  └─ WP-P3-03
        └─ WP-P3-04
              ├─ WP-P3-05 ─ WP-P3-06 ─ WP-P3-07
              │              ├─ WP-P3-08 ─ WP-P3-09
              │              ├─ WP-P3-10
              │              └─ WP-P3-11
              └─ WP-P3-12
                    └─ WP-P3-13 (only if OD-P3-08)
                          └─ WP-P3-14
```

Gate 2D–2H remain a **parallel Phase 2 close-out track**, not renamed as Phase 3 WPs. Those gates are not complete. See `GATE_2D_NODE_REGISTRATION_REPORT.md` through `GATE_2H_RELIABILITY_REPORT.md`.
