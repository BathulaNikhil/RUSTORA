# WP-P3-06 — ReplicaSet Controller Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-06
- **Verdict:** **`WP_P3_06_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete
- **Next WP:** WP-P3-07 and later remain unauthorized

---

## 1. Scope and authorization

The master execution prompt authorized WP-P3-03 through WP-P3-06 sequentially. WP-P3-05 was accepted before this package started.

WP-P3-06 implements the native `ReplicaSet` catalog type, mounts typed ReplicaSet operator APIs, and registers `ReplicaSetController` on the WP-P3-05 leader-only fenced runtime. Desired replica count converges against owned `Workload` objects on etcd.

In scope:

- Native `apps.rustora.io/v1alpha1` ReplicaSet spec, selector, template, and status
- Typed ReplicaSet create/get/list/watch/update/delete and status
- Label selector matching, controller owner references, adoption of unowned matches, and release of unmatched owned children
- Deterministic child names, `MustNotExist` creates, scale-up, scale-down, and ReplicaSet finalizer deletion
- Real-etcd restart, competing managers, and leader failover

Out of scope: Deployment rollout (WP-P3-07), CRI ready counts, live container execution, scheduler, CNI, CSI, Secrets, ConfigMap handlers, worker business handlers.

## 2. Baseline branch and HEAD

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |

The working tree was already dirty before Phase 3 execution. Pre-existing WP-P3-01 through WP-P3-05 files were preserved. No reset, commit, or push was performed.

## 3. Architecture decisions applied

| Decision | Application |
| :--- | :--- |
| ADR-032 | ReplicaSet remains a native `apps.rustora.io` kind. No Kubernetes `/apis/apps/v1` claim. |
| ADR-033 | Controller logic lives in `rustora-controller` and persists through `StateStore`. REST handlers do not reconcile replicas. |
| ADR-034 | `ReplicaSetController` runs only inside the leader-only manager and writes through `FencedStore`. |
| ADR-035 | Generation increments on spec change. Delete sets server `deletionTimestamp`. Finalizer `replicaset-controller.apps.rustora.io` delays hard delete until owned Workloads are gone. |
| ADR-007 | etcd remains source of truth. PostgreSQL is unused by ReplicaSet reconciliation. |
| ADR-025 | Worker mTLS routes remain isolated. Worker principals cannot call operator ReplicaSet APIs. |
| Master honesty rule | `readyReplicas` and `availableReplicas` are child-object lifecycle counts. They are not CRI readiness. |

## 4. Implementation summary

`crates/rustora-core/src/replicaset.rs` defines `ReplicaSet`, equality-only `LabelSelector`, `WorkloadTemplate`, validators, deterministic `replica_name`, and ownership helpers. `MAX_REPLICAS` is 1000. Create rejects client status. The ReplicaSet finalizer is the DNS subdomain `replicaset-controller.apps.rustora.io`.

Typed handlers in `catalog_routes.rs` mount:

- `GET/POST /api/v1alpha1/namespaces/{ns}/replicasets`
- `GET /api/v1alpha1/namespaces/{ns}/replicasets/watch`
- `GET/PUT/DELETE /api/v1alpha1/namespaces/{ns}/replicasets/{name}`
- `PUT /api/v1alpha1/namespaces/{ns}/replicasets/{name}/status`

Create injects the ReplicaSet finalizer, strips client status, and persists through `StateStore` CAS. Update requires `resourceVersion`. Status updates cannot mutate spec. Delete requires `resourceVersion` and sets `deletionTimestamp` while the finalizer remains. Generic `/resources/replicasets` is rejected with `typed API required`.

`ReplicaSetController` watches ReplicaSet and Workload catalog prefixes. Reconcile:

1. Ensures the ReplicaSet finalizer while the object is live.
2. Adopts matching Workloads that have no controller owner.
3. Releases owned Workloads that no longer match the selector.
4. Syncs owned Workload spec/labels/annotations from the template.
5. Creates missing children with `MustNotExist` and deterministic names.
6. Scales down excess owned children, honoring Workload finalizers.
7. On ReplicaSet deletion, scales owned children to zero, then removes the ReplicaSet finalizer and hard-deletes.
8. Writes status from the observed owned child count and `observedGeneration`.

The production control plane registers `ReplicaSetController` on the existing manager. ConfigMap, Deployment, StatefulSet, DaemonSet, Job, and CronJob remain HTTP 501.

## 5. Exact changed files

WP-P3-06 files:

- `crates/rustora-core/src/replicaset.rs` (new)
- `crates/rustora-core/src/lib.rs`
- `crates/rustora-controller/src/replicaset.rs` (new)
- `crates/rustora-controller/src/lib.rs`
- `crates/rustora-controller/Cargo.toml`
- `crates/rustora-state/src/keyspace.rs`
- `crates/rustora-api/src/catalog_routes.rs`
- `apps/rustora-control-plane/src/main.rs`
- `api/openapi/v1alpha1/platform.openapi.yaml`
- `tests/tests/phase3_replicaset_controller.rs` (new)
- `tests/tests/phase3_typed_workload_api.rs`
- `docs/phase-3/WP_P3_06_REPLICASET_CONTROLLER_REPORT.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`
- `docs/phase-3/PHASE3_SCOPE_AND_BOUNDARIES.md`

Pre-existing dirty-tree files from earlier packages were left in place.

## 6. Tests added

Unit tests in `replicaset.rs`:

- valid spec accepted, including finalizer grammar
- empty selector rejected
- template missing selector labels rejected
- replicas above `MAX_REPLICAS` rejected
- selector match and mismatch
- deterministic unique replica names, including long parent names
- `observedGeneration` cannot exceed generation
- create rejects client status

Integration tests in `tests/tests/phase3_replicaset_controller.rs`:

- `unauthenticated_replicaset_list_is_401`
- `generic_replicasets_plural_is_rejected_after_auth`
- `namespaced_replicaset_list_is_forbidden_across_namespaces`
- `unmounted_deployments_remain_honest_501`
- `replicaset_api_and_controller_scale_and_delete` (ignored unless `--include-ignored`)
- `two_replicaset_managers_do_not_double_create` (ignored unless `--include-ignored`)
- `replicaset_zero_restart_missing_child_and_selector` (ignored unless `--include-ignored`)
- `replicaset_leader_failover_recreates_missing_child_without_duplicates` (ignored unless `--include-ignored`)

The live tests cover create, list, get, zero replicas, scale-up to 2, scale-down to 1, status counts, deletion with finalizer, manager restart, missing owned child recreation, selector change, stale RV 409, status/spec split, two managers without double-create, and leader failover recreation without duplicates.

## 7. Windows validation evidence

Environment: Windows MSVC, `rustc 1.100.1 (20ddd0171 2026-11-25)`. etcd 3.5.17 on `http://127.0.0.1:2379`.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace` | 0 | 225 passed / 0 failed / 79 ignored |

Ignored tests were not counted as passes.

An earlier Windows `cargo test --workspace` attempt failed during linking of `phase3_typed_workload_api` with `link.exe` exit 1140 because `D:` had insufficient free space. After deleting `target/debug/incremental`, the four gates were rerun and passed. The failed linker run is not counted as a pass.

Include-ignored real-etcd suites:

| Suite | Passed | Failed | Ignored | Exit |
| :--- | :---: | :---: | :---: | :---: |
| phase3_replicaset_controller | 8 | 0 | 0 | 0 |
| phase3_controller_runtime | 2 | 0 | 0 | 0 |
| phase3_typed_workload_api | 6 | 0 | 0 | 0 |
| control_plane_api_security_events | 8 | 0 | 0 | 0 |
| etcd_persistence_and_watch | 6 | 0 | 0 | 0 |
| leader_election_multi_instance | 1 | 0 | 0 | 0 |
| Gate 2C.5/2C.6 security suites | 73 | 0 | 0 | 0 |

## 8. Ubuntu validation evidence

Environment: Ubuntu 24.04.1 WSL, worktree `/home/nikhil/rustora-linux-work`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, etcd 3.5.17 reachable at `http://127.0.0.1:2379`.

The first Ubuntu `cargo test --workspace` after source sync failed with a rustc incremental ICE while compiling `gate2c6_wp3_certificate_rotation`. That failure is infrastructure/compiler-cache, not a product assertion. After `cargo clean -p rustora-integration-tests`, the workspace test rerun passed. The ICE run is not counted as a pass.

An earlier Ubuntu gate attempt hung after `C:` filled during WSL compile. That attempt did not complete and is not counted as evidence.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace` | 0 after rerun | 229 passed / 0 failed / 79 ignored |

Include-ignored suites with `umask 077`:

| Suite | Passed | Failed | Ignored | Exit |
| :--- | :---: | :---: | :---: | :---: |
| phase3_replicaset_controller | 8 | 0 | 0 | 0 |
| phase3_controller_runtime | 2 | 0 | 0 | 0 |
| phase3_typed_workload_api | 6 | 0 | 0 | 0 |
| control_plane_api_security_events | 8 | 0 | 0 | 0 |
| etcd_persistence_and_watch | 6 | 0 | 0 | 0 |
| leader_election_multi_instance | 1 | 0 | 0 | 0 |
| Gate 2C.5/2C.6 security suites | 73 | 0 | 0 | 0 |

Ignored tests were executed with `--include-ignored` and are counted here as executed evidence, not as workspace-gate passes.

## 9. Security review

ReplicaSet operator routes require OIDC JWT and deny-by-default RBAC. `enforce_authn_authz` rejects `WorkerNode` principals on operator REST APIs. Unauthenticated ReplicaSet list returns 401. Cross-namespace list returns 403. Generic `/resources/replicasets` cannot bypass typed admission. Controllers write only through `FencedStore`. Worker agents still have no `rustora-state` or `rustora-controller` dependency. Worker ADR-025 routes remain HTTP 501 after mTLS authz. ReplicaSet create/update/status errors are sanitized before the client response.

In-process controllers bypass HTTP RBAC, as ADR-033 trust boundary 8 already records. Compensating controls remain leader-only sessions, store fencing, CAS, and tests.

## 10. Failure and recovery behavior

- Missing ReplicaSet reconcile is a no-op.
- Child create conflicts, already-exists, and fencing failures requeue through the manager.
- Excess children with finalizers receive `deletionTimestamp` and are not force-deleted.
- ReplicaSet delete keeps the object until owned Workloads are gone and the ReplicaSet finalizer is removed.
- Manager restart relists authoritative etcd state and keeps the desired child count.
- After leader shutdown, the remaining manager recreates a deleted owned child and the owned count stays at the desired replica count.
- Two managers elect one leader and do not create extra children.
- Stale ReplicaSet `resourceVersion` returns 409.

## 11. Known limitations

- `readyReplicas` and `availableReplicas` equal the owned child-object count. They are not CRI or probe readiness.
- Live container execution is not claimed.
- Worker business handlers remain HTTP 501 after authz.
- ConfigMap, Deployment, StatefulSet, DaemonSet, Job, and CronJob remain HTTP 501.
- One worker runs per controller; same-key reconciles are serialized. Duplicate events coalesce in the WP-P3-05 queue.
- Dedicated injected Workload create/delete failure tests were not added; CAS/conflict requeue is inherited from the controller runtime.
- Adoption takes matching Workloads that have no controller owner. A Workload already controlled by another ReplicaSet is not stolen.
- P3-C10 Ready/condition rules remain later work under OD-P3-16 / WP-P3-14.
- P3-REC-05 etcd-outage fail-closed behavior remains inherited from `StateStore`.
- P3-REC-07 delete-with-finalizers during failover was not separately executed.
- Axum JSON unknown-field rejection currently returns HTTP 422 rather than 400.
- Gate 2C.6 status is unchanged.

## 12. Acceptance matrix evidence

| Criterion | Evidence | Result |
| :--- | :--- | :--- |
| Controller registered with runtime | `apps/rustora-control-plane/src/main.rs` registers `ReplicaSetController` | PASS |
| Desired replica count converges | Live etcd scale-up to 2 and scale-down to 1 | PASS |
| Workload ownership | Generated children carry controller owner references; selector change releases unmatched children and recreates matching ones | PASS |
| Scale-up and scale-down | `replicaset_api_and_controller_scale_and_delete` | PASS |
| Retries do not duplicate Workloads | Deterministic names, `MustNotExist`, two-manager test, failover recreate count stays 2 | PASS |
| Status reflects observed state | Live get asserts `status.replicas` and `observedGeneration` | PASS |
| Deletion and finalizers | Delete sets deletionTimestamp; controller removes children then ReplicaSet | PASS |
| Restart and leadership failover | Restart keeps 2 children; failover recreates a missing child without duplicates | PASS |
| Integration tests on actual StateStore | Windows and Ubuntu `phase3_replicaset_controller` 8/0/0 | PASS |

## 13. Final verdict

**`WP_P3_06_ACCEPTED_WITH_EVIDENCE`**

Windows and Ubuntu four gates passed. Real-etcd ReplicaSet scale, restart, competing-manager, and failover suites passed on both platforms. Gate 2C.5/2C.6 regression suites remained green. Live container execution is not claimed. Phase 3 is not complete. WP-P3-07 and later remain unauthorized.
