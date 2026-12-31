# WP-P3-04 — Typed Workload APIs Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-04
- **Verdict:** **`WP_P3_04_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete
- **Next WP:** WP-P3-05 is authorized by the 2026-12-22 master execution prompt and may start after this acceptance

---

## 1. Scope and authorization

The master execution prompt authorized WP-P3-03 through WP-P3-06 sequentially. WP-P3-03 was accepted before this package started.

WP-P3-04 mounts live typed operator APIs for native `Workload` and operator `NodeWorkload` reads, persists them through `StateStore`/etcd, enforces metadata lifecycle and status/spec separation, and cuts reserved catalog plurals off generic `/resources/{plural}` and gRPC generic resource calls.

In scope:

- Workload create/get/list/watch/update/delete and status subresource
- NodeWorkload operator list/get/watch and status subresource
- etcd catalog keys, CAS, resourceVersion, pagination, finalizers
- Generic catalog plural cutoff on REST and gRPC after authentication/authorization
- OpenAPI honesty for live versus still-unimplemented catalog operations
- Real-etcd integration tests

Out of scope: worker business handlers (remain 501), ConfigMap APIs (WP-P3-12), ReplicaSet APIs/controllers (WP-P3-06), scheduler, CNI, CSI, Secrets.

## 2. Baseline branch and HEAD

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |

The working tree was already dirty before Phase 3 execution. Pre-existing WP-P3-01/02/03 files were preserved. No reset, commit, or push was performed.

## 3. Architecture decisions applied

| Decision | Application |
| :--- | :--- |
| ADR-032 | Native `workloads.rustora.io` / `nodes.rustora.io` paths and catalog keys. Generic catalog plurals rejected. |
| ADR-035 | Server-owned metadata, generation iff spec changes, finalizer/deletion lifecycle, CAS, status/spec split. |
| ADR-014 | Versioned `/api/v1alpha1` REST; no `/api/v1`. |
| ADR-007 | etcd remains the workload source of truth. PostgreSQL is unused for catalog persistence. |
| ADR-025 | Worker routes stay on mTLS and remain HTTP 501 after authz. |
| Watch path lock | Typed watch is `GET /api/v1alpha1/namespaces/{ns}/{plural}/watch`. |
| NodeWorkload operator writes | Operator POST/PUT/DELETE remain unimplemented; assignment writes stay controller-owned. |

## 4. Implementation summary

Typed handlers live in `crates/rustora-api/src/catalog_routes.rs` and are merged into the existing REST router.

Live operations:

| Method | Path | Result |
| :--- | :--- | :--- |
| POST | `/api/v1alpha1/namespaces/{ns}/workloads` | 201 |
| GET | `/api/v1alpha1/namespaces/{ns}/workloads` | 200 paginated |
| GET | `/api/v1alpha1/namespaces/{ns}/workloads/watch` | 200 SSE |
| GET | `/api/v1alpha1/namespaces/{ns}/workloads/{name}` | 200 |
| PUT | `/api/v1alpha1/namespaces/{ns}/workloads/{name}` | 200 |
| DELETE | `/api/v1alpha1/namespaces/{ns}/workloads/{name}?resourceVersion=` | 200 |
| PUT | `/api/v1alpha1/namespaces/{ns}/workloads/{name}/status` | 200 |
| GET | `/api/v1alpha1/namespaces/{ns}/nodeworkloads` | 200 |
| GET | `/api/v1alpha1/namespaces/{ns}/nodeworkloads/watch` | 200 SSE |
| GET | `/api/v1alpha1/namespaces/{ns}/nodeworkloads/{name}` | 200 |
| PUT | `/api/v1alpha1/namespaces/{ns}/nodeworkloads/{name}/status` | 200 |

Honest 501 after OIDC/RBAC:

- NodeWorkload POST/PUT/DELETE
- ConfigMap, ReplicaSet, Deployment, StatefulSet, DaemonSet, Job, CronJob typed paths
- `GET /api/v1alpha1/catalog`

Create stamps server `ObjectMeta`. Update preserves status, increments generation only when spec changes, rejects UID changes, freezes spec and owner references during deletion, and hard-deletes when the last finalizer is removed. Delete requires `resourceVersion`, sets `deletionTimestamp` when finalizers remain, and refuses owner hard-delete while a same-namespace Workload or NodeWorkload has `blockOwnerDeletion`. Reads stamp `resourceVersion` from the store. Isolated test keyspaces rewrite ADR-032 `/rustora/v1/...` suffixes onto the configured root prefix.

## 5. Exact changed files

WP-P3-04 files in this package:

- `crates/rustora-api/src/catalog_routes.rs` (new)
- `crates/rustora-api/src/lib.rs`
- `crates/rustora-api/src/rest.rs`
- `crates/rustora-api/src/grpc.rs`
- `crates/rustora-core/src/lib.rs`
- `crates/rustora-core/src/workload.rs`
- `crates/rustora-core/src/node.rs`
- `crates/rustora-core/src/resource.rs`
- `crates/rustora-state/src/keyspace.rs`
- `api/openapi/v1alpha1/platform.openapi.yaml`
- `tests/tests/foundation_contracts.rs`
- `tests/tests/control_plane_api_security_events.rs`
- `tests/tests/phase3_typed_workload_api.rs` (new)
- `docs/phase-3/WP_P3_04_TYPED_WORKLOAD_APIS_REPORT.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`

Pre-existing dirty-tree files from earlier packages were left in place.

## 6. Tests added

`tests/tests/phase3_typed_workload_api.rs`:

- Unauthenticated typed list returns 401
- Worker JWT on typed list returns 403
- Authenticated generic catalog plurals return 400 `typed API required`
- Unmounted catalog kinds, NodeWorkload create, and catalog discovery return 501 after authz
- Real etcd CRUD, namespace isolation, RBAC deny, pagination, metadata-only generation, spec generation, stale RV 409, concurrent CAS, status/spec split, observedGeneration overflow, owner UID immutability, finalizer deletion lifecycle, NodeWorkload get/status, typed watch, and gRPC catalog cutoff

Generic Phase 1 REST/gRPC tests now use non-catalog plural `widgets`.

## 7. Windows validation evidence

Environment: Windows MSVC, `rustc 1.100.1 (20ddd0171 2026-11-25)`.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace` | 0 | 210 passed / 0 failed / 73 ignored |

Ignored tests were not counted as passes.

Include-ignored real-etcd suites on `http://127.0.0.1:2379` (etcd 3.5.17):

| Suite | Passed | Failed | Ignored | Exit |
| :--- | :---: | :---: | :---: | :---: |
| phase3_typed_workload_api | 6 | 0 | 0 | 0 |
| control_plane_api_security_events | 8 | 0 | 0 | 0 |
| etcd_persistence_and_watch | 6 | 0 | 0 | 0 |
| leader_election_multi_instance | 1 | 0 | 0 | 0 |
| Gate 2C.5/2C.6 security suites | 73 | 0 | 0 | 0 after one rerun |

The first `gate2c6_wp5_revocation_cache` include-ignored attempt failed with Windows cargo error 183 (`Cannot create a file when that file already exists`) while creating `target/debug/build/heck/.../out`. That was a transient build-directory race, not a test assertion failure. The rerun exited 0 with 5 passed / 0 failed / 0 ignored. The failed first attempt is not counted as a pass.

## 8. Ubuntu validation evidence

Environment: Ubuntu 24.04.1 WSL, worktree `/home/nikhil/rustora-linux-work`, `rustc 1.100.1`, etcd 3.5.17.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace` | 0 | 214 passed / 0 failed / 73 ignored |

Include-ignored suites with `umask 077`: exit 0. `phase3_typed_workload_api` 6/0/0; `control_plane_api_security_events` 8/0/0; `etcd_persistence_and_watch` 6/0/0; `leader_election_multi_instance` 1/0/0; Gate 2C.5/2C.6 security suites 73/0/0.

## 9. Security review

Typed catalog routes require OIDC JWT and deny-by-default RBAC. Worker principals are denied by `RbacAuthorizer`. Unauthenticated requests fail closed with 401 before catalog validation. Generic catalog plurals cannot bypass typed admission after authorization. Cross-namespace list is 403. Worker ADR-025 routes remain mTLS-only and 501 after authz. Store errors with `INTERNAL` are sanitized before the client response.

## 10. Failure and recovery behavior

Missing store returns 503. Duplicate create is 409. Stale `resourceVersion` is 409. Delete without `resourceVersion` is 400. Deleting an already-deleting object with remaining finalizers is 412. Compacted watch starts return 412 through the existing StateStore watch mapping. Concurrent updates yield one winner and one 409.

## 11. Known limitations

- Worker register/heartbeat/list/watch/status remain HTTP 501 after authz.
- Operator NodeWorkload create/update/delete remain HTTP 501; assignment records are seeded through StateStore in tests.
- ConfigMap and controller typed APIs remain HTTP 501.
- Catalog discovery remains HTTP 501 and `unverified-foundation`.
- Axum JSON unknown-field rejection currently returns HTTP 422 rather than 400.
- Owner existence is not resolved against live owner objects; UID swaps and multi-controller lists are rejected.
- `blockOwnerDeletion` scanning currently covers Workload and NodeWorkload collections only.
- Live container execution is not claimed.
- Gate 2C.6 status is unchanged.

## 12. Acceptance matrix evidence

| Criterion | Evidence | Result |
| :--- | :--- | :--- |
| Approved typed handlers mounted | Router merge; unauth 401; live CRUD 200/201 | PASS |
| StateStore-backed API | Catalog keys persisted; generic Phase 1 keys unused | PASS |
| CAS and resourceVersion | Stale RV 409; concurrent update one winner | PASS |
| Status/spec separation | Main-path status 400; status update preserves spec/generation | PASS |
| Generic plural cutoff | REST 400 and gRPC InvalidArgument for catalog plurals | PASS |
| OpenAPI matches runtime | Workload/NodeWorkload live 200; worker and unmounted kinds 501 | PASS |
| Integration tests on real etcd | Windows and Ubuntu include-ignored `phase3_typed_workload_api` | PASS |

## 13. Final verdict

**`WP_P3_04_ACCEPTED_WITH_EVIDENCE`**

Windows and Ubuntu four gates passed. Real-etcd typed API, generic cutoff, and Gate 2C.5/2C.6 regression suites passed on both platforms. Worker business handlers and later catalog kinds remain honestly unimplemented.
