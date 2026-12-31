# WP-P3-03 — Worker Authorization Hardening Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-03
- **Verdict:** **`WP_P3_03_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete
- **Next WP:** WP-P3-04 is authorized by the 2026-12-22 master execution prompt and may start after this acceptance

---

## 1. Scope and authorization

The user master execution prompt authorized WP-P3-03 through WP-P3-06 sequentially. Historical WP-P3-02-only authorization text in `PHASE3_ARCHITECTURE_APPROVAL_RECORD.md` is retained. An append-only authorization note records the later prompt.

WP-P3-03 implements production authorization for worker-facing APIs on top of existing mTLS authentication. Authentication is not treated as authorization. Worker business handlers for register, heartbeat, list, watch, and status remain HTTP 501 after successful authz.

In scope:

- Deny unknown worker operations
- Eliminate `ListWorkloads` fallthrough
- Enforce node self-scope and cross-node deny
- Isolate workers from operator REST, operator gRPC, and admin revoke
- Keep workers off etcd
- Audit authn/authz denials
- Preserve Gate 2C.6 revoke/renew/self-scope behavior

Out of scope: live worker workload handlers, typed operator APIs, controllers, scheduler, CNI, CSI.

## 2. Baseline branch and HEAD

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |

The working tree was already dirty before this package. Pre-existing WP-P3-01/02 files and Phase 3 ADRs were preserved. No reset, commit, or push was performed.

## 3. Architecture decisions applied

| Decision | Application |
| :--- | :--- |
| ADR-025 | Worker mTLS identity from verified peer certificate; unknown operations Deny |
| ADR-022 | Agent crates remain isolated from `rustora-state` and etcd |
| ADR-030 / Gate 2C.6 | Revoke, renew, rotation, and session fail-closed behavior unchanged |
| OD-P3-18 | Unknown worker operation is never authorized as `ListWorkloads` |
| ADR-014 | Structured API errors; no raw internal leakage on worker denials |

ADR-025 Review R2 records the unknown-operation Deny change.

## 4. Implementation summary

### Worker HTTP authorization

`classify_worker_operation` returns `None` for unknown methods, unknown suffixes, extra path segments, and admin revoke. Middleware denies `None` with `permission_denied` and audit reason `worker_authz_denied:unknown_operation`. The previous `unwrap_or(ListWorkloads)` fallthrough is gone.

Approved worker routes, all behind mTLS middleware:

| Method | Path | Operation | After successful authz |
| :--- | :--- | :--- | :--- |
| PUT | `/api/v1alpha1/nodes/{name}/register` | Register | 501 |
| POST | `/api/v1alpha1/nodes/{name}/heartbeat` | Heartbeat | 501 |
| GET | `/api/v1alpha1/nodes/{name}/workloads` | ListWorkloads | 501 |
| GET | `/api/v1alpha1/nodes/{name}/workloads/watch` | WatchWorkloads | 501 |
| PUT | `/api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status` | UpdateWorkloadStatus | 501 |
| POST | `/api/v1alpha1/nodes/{name}/credentials/renew` | RenewCredentials | Gate 2C.6 handler |
| GET | `/api/v1alpha1/nodes/{name}/credentials` | GetCredentials | Gate 2C.6 handler |
| any | `/api/v1alpha1/nodes/{name}/{*worker_path}` | unknown | 401 without cert; 403 with cert |
| POST | `/api/v1alpha1/nodes/{name}/credentials/revoke` | not a worker op | OIDC admin route |

Missing certificate is 401. Cross-node list/watch/status is 403 and never reaches 501. Own-node deferred operations remain 501.

### Operator isolation

- Operator REST denies `PrincipalKind::WorkerNode` even if an authorizer would allow.
- Operator gRPC leadership and resource RPCs deny worker principals.
- `RbacAuthorizer` denies worker principals before policy evaluation.
- Phase 3 catalog RBAC strings are inventoried in `PHASE3_CATALOG_RBAC_RESOURCES` and are not granted by default.
- Status resource plural is `nodeworkloadstatus`.

### Audit and error handling

Worker mTLS authentication already fail-closes audit. WP-P3-03 audits unknown operations, missing path scope, scope mismatch, invalid worker session, and privilege-escalation attempts. Worker authorization errors are sanitized to unauthenticated, permission denied, or unavailable.

## 5. Exact changed files

WP-P3-03 implementation files:

- `crates/rustora-api/src/worker_authz.rs`
- `crates/rustora-api/src/worker_routes.rs`
- `crates/rustora-api/src/rest.rs`
- `crates/rustora-api/src/grpc.rs`
- `crates/rustora-security/src/worker_authz.rs`
- `crates/rustora-security/src/rbac.rs`
- `crates/rustora-security/src/lib.rs`
- `crates/rustora-security/src/mtls_authn.rs`
- `tests/tests/gate2c5_wp4_worker_authorization.rs`
- `tests/tests/gate2c5_wp5_worker_route_mounts.rs`
- `tests/tests/foundation_contracts.rs`
- `docs/architecture/adrs/ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md`
- `docs/phase-3/WP_P3_03_WORKER_AUTHORIZATION_HARDENING_REPORT.md`
- Phase 3 status, plan, matrix, dependency, risk, approval, and scope records

`foundation_contracts.rs` also contains WP-P3-02 catalog contract tests. WP-P3-03 added the worker crate-isolation assertion, including `etcd-client`.

## 6. Tests added

- `wp4_unknown_operation_is_denied_not_list_workloads`
- `wp4_worker_cannot_use_operator_catalog_path_through_worker_middleware`
- `wp4_cross_node_list_watch_and_status_never_return_501`
- `wp4_authorized_own_list_watch_status_remain_501`
- `wp4_production_unknown_worker_path_is_denied`
- `wp4_worker_cert_cannot_call_operator_rest_or_admin_revoke`
- `wp5_wrong_method_does_not_expose_unintended_handler` now expects 403
- `classifier_recognizes_approved_operations_and_rejects_unknown`
- `approved_self_operations_are_closed_allow_list`
- `worker_principals_and_ungranted_catalog_resources_are_denied`
- `operator_rest_denies_worker_jwt_even_if_authorizer_allows`
- `unknown_worker_path_fails_closed_instead_of_not_found`
- `admin_revoke_remains_oidc_not_worker_unknown_operation`
- `grpc_leadership_denies_worker_principal_even_if_authorizer_allows`
- `worker_agent_manifests_do_not_depend_on_etcd_or_controller`
- `denies_certificate_directory_identity_mismatch`

Existing Gate 2C.5 / 2C.6 suites remain the regression evidence for missing/invalid/expired/revoked certificates, unknown serials, cross-node renew/get, and revoke/renew.

## 7. Windows validation evidence

Environment: Windows MSVC, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS; advisories/bans/licenses/sources ok |
| `cargo test --workspace` | 0 | 205 passed / 0 failed / 71 ignored |

Ignored workspace tests were not counted as passes. Real etcd 3.5.17 was available at `http://127.0.0.1:2379`.

Include-ignored Gate 2C.5/2C.6 security suites on Windows: exit 0, 73 passed / 0 failed / 0 ignored.

| Suite | Passed |
| :--- | :---: |
| gate2c5_wp2 | 8 |
| gate2c5_wp3 | 4 |
| gate2c5_wp4 | 13 |
| gate2c5_wp5 | 5 |
| gate2c5_wp6 | 4 |
| gate2c5_wp7 | 2 |
| gate2c6_wp2 | 5 |
| gate2c6_wp3 | 5 |
| gate2c6_wp4 | 4 |
| gate2c6_wp5 | 5 |
| gate2c6_wp6 | 7 |
| gate2c6_wp7 | 9 |
| gate2c6_wp9c | 2 |

## 8. Ubuntu validation evidence

Environment: Ubuntu 24.04.1 WSL, worktree `/home/nikhil/rustora-linux-work`, `rustc 1.100.1`.

| Command | Exit code | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace` | 0 | 209 passed / 0 failed / 71 ignored |

Include-ignored Gate 2C.5/2C.6 security suites on Ubuntu with real etcd 3.5.17: exit 0, 73 passed / 0 failed / 0 ignored.

First Ubuntu include-ignored attempt failed in `gate2c5_wp7_control_plane_wiring` because a tempfile CA key was created as Unix mode 0644. That is an environment umask issue, not an authorization regression. The successful rerun used `umask 077`. The failed first attempt is not counted as a pass.

## 9. Security review

Internal security review found no remaining `ListWorkloads` fallthrough and no unauthenticated worker handler path.

Allowed behavior: a valid worker certificate on its own approved path is authorized. Deferred business routes then return 501. Credential renew/get remain live Gate 2C.6 handlers.

Denied behavior: missing cert 401; unknown operation 403; cross-node 403; worker certificate on operator REST 401 because those routes stay OIDC; WorkerNode JWT on operator REST/gRPC 403 even with an allow-all authorizer; admin revoke remains OIDC and is not swallowed by the worker catch-all.

Worker isolation from etcd is enforced by crate boundaries: `apps/rustora-agent` and `crates/rustora-node-agent` do not depend on `rustora-state`, `rustora-controller`, or `etcd-client`.

## 10. Failure and recovery behavior

Authorization fails closed. Unknown operations, identity mismatch, missing scope, and worker attempts on operator APIs are denied. Revoked, expired, unknown, and pending-audit certificates remain 401 through existing Gate 2C.5/2C.6 policy. Audit sink failure on worker authentication remains fail-closed. Worker business mutations are not implemented and cannot succeed through 501 routes.

## 11. Known limitations

- Register, heartbeat, list, watch, and status remain HTTP 501 after successful authz. Gate 2D owns those business handlers.
- `assert_resource_owned_by_session` is implemented and unit-tested, but object-UID ownership cannot run until Gate 2D loads assignment records. Current isolation is certificate identity versus path node name.
- Worker etcd isolation is proven by crate manifests, not by a live worker process attempting etcd.
- Operator REST called with only a worker certificate returns 401 because those routes require OIDC Bearer credentials.
- Discovery, health, and metrics remain the existing P2-LIM-09 unauthenticated surfaces.
- gRPC remains loopback operator transport (P2-LIM-01 / OD-P3-12).
- Typed operator catalog handlers remain unmounted until WP-P3-04.
- Gate 2C.6 status is unchanged.

## 12. Acceptance matrix evidence

| Criterion | Evidence | Result |
| :--- | :--- | :--- |
| Every worker route has an explicit authorization outcome | Route table in §4; WP4/WP5 tests | PASS |
| Unknown operations denied | `wp4_unknown_operation_is_denied_not_list_workloads`; `wp4_production_unknown_worker_path_is_denied`; classifier unit test | PASS |
| No authorization fallthrough | Source search finds no `unwrap_or(ListWorkloads)`; unknown GET on `/register` is 403, not list | PASS |
| Cross-node access denied | `wp4_cross_node_list_watch_and_status_never_return_501`; WP5 cross-node tests | PASS |
| Worker access remains isolated | Operator REST/gRPC deny; admin revoke stays OIDC; catalog RBAC ungranted | PASS |
| Existing accepted security behavior intact | Windows and Ubuntu include-ignored Gate 2C.5/2C.6 suites | PASS |
| Tests demonstrate allowed and denied behavior | Own-scope 501 after authz; deny cases above | PASS |
| P3-C19 Unknown worker ops Deny | OD-P3-18 implementation and tests | PASS |

## 13. Final verdict

**`WP_P3_03_ACCEPTED_WITH_EVIDENCE`**

Windows and Ubuntu four gates passed. Real-etcd Gate 2C.5/2C.6 security suites passed on both platforms after the Ubuntu umask rerun. Worker authorization is deny-by-default. Worker business handlers remain honestly unimplemented.
