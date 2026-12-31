# Phase 3 Cross-Namespace Authorization Security Remediation Report

- **Date:** 2026-12-28
- **Branch / HEAD:** `main` / `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` (unchanged; no commit or push)
- **Verdict:** **`PHASE_3_CROSS_NAMESPACE_SECURITY_FIXED`**
- **Finding ID:** `P3-SEC-01` (High), closed. Tracked as R-P3-39 in `PHASE3_RISK_REGISTER.md`.
- **Evidence directory (`EV`):** `D:\rustora-tmp\p3-xns-20261228`. It is outside the repository and is not backed up.

## 1. Executive summary

A user allowed to list one namespace could read objects from another by editing the `continueToken` of a list request. The defect was reproduced on all nine namespaced catalog kinds, fixed in two places, and covered by 68 new tests.

The full workspace suite passes on Windows (466 passed) and Ubuntu (473 passed) with no failures. An independent reviewer could not extract any foreign object from the fixed code and found no open Critical or High issue.

## 2. Original vulnerability

First recorded as "Open, High" in section 13 of `docs/phase-2/GATE_2D_FINAL_VALIDATION_AND_ACCEPTANCE_REPORT.md`, where it was reproduced for workloads only. That report is a historical record and was not edited. This report closes the finding.

The namespace in the path was authorized correctly on every page. The token was not checked at all.

## 3. Confirmed reproduction

`alice` may use `team-a` and gets 403 on `payroll`. On the unfixed code:

```text
GET /api/v1alpha1/namespaces/team-a/workloads?limit=500&continueToken=<team-a token with the namespace changed to payroll>
-> HTTP 200 leaked 3 foreign: payroll/payroll-secret-1, payroll/payroll-secret-2, payroll/payroll-secret-3
```

- Four attacks worked on every kind, at `limit=1` and `limit=500`: a changed namespace, a replayed `payroll` token, a constructed key, and a kind prefix with no namespace.
- A `team-a` reader could also reach `team-a-x`. Exposure covered namespaces whose keys sort before the authorized one.
- Tokens such as `/` started the read at the beginning of etcd. The API then returned 500 because it could not decode what it found.

Evidence: `EV\red-before-fix.log`, 39 passed and 28 failed. Every failure came from this defect. That run used an earlier 67-test version, before `foreign_tokens_are_rejected_before_store_access` and the `resourceVersion` cases were added.

## 4. Affected resource kinds

All routes are `GET /api/v1alpha1/namespaces/{namespace}/{plural}`. For every kind:

- **Namespace source:** the request path.
- **Authorization point:** `authorize(Action::List)` in `list_catalog_objects_inner`, on every request.
- **Token handling and query:** `validate_continue_token`, then `StateStore::list_page` with the prefix of the authorized kind and namespace.

| Kind | Plural | Handler | Before the fix | After the fix | Regression tests |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Workload | `workloads` | `catalog_routes.rs` `list_workloads` | Reproduced | Not reproduced | `workload::*` (7) |
| NodeWorkload | `nodeworkloads` | `catalog_routes.rs` `list_node_workloads` | Reproduced | Not reproduced | `nodeworkload::*` (7) |
| ReplicaSet | `replicasets` | `catalog_routes.rs` `list_replicasets` | Reproduced | Not reproduced | `replicaset::*` (7) |
| Deployment | `deployments` | `catalog_deployment.rs` `list_deployments` | Reproduced | Not reproduced | `deployment::*` (7) |
| Job | `jobs` | `catalog_named.rs` `list_named` | Reproduced | Not reproduced | `job::*` (7) |
| CronJob | `cronjobs` | `catalog_named.rs` `list_named` | Reproduced | Not reproduced | `cronjob::*` (7) |
| DaemonSet | `daemonsets` | `catalog_named.rs` `list_named` | Reproduced | Not reproduced | `daemonset::*` (7) |
| StatefulSet | `statefulsets` | `catalog_named.rs` `list_named` | Reproduced | Not reproduced | `statefulset::*` (7) |
| ConfigMap | `configmaps` | `catalog_named.rs` `list_named` | Reproduced | Not reproduced | `configmap::*` (7) |

Other list paths checked:

- **Node list:** cluster-scoped, and already has its own prefix check from Gate 2D.
- **Watch, generic REST list, gRPC list:** they take no continuation token.
- **Secret:** no route is mounted.

## 5. Root cause

A combination of two gaps:

1. **The token was not bound to the authorized scope.** The token is the raw etcd key of the last object on the previous page. `list_catalog_objects_inner` passed the client's value to the store unchecked.
2. **The store did not enforce its prefix.** `EtcdStateStore::list_page` read from the token up to the end of the authorized prefix. A token that sorts earlier widened that range into other namespaces and kinds.

Per-request authorization itself was correct. The query did not stay inside what had been authorized.

## 6. Security invariant

**A continuation token must never grant or expand access beyond the permissions of the authenticated principal for the current request.**

The order for every page is: check the namespace label, authenticate and authorize the path namespace, check limits, check the token, query the store.

## 7. Implementation

| Layer | Change |
| :--- | :--- |
| API, `validate_continue_token` | The token must be a valid object key of exactly the authorized kind and namespace. Anything else returns 400 before the store is used. The message is fixed and the detail text reveals nothing about other namespaces. |
| Store, `EtcdStateStore::list_page` | Rejects a continuation key outside the requested prefix with `InvalidArgument`. This protects every current and future caller. |

Either check alone stops the leak. The reviewer confirmed this by removing each one in a scratch copy.

**Design decisions**

- **Token format unchanged.** No signing, encryption, expiry or new dependency was added.
- **Tokens are not bound to a principal.** A token is only a position inside a collection that is authorized again on each request. Another user's token gives 403 without a grant, and only the caller's own permitted data with one.
- **Selectors:** these list APIs have no selectors or filters to bind. `limit` may change between pages.
- **Expiry is not supported,** so expired-token tests do not apply.

Adding signed or expiring tokens would be an architecture decision. It is not needed for the invariant.

## 8. Files changed

| File | Change |
| :--- | :--- |
| `crates/rustora-api/src/catalog_routes.rs` | Token check |
| `crates/rustora-state/src/etcd.rs` | Prefix guard in `list_page` |
| `crates/rustora-state/src/store.rs` | Contract comment on `list_page` |
| `tests/tests/phase3_cross_namespace_list_authorization.rs` | New, 68 tests |
| `docs/phase-3/PHASE_3_CROSS_NAMESPACE_AUTHORIZATION_SECURITY_REMEDIATION_REPORT.md` | New, this report |
| `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`, `PHASE3_RISK_REGISTER.md`, `PHASE3_IMPLEMENTATION_STATUS.md` | Status and traceability entries added |

The first four were also copied to the Ubuntu worktree.

## 9. Regression tests

Seven tests per kind, 63 in total:

| Task test | Test name | What it proves |
| :--- | :--- | :--- |
| A | `cross_namespace_token_never_returns_payroll` | No `payroll` object is returned for four attacks and two page sizes, with and without `resourceVersion`. Repeated without `resourceVersion` for a caller who may read both namespaces |
| B | `direct_authorization_is_enforced` | `payroll` list and get are 403, `team-a` works, no login is 401 |
| C | `same_namespace_pagination_is_complete` | Every object exactly once, in order, all in `team-a` |
| D | `token_tampering_is_rejected` | 21 bad tokens are rejected: encoding, empty, malformed, other namespace, other kind, other keyspace |
| D | `foreign_token_error_is_uniform` | The error does not reveal whether a `payroll` object exists |
| D | `token_survives_deletion_and_limit_change` | Valid tokens keep working |
| E | `revocation_between_pages_is_enforced` | A revoked user gets 403 on the next page |

Five more: the store guard, the cluster-scoped Node list, pinned `resourceVersion` paging, a check that every enabled namespaced kind is covered, and `foreign_tokens_are_rejected_before_store_access`. The last two need no etcd, so a plain `cargo test` runs them.

Test F (existing behavior) is covered by the existing Phase 3, REST and gRPC suites in sections 10 and 11. The leak checks inspect response bodies independently of the status code, and each per-kind test first proves that `payroll` holds objects.

## 10. Windows validation

`rustc 1.100.1`, temporary etcd 3.5.17 on `127.0.0.1:2379`.

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | Clean |
| `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings` | 0 | Clean |
| `cargo test --workspace --all-features --offline --no-run` | 0 | Built |
| `cargo test --offline -p rustora-integration-tests --test phase3_cross_namespace_list_authorization -- --include-ignored --test-threads=1` | 0 | 68 passed |
| `cargo test --workspace --offline --no-fail-fast -- --include-ignored --test-threads=1 --skip real_containerd_ --skip t_aud_persist_retrieve_idempotent_and_integrity` | 0 | 466 passed, 0 failed, 4 skipped |
| `cargo deny --offline check` | 0 | OK |

Phase 3 suites: 118 passed (50 existing, 68 new). Gate 2D: 24. Gate 2C.5: 36. Gate 2C.6: 39. Logs: `EV\win-*.log`.

## 11. Ubuntu validation

Ubuntu 24.04.1 under WSL, `rustc 1.100.1`, temporary etcd 3.5.17. The 163 source files match Windows exactly (`EV\ubuntu-sync.log`).

| Command | Exit | Result |
| :--- | :---: | :--- |
| Format, clippy, test build, deny (as above) | 0 | Clean |
| New security suite (as above) | 0 | 68 passed |
| Workspace tests, skipping only `real_containerd_` | 0 | 473 passed, 0 failed, 5 skipped |

Phase 3 suites: 118 passed. Gate 2D: 24. Gate 2C.5: 36. Gate 2C.6: 40. Logs: `EV\ubuntu-*.log`.

**Skipped on both:** `real_containerd_*`, which is Gate 2E scope. **Skipped on Windows only:** the PostgreSQL audit test, which passed on Ubuntu against a scratch database that was then dropped.

**Disk space:** the WSL disk is on `C:`, which had 6.9 GB free before the run. Inspection found 67 GB of Rust build output in WSL: `~/rustora-linux-target` (51 GB) and `~/rustora-linux-work/target` (16 GB). Nothing was deleted. The run used a guard set to abort below 1.5 GB; the lowest reading was 5.28 GB. The guard readings are in `EV\ubuntu-guard.txt`; the free-space and directory sizes before the run were observed interactively and not logged. The shortage itself remains and needs the owner's decision.

## 12. Independent security review

A separate reviewer, instructed to work read-only, traced all nine routes and ran its own exploit probes.

- **Token probe:** 5,343 of 29,316 requests leaked on the old code, 0 of 29,316 on the fixed code. All 864 accepted tokens returned exactly the expected objects.
- **Also tried without success:** encoded and malformed namespace paths, repeated parameters, HEAD and other methods, old revisions after deletion, another user's token, existence checks through errors, metrics or timing, and names up to 253 bytes.
- **Conclusion:** the fix closes the issue on all nine endpoints. No unresolved Critical or High issue.

The reviewer found one gap in the new tests (F1): no foreign token was combined with `resourceVersion`. Test A now covers it. The reviewer re-ran its mutation (route check skipped when `resourceVersion` is set, store guard removed) and the test failed for all nine kinds, as it should. On the real code all 68 tests pass. Production code has not changed since the review, confirmed by hash. The reviewer also checked this report against the raw logs, and its corrections are included.

## 13. Remaining findings

None allows cross-namespace access through list requests. All except F1 predate this fix, and none was changed here.

| ID | Severity | Finding | Status |
| :--- | :--- | :--- | :--- |
| F1 | Low | Test gap for tokens with `resourceVersion` | Closed |
| F2 | Low | A future or compacted `resourceVersion` returns a generic 500 instead of a 4xx | Open |
| F3 | Low | A rejected token is audited only as an allowed list request, so probing shows up only in the error metric | Open |
| F4 | Low | A page read at a pinned `resourceVersion` reports the current revision. Clients should reuse the first page's value | Open |
| F5 | Low | An open watch is authorized only when it starts (code reading) | Open |
| F6 | Low | The owner-deletion check reads at most 1,000 objects per kind (code reading) | Open |
| F7 | Info | A malformed query such as `limit=abc` is rejected before authentication | Open |
| F8 | Info | OpenAPI does not list the 400 response for these nine list operations | Open |
| F9 | Info | Keyspace roots over about 660 bytes would make valid tokens exceed the 1,024-byte limit | Open |

**Not tested:** a real network listener or TLS, forced compaction or etcd failure in the middle of paging, and log output. By code reading, debug-level request tracing may record the URI, including the token.

## 14. Compatibility

- Tokens returned by the API keep working, including after the object they name is deleted.
- No request, response or token format changed.
- Tokens that are not a valid object key of the requested collection now return 400, including tokens issued for another collection. Before, they returned 200, 500 or, in a few cases, an unrelated 400. The API already returned 400 for empty and oversized tokens.
- Clients must treat the token as opaque, as the approved contract says.

## 15. Final verdict

**`PHASE_3_CROSS_NAMESPACE_SECURITY_FIXED`**

| Acceptance criterion | Result |
| :--- | :--- |
| All nine kinds investigated | Met |
| Explicit namespace authorization on every route | Met |
| Tokens cannot expand namespace access | Met |
| Storage queries enforce namespace isolation | Met |
| Cross-namespace, pagination and tampering tests pass | Met |
| Permission changes between pages handled | Met |
| No unresolved Critical or High issue in the independent review | Met |
| Windows and Ubuntu validation passes | Met |
| Reports and evidence complete | Met |

No commit, push, stage, reset, clean or stash was performed. The control-plane and worker binaries were not started; tests ran the router in-process. Gate 2E was not started.
