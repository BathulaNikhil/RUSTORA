# WP-P3-07 — Deployment Controller Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-07
- **Verdict:** **`WP_P3_07_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete at this package boundary
- **Next WP:** WP-P3-08

---

## 1. Scope and authorization

The 2026-12-22 master Phase 3 completion prompt authorized WP-P3-07 through WP-P3-14. WP-P3-06 was already accepted with evidence.

WP-P3-07 implements native `Deployment` typed APIs and a leader-only `DeploymentController` that owns ReplicaSets, propagates desired replicas, detects template changes, creates a new ReplicaSet revision, and performs the approved basic rolling update.

In scope: typed spec/status, template hash, revision annotation, ownership, scale, Progressing/Available conditions, observedGeneration, finalizers, CAS, restart recovery.

Out of scope: blue-green/canary (Phase 9), live container replacement, CRI ready counts, scheduler, CNI, CSI, Secrets.

## 2. Baseline branch and HEAD

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |

The working tree was already dirty. Pre-existing files were preserved. No reset, commit, or push was performed.

## 3. Architecture decisions applied

| Decision | Application |
| :--- | :--- |
| ADR-032 | Native `apps.rustora.io/v1alpha1` Deployment. No Kubernetes `/apis/apps/v1` claim. |
| ADR-033 / ADR-034 | Controller lives in `rustora-controller` and writes through fenced `StateStore`. |
| ADR-035 | Generation increments on spec change. Delete sets `deletionTimestamp`. Finalizer `deployment-controller.apps.rustora.io` blocks hard delete. |
| ADR-007 | etcd remains source of truth. |
| Honesty | `readyReplicas` / `availableReplicas` are child-object counts, not CRI readiness. |

## 4. Implementation summary

`crates/rustora-core/src/deployment.rs` defines Deployment spec/status, rolling defaults `maxSurge=1` and `maxUnavailable=0`, FNV-1a 10-hex template hash, child ReplicaSet name `{deployment}-{hash}`, and hash label `template-hash.apps.rustora.io`.

Typed handlers in `crates/rustora-api/src/catalog_deployment.rs` mount:

- `GET/POST /api/v1alpha1/namespaces/{ns}/deployments`
- `GET /api/v1alpha1/namespaces/{ns}/deployments/watch`
- `GET/PUT/DELETE /api/v1alpha1/namespaces/{ns}/deployments/{name}`
- `PUT /api/v1alpha1/namespaces/{ns}/deployments/{name}/status`

`DeploymentController` creates the initial ReplicaSet, scales the active revision, creates a new ReplicaSet on template change, keeps revision history, writes Progressing/Available conditions, and deletes owned ReplicaSets before removing the Deployment finalizer.

The control plane registers both `ReplicaSetController` and `DeploymentController`.

## 5. Exact changed files

- `crates/rustora-core/src/deployment.rs`
- `crates/rustora-controller/src/deployment.rs`
- `crates/rustora-api/src/catalog_deployment.rs`
- `apps/rustora-control-plane/src/main.rs`
- `api/openapi/v1alpha1/platform.openapi.yaml`
- `tests/tests/phase3_deployment_controller.rs`

## 6. Tests

- `unauthenticated_deployment_list_is_401`
- `namespaced_deployment_list_is_forbidden_across_namespaces`
- `deployment_api_and_controller_scale_roll_and_delete`
- `two_deployment_managers_do_not_double_create_replicasets`

The live test covers create, initial ReplicaSet, scale, template change, new revision, restart recovery, stale resourceVersion 409, and finalizer deletion.

## 7. Windows and Ubuntu evidence

Windows MSVC `rustc 1.100.1`, etcd 3.5.17:

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | PASS |
| `cargo deny check` | 0 | PASS |
| `cargo test --workspace --locked` | 0 | 246 passed / 0 failed / 108 ignored |

Ubuntu 24.04.1 workspace: 250 passed / 0 failed / 108 ignored.

| Suite | Windows | Ubuntu |
| :--- | :---: | :---: |
| `phase3_deployment_controller --include-ignored` | 4 / 0 / 0 | 4 / 0 / 0 |
| Gate 2C.5/2C.6 security suites | 73 / 0 / 0 | 73 / 0 / 0 |

Ignored workspace tests were not counted as passes.

## 8. Known limitations

- Replica and availability counts are not CRI readiness.
- Live container replacement is not claimed.
- Blue-green and canary remain Phase 9.

## 9. Final verdict

**`WP_P3_07_ACCEPTED_WITH_EVIDENCE`**
