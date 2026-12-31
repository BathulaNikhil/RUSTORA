# WP-P3-02 — Workload API Contracts Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-02 only
- **Verdict:** **`WP_P3_02_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete
- **Next WP:** WP-P3-03 remains unauthorized

A previous WP-P3-02 attempt stopped at preflight because ADR-031, ADR-032, and catalog ODs were still Proposed. That blocked report remains historical. This execution recorded the later architecture approval and completed WP-P3-02.

---

## 1. Preflight results and authorization evidence

The user approved all currently Proposed Phase 3 ADRs and ODs and authorized WP-P3-02. See `docs/phase-3/PHASE3_ARCHITECTURE_APPROVAL_RECORD.md`.

WP-P3-01 limited approvals for ADR-035, OD-P3-10, and OD-P3-11 remain historical. WP-P3-03 was not started.

Technical clarifications recorded before implementation did not change approved catalog names. No material conflict required a new architecture decision.

## 2. Branch, HEAD, and working-tree status

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |

The working tree was already dirty before this execution. Pre-existing modifications and untracked files were preserved. No reset, commit, or push was performed.

## 3. ADR and OD decisions relied upon

| Decision | Status | Use |
| :--- | :--- | :--- |
| ADR-031..037 | Accepted 2026-12-22 | Architecture approved; only WP-P3-02 implementation authorized |
| OD-P3-01..20 | Approved 2026-12-22 | Catalog, Workload/`NodeWorkload` split, 501 honesty, generic reservation |
| ADR-035 / OD-P3-10 / OD-P3-11 | Accepted; WP-P3-01 scope retained | `ObjectMeta` reused |
| ADR-013/014/021/022/025/030 | Previously accepted | Boundaries preserved |

## 4. Exact files changed and why

### Approval and Phase 3 records

- `docs/phase-3/PHASE3_ARCHITECTURE_APPROVAL_RECORD.md` — append-only architecture approval
- `docs/architecture/adrs/ADR-031-phase-3-decision-lock.md` through `ADR-037-worker-stream-policy.md` — Accepted status with historical Proposed text retained
- `docs/architecture/adrs/README.md` — registry statuses
- `docs/architecture/adrs/ADR-014-api-and-protocol-contract-conventions.md` — append-only Review R2
- `docs/architecture/adrs/ADR-030-revoked-session-connection-termination.md` — append-only ADR-037 acceptance pointer
- `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md` — OD-P3-01..20 approved; WP-P3-01 history retained
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md` — WP-P3-02 authorized and implemented at contract scope
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md` — evidence rows
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md` — current implementation status
- `docs/phase-3/PHASE3_SCOPE_AND_BOUNDARIES.md` — append-only current-status note
- `docs/phase-3/WP_P3_02_PREFLIGHT_BLOCKER_REPORT.md` — historical blocked attempt
- `docs/phase-3/WP_P3_02_WORKLOAD_API_CONTRACTS_REPORT.md` — this report

### Implementation

- `crates/rustora-core/src/catalog.rs` — native catalog, paths, etcd keys, discovery, reservation, pagination
- `crates/rustora-core/src/workload.rs` — typed Workload and `NodeWorkload` contracts and validators
- `crates/rustora-core/src/lib.rs` — module and re-exports
- `crates/rustora-core/src/node.rs` — `Default` for `NodeWorkloadStatus` so envelope deserialize works
- `crates/rustora-state/src/keyspace.rs` — ADR-032 catalog key helper; generic Phase 1 keys unchanged
- `api/openapi/v1alpha1/platform.openapi.yaml` — 501 honesty, typed catalog contracts, schemas, watch 412
- `docs/developer/api-and-grpc-conventions.md` — catalog table and honesty notes
- `tests/tests/foundation_contracts.rs` — OpenAPI honesty, catalog contract, unmounted-handler tests

### Pre-existing dirty files preserved and not rewritten by WP-P3-02

`.gitignore`, `crates/rustora-core/src/resource.rs`, roadmap, ADR-013/021/022/025, Phase 2 reports, and the untracked Phase 3 kickoff pack except the files listed above.

## 5. API groups, resources, paths, and contract definitions implemented

Approved catalog:

| Kind | Group | Plural | Scope |
| :--- | :--- | :--- | :--- |
| Workload | `workloads.rustora.io` | `workloads` | namespaced |
| NodeWorkload | `nodes.rustora.io` | `nodeworkloads` | namespaced |
| ConfigMap | `config.rustora.io` | `configmaps` | namespaced |
| ReplicaSet | `apps.rustora.io` | `replicasets` | namespaced |
| Deployment | `apps.rustora.io` | `deployments` | namespaced |
| StatefulSet | `apps.rustora.io` | `statefulsets` | namespaced |
| DaemonSet | `apps.rustora.io` | `daemonsets` | namespaced |
| Job | `batch.rustora.io` | `jobs` | namespaced |
| CronJob | `batch.rustora.io` | `cronjobs` | namespaced |
| Node | `nodes.rustora.io` | `nodes` | cluster, reserved disabled |

Secret is not enabled. Operator paths are `/api/v1alpha1/namespaces/{namespace}/{plural}` and `/{name}`, with `/{name}/status`. Worker ADR-025 paths remain assignment `NodeWorkload` surfaces.

`Workload` is the user/controller desired-state resource. `NodeWorkload` is the distinct worker-facing assignment resource. Both reuse WP-P3-01 `ObjectMeta`.

Create/get/list/update/delete/status, pagination, resourceVersion, API errors, and discovery contracts are typed. Runtime handlers are not mounted.

## 6. Validation and compatibility behavior

- Catalog `apiVersion` is `{group}/v1alpha1`
- Namespaced objects require a valid namespace; cluster `Node` rejects a namespace
- Client status on the main resource path is rejected
- List limit default 500, maximum 1000; resourceVersion `0` is rejected
- Catalog plurals are reserved by `reject_generic_catalog_plural`
- Live generic REST cutoff remains WP-P3-04
- No `/api/v1` or Kubernetes conformance claim

## 7. Tests added and their results

Unit/contract tests cover catalog names, uniqueness, scopes, identifiers, unknown kinds/plurals, disabled `Node`, pagination, resourceVersion, valid/invalid Workload and `NodeWorkload`, status/spec separation, legacy metadata, owner references, generation bounds, OpenAPI 501 honesty, and unmounted typed paths.

Windows and Ubuntu workspace tests passed, including the new catalog and Workload tests.

## 8. Windows validation evidence

Host: Windows, `x86_64-pc-windows-msvc`, rustc 1.100.1.

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | **0** | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **0** | PASS |
| `cargo deny check` | **0** | PASS — `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo test --workspace` | **0** | PASS |

| Metric | Count |
| :--- | ---: |
| Passed | **190** |
| Failed | **0** |
| Ignored | **71** |

Ignored tests were not executed and are not counted as passed. Final rerun after OpenAPI 412 documentation: same counts.

## 9. Ubuntu validation evidence

Environment: WSL2 `Ubuntu 24.04.1 LTS`. Worktree `/home/nikhil/rustora-linux-work`. `CARGO_TARGET_DIR=/home/nikhil/rustora-linux-target`. Compared source files hash-matched Windows: 280 files, 85 `*.rs`, mismatch 0.

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | **0** | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **0** | PASS |
| `cargo deny check` | **0** | PASS — `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo test --workspace` | **0** | PASS |

| Metric | Count |
| :--- | ---: |
| Passed | **194** |
| Failed | **0** |
| Ignored | **71** |

Ignored tests were not executed and are not counted as passed. Ubuntu records four additional Linux-only tests versus Windows, matching the earlier WP-P3-01 platform delta.

## 10. Security and authorization boundaries

- etcd remains the intended authoritative store; PostgreSQL was not used as workload SoT
- User routes remain OIDC/RBAC; worker routes remain mTLS
- Workers still have no etcd access
- Typed catalog handlers are unmounted; worker business handlers remain 501 after authz
- WP-P3-03 authorization hardening was not implemented
- Gate 2C.6 was not modified
- Controller code was not added to the API contract layer

## 11. Explicit exclusions and remaining limitations

- WP-P3-03 RBAC catalog and unknown-worker Deny hardening
- WP-P3-04 live typed handlers, CAS, status runtime, and generic plural cutoff
- Controllers, scheduler, CNI, CSI, Secret APIs, worker streams, live execution
- ConfigMap and controller kinds have catalog identity only
- Helper methods do not provide persistence-level generation enforcement
- 71 ignored infrastructure tests were not run
- Real-etcd `--include-ignored` was not run for this contract package
- Kubernetes `/api/v1` was not added

## 12. Acceptance-matrix updates

P3-C01..C06, P3-C09, and P3-C16 were updated from WP-P3-02 evidence. Runtime lifecycle rows remain incomplete. See `PHASE3_ACCEPTANCE_MATRIX.md`.

## 13. Unresolved decisions or blockers

No remaining Proposed Phase 3 ADR or OD. WP-P3-03 remains unauthorized. UD-01 remains OPEN.

## 14. Final verdict

**`WP_P3_02_ACCEPTED_WITH_EVIDENCE`**

STOP. WP-P3-03 was not started. Wait for separate user review and authorization.
