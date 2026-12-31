# RUSTORA — Phase 3 Architecture Discovery

- **Date:** 2026-12-22
- **Source:** `main` @ `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Method:** Source and contract inspection. Documentation was not treated as implementation evidence.
- **Naming lock:** Phase 3 = Workload APIs and controllers. Not Gate 2C.5 WP3 (`ClientCertAuthenticator`).

---

## 1. Product Phase 3 vs leftover “Phase 3” labels

| Label | Meaning | Disposition |
| :--- | :--- | :--- |
| Roadmap Phase 3 | Workload APIs and controllers | This kickoff |
| Gate 2C.5 WP3 | `ClientCertAuthenticator` | Historical Phase 2 security work |
| Phase 1 audit “Phase 3” | gRPC mTLS, admin port, JWKS reload, OTLP, fail-closed audit | Leftover hardening; **not** automatically in product Phase 3 |
| ADR-025 | Register/heartbeat/workload **business** = Gate 2D; external gRPC mTLS = leftover Phase 3 transport | Preserve |

## 2. Workspace and crates

`Cargo.toml` members: `rustora-core`, `rustora-observability`, `rustora-security`, `rustora-events`, `rustora-state`, `rustora-adapters`, `rustora-api`, `rustora-node-agent`, `rustora-control-plane`, `rustora-agent`, `rustora-cli`, `tests`.

Absent: `rustora-controller`, `rustora-scheduler`, `rustora-compat`.

Toolchain pin: `rust-toolchain.toml` channel `1.100.1` with `rustfmt` and `clippy`.

## 3. Domain model (source)

### Envelope

`crates/rustora-core/src/resource.rs`:

- `ObjectEnvelope { apiVersion, kind, metadata, spec, status? }`
- `ObjectMeta`: name, namespace, uid, resourceVersion, generation, createdAt, labels, annotations, **finalizers**
- Missing vs tech spec §4.3 compatibility notes: **ownerReferences**, **deletionTimestamp**
- `finalizers` is stored and never read by REST delete

### Phase 2 execution types

`crates/rustora-core/src/node.rs`:

- `NodeWorkloadPhase`: Pending, Pulling, Running, Succeeded, Failed, Terminating
- `ContainerSpec`: name, image, command, args, env map, workingDir, cpu/memory **limits** only
- `NodeWorkloadSpec`: required `nodeName`, 1–32 containers, restartPolicy, `deleted` flag
- `NodeWorkloadStatus`: phase, sandboxId, message, containers, observedGeneration — no `validate()`, no conditions
- `ContainerSpec` has no probes, requests, privileged fields, or ConfigMap/Secret refs

No ReplicaSet/Deployment/Job types exist.

## 4. Persistence (source)

- `Keyspace`: `/rustora/v1/{group}/{plural}/namespaces/{ns}/{name}` or `/cluster/{name}` (`crates/rustora-state/src/keyspace.rs`)
- Empty `api_group` maps to segment `core`. That helper does **not** authorize Kubernetes `Pod` keys.
- Generic REST hardcodes `platform.rustora.io` (`crates/rustora-api/src/rest.rs`)
- Phase 2 contract documents NodeWorkload at `/rustora/v1/nodes.rustora.io/workloads/namespaces/<ns>/<name>` (`PHASE2_API_AND_PROTOCOL_CONTRACTS.md`) — **not implemented**
- Phase 1 tests persist untyped `workloads` under `platform.rustora.io`
- `StateStore`: get/list/list_page/put CAS/delete/transact/watch
- Watch compaction → `FailedPrecondition` + `compact_revision`
- Leader keys in code: `/rustora/v1/coordination.rustora.io/leaders/cluster/{election_name}` (ADR-019 path text is stale; **code is normative**)
- PostgreSQL usage in production code: `PgAuditSink` only

Generic REST gaps that Phase 3 typed APIs must not inherit:

- Create/update may persist caller `status`
- Every PUT increments `generation` (`rest.rs` ~1083)
- Delete ignores finalizers; `resourceVersion` optional
- List is a single page; `more` unused
- Watch start revision is passed inclusive to etcd

## 5. API and auth (source)

### Operator

OIDC Bearer + deny-by-default RBAC. Routes: `/api/v1alpha1/namespaces/{ns}/resources/{resource}`, cluster `/resources`, SSE watch, leadership, enrollments list/get/approve, credential revoke, audit GET, health/metrics/meta.

Declared in OpenAPI but unmounted: `GET /nodes`, `GET /nodes/{name}`, `POST /enrollments/tokens`, `POST /enrollments`.

### Worker

HTTPS+mTLS nest. After authz, these return 501:

- `PUT /api/v1alpha1/nodes/{name}/register`
- `POST /api/v1alpha1/nodes/{name}/heartbeat`
- `GET /api/v1alpha1/nodes/{name}/workloads`
- `GET /api/v1alpha1/nodes/{name}/workloads/watch`
- `PUT /api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status`

Live: credential renew and get.

OpenAPI currently documents HTTP **200** for the workload list/watch/status operations.

Identity is taken from the verified peer certificate. Query/body node names are assertions (`ADR-025`).

Known defect: `classify_worker_operation(...).unwrap_or(WorkerSelfOperation::ListWorkloads)` in `crates/rustora-api/src/worker_authz.rs`.

### gRPC

Loopback + OIDC. `ControlPlaneResourceService` is generic JSON CRUD. No Watch RPC. `--grpc-bind` rejects non-loopback until leftover transport work is separately authorized.

## 6. Controllers, events, workers

- Event Engine: in-process, ordered, not durable (`ADR-021`). CP publishes leadership events. Controllers must recover from etcd list+watch.
- Leader election exists; REST mutations do not require leadership. No controller loop calls `require_leader()`.
- Agent checkpoint stores `observed_workloads` and has no reconciler.
- ADR-021 review date: before Phase 3 controllers. ADR-022 review date: before Phase 3 Workload Controllers.

## 7. Documented vs implemented discrepancies

| Claim | Source |
| :--- | :--- |
| Phase 2 exit: authenticated worker executes and reports workloads | Unmet. Routes 501; no CRI client; no agent reconcile loop |
| `P2-LIM-02` / `P2-LIM-04` execute real containerd sandboxes / NodeWorkload | False vs source |
| `PHASE2_ARCHITECTURE.md` lists `node_controller.rs`, `reconciler.rs`, `src/cri/` | Files absent |
| `PHASE2_ACCEPTANCE_MATRIX.md` Gate 2C “NOT STARTED” | Stale. Gate 2C.6 is accepted with limitations. Gates 2D–2H remain not started |
| OpenAPI worker workload 200 | Runtime 501 after authz |
| ADR-024 expanded CRI adapter | `runtime.rs` still two methods |
| ADR-022 evidence claims Gates 2B–2H | 2D–2H not in source |
| ADR registry ADR-026 `Proposed` vs file `Accepted` | Registry drift; not a Phase 3 blocker |
| README / `ARCHITECTURE_PHASE` | Still `phase-1-control-plane-foundation` |

## 8. Kubernetes compatibility honesty

ADR-003 is approved **direction**. Exact release is pending (`UD-01` OPEN). OpenAPI and `api/README.md` exclude Kubernetes-compatible APIs until UD-01 freeze and conformance. Source has no `/api/v1` or `/apis/` routes. Meta reports `unverified-foundation`.

Phase 3 may design **native** `*.rustora.io` kinds. Shipping `kind: Pod` on `/api/v1` is not approved.

## 9. Phase 2 leftovers that constrain Phase 3

P2-LIM-01 gRPC loopback; P2-LIM-02 no CNI; P2-LIM-03 no CSI; P2-LIM-04 scheduler is Phase 4 and live assignment is missing; P2-LIM-08 Linux-only execution; P2-LIM-09 unauthenticated ops endpoints; L-03 idle TLS RISK-ACCEPTED; L-06 operator-driven renew; L-07 lost checkpoint; CONN-08 long-lived streams; Gates 2D–2H.

## 10. Capability inventory

| Capability | Status |
| :--- | :--- |
| Phase 3 product phase | Approved as roadmap sequencing |
| Dedicated Phase 3 design / ADRs / crate | Not designed (this kickoff starts design) |
| Native envelope, RV, watch, etcd SoT | Foundation implemented |
| Typed native workload kinds | Not designed in code |
| Operator typed workload CRUD | Not implemented; generic untyped CRUD exists |
| Worker list/watch/status | Contract + 501 stubs |
| Node register/heartbeat/health | Deferred Gate 2D |
| CRI execution | Deferred Gates 2E–2F |
| Replica/Deployment controllers | Roadmap approved; not designed/implemented |
| StatefulSet/DaemonSet | Roadmap approved; storage/network deferred |
| Jobs/CronJobs, ConfigMaps, probes | Roadmap approved; not designed |
| Secrets | Roadmap approved; encryption Phase 8; pre-encryption needs approval |
| Kubernetes API groups | Deferred until UD-01 |
| Scheduler | Phase 4 |
| External gRPC mTLS | Leftover; keep loopback unless separately authorized |

## 11. Files inspected (representative)

`README.md`, `Cargo.toml`, `rust-toolchain.toml`, `docs/architecture/*`, `docs/architecture/adrs/*`, `docs/phase-0-closure-checklist.md`, `docs/phase-1-control-plane-report.md`, `docs/phase-2/*` (architecture, contracts, limitations, Gate 2C.5/2C.6 reports), `docs/developer/*`, `api/openapi/v1alpha1/platform.openapi.yaml`, `api/proto/rustora/v1alpha1/{control_plane,node}.proto`, `crates/rustora-core/src/{resource,node,platform}.rs`, `crates/rustora-state/src/{keyspace,store,etcd,election}.rs`, `crates/rustora-api/src/{rest,grpc,worker_routes,worker_authz,enrollment_store,revocation_cache,build.rs}`, `crates/rustora-node-agent/src/*`, `crates/rustora-adapters/src/runtime.rs`, `crates/rustora-security/src/{rbac,authz,worker_authz}.rs`, `apps/rustora-control-plane/src/main.rs`, `tests/tests/*.rs`, `.github/workflows/{ci,security}.yml`.
