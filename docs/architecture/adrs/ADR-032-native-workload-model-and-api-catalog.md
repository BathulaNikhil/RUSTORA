# ADR-032 — Native Workload Model, API Groups, etcd Keys, Compatibility Honesty

- **Status:** **Accepted** (user approval 2026-12-22). Historical Proposed decision text remains in §3.
- **Date:** 2026-12-22
- **Owner:** Principal Architect & Control Plane Engineer
- **Traces to:** ADR-003, ADR-007, ADR-014, ADR-019, ADR-031, `api/openapi/v1alpha1/platform.openapi.yaml`
- **Review Date:** Before WP-P3-02 / WP-P3-04

---

## 1. Context

Native REST today is untyped `/api/v1alpha1/.../resources/{resource}` under hardcoded `platform.rustora.io`. Phase 1 tests persist plural `workloads` as unstructured JSON. Phase 2 contracts name NodeWorkload keys `/rustora/v1/nodes.rustora.io/workloads/...`. Worker authz uses plural `nodeworkloads`. None of the Phase 2 NodeWorkload keys are written by live handlers.

`Keyspace::resource_key` maps an empty API group to segment `core`. That helper does not authorize Kubernetes core/`Pod` storage.

## 2. Problem

Three “workloads” names, Kubernetes-like naming pressure, and generic CRUD that accepts any `kind` and caller `status` would fork state and violate compatibility honesty.

## 3. Decision (Proposed)

### 3.1 Naming

- User-facing and controller-owned execution unit: kind **`Workload`**, group **`workloads.rustora.io`**, plural **`workloads`**.
- Worker-facing assignment unit: kind **`NodeWorkload`**, group **`nodes.rustora.io`**, plural **`nodeworkloads`**.
- Do **not** use kind `Pod` or group `core.rustora.io` for Phase 3 native objects.
- Familiar controller names are native kinds, not Kubernetes API groups (OD-P3-19).

### 3.2 Catalog

All Phase 3 native objects use `/api/v1alpha1` and `apiVersion` `{group}/v1alpha1`.

| Kind | Group | Plural | Scope | etcd key |
| :--- | :--- | :--- | :--- | :--- |
| Workload | `workloads.rustora.io` | `workloads` | namespaced | `/rustora/v1/workloads.rustora.io/workloads/namespaces/{ns}/{name}` |
| NodeWorkload | `nodes.rustora.io` | `nodeworkloads` | namespaced | `/rustora/v1/nodes.rustora.io/nodeworkloads/namespaces/{ns}/{name}` |
| ConfigMap | `config.rustora.io` | `configmaps` | namespaced | `/rustora/v1/config.rustora.io/configmaps/namespaces/{ns}/{name}` |
| ReplicaSet | `apps.rustora.io` | `replicasets` | namespaced | `/rustora/v1/apps.rustora.io/replicasets/namespaces/{ns}/{name}` |
| Deployment | `apps.rustora.io` | `deployments` | namespaced | `/rustora/v1/apps.rustora.io/deployments/namespaces/{ns}/{name}` |
| StatefulSet | `apps.rustora.io` | `statefulsets` | namespaced | `/rustora/v1/apps.rustora.io/statefulsets/namespaces/{ns}/{name}` |
| DaemonSet | `apps.rustora.io` | `daemonsets` | namespaced | `/rustora/v1/apps.rustora.io/daemonsets/namespaces/{ns}/{name}` |
| Job | `batch.rustora.io` | `jobs` | namespaced | `/rustora/v1/batch.rustora.io/jobs/namespaces/{ns}/{name}` |
| CronJob | `batch.rustora.io` | `cronjobs` | namespaced | `/rustora/v1/batch.rustora.io/cronjobs/namespaces/{ns}/{name}` |
| Node | `nodes.rustora.io` | `nodes` | cluster | `/rustora/v1/nodes.rustora.io/nodes/cluster/{name}` (Gate 2D; reserved) |

Reserved, **not enabled** by this ADR: Secret kind (ADR-036).

Forbidden Phase 3 keys:

- `/rustora/v1/platform.rustora.io/workloads/...` (Phase 1 generic REST/tests)
- `/rustora/v1/nodes.rustora.io/workloads/...` (unimplemented Phase 2 contract plural; superseded in this proposal by `nodeworkloads`)
- `/rustora/v1/core.rustora.io/pods/...`
- `/rustora/v1/security.rustora.io/...` for workloads
- PostgreSQL tables as workload SoT

### 3.3 Relationship

Controllers create/update `Workload`. Assignment with explicit `nodeName` writes `NodeWorkload`. Workers, after Gate 2D, list/watch/status only their assigned `NodeWorkload` objects. Controllers copy observed assignment status upward.

Worker HTTPS paths remain the ADR-025 mounted OpenAPI paths (`/api/v1alpha1/nodes/{name}/workloads`, watch, status). Those paths list **assigned NodeWorkload** objects for that node. They are not the user-facing `Workload` catalog. Path renaming is not proposed in WP-P3-00.

### 3.4 Generic CRUD cutoff

Once a plural is in this catalog, generic `/api/v1alpha1/.../resources/{plural}` **rejects** it (`typed API required`). Tests that POST unstructured `Workload` JSON must move to the typed contract or a non-catalog test plural. gRPC generic resource service must not become the Phase 3 public workload API.

### 3.5 OpenAPI honesty

Until worker handlers exist, OpenAPI must document HTTP **501** for authorized register/heartbeat/workload routes, not 200 success.

## 4. Alternatives considered

1. Keep `platform.rustora.io/workloads`. Rejected: collides with Phase 1 generic objects and typed admission.
2. Keep Phase 2 plural `workloads` under `nodes.rustora.io`. Rejected: collides in meaning with user `workloads`; worker authz already uses `nodeworkloads`.
3. Serve Kubernetes groups on `/api/v1`. Rejected until UD-01.
4. Use kind `Pod` on native paths. Rejected: compatibility-honesty risk before UD-01.

## 5. Consequences

- Phase 2 unimplemented key contract is proposed for revision before any NodeWorkload persistence.
- Phase 1 tests using plural `workloads` remain valid only while that plural stays non-catalog; after cutoff they must change.
- OpenAPI and RBAC resources must use the catalog strings exactly.

## 6. Security considerations

Typed admission; reject client `status` on main resource path; worker identity from peer cert; Secret APIs not in this catalog until ADR-036.

## 7. Reliability considerations

One etcd key per object; CAS on `mod_revision`; list_page + watch `listRV+1`.

## 8. Compatibility considerations

Native groups only. Discovery stays `unverified-foundation`. No conformance claim.

## 9. Dependencies

ADR-031, ADR-014, ADR-019, Gate 2D for live Node objects, UD-01.

## 10. Acceptance criteria

1. Catalog table is the sole proposed Phase 3 key/API map.
2. No `/api/v1` routes.
3. Generic catalog plurals rejected after typed APIs ship.
4. OpenAPI 501 honesty for unimplemented worker routes.

## 11. Supersession / amendment history

Proposes revision of unimplemented Phase 2 NodeWorkload key plural from `workloads` to `nodeworkloads`. Does not rewrite Phase 2 historical contract documents.

- WP-P3-00 (2026-12-22): first Proposed draft.
- Phase 3 architecture approval (2026-12-22): user Accepted ADR-032. Catalog names in §3 are approved.

## 12. WP-P3-02 implementation clarifications (2026-12-22) [Append-Only]

These clarifications implement ADR-032 without changing catalog names:

- Operator namespaced paths: `/api/v1alpha1/namespaces/{namespace}/{plural}` and `/{name}`; status contract `/{name}/status`.
- Worker ADR-025 paths remain assignment `NodeWorkload` surfaces.
- `WorkloadSpec` reuses `ContainerSpec` / `RestartPolicy` and optional explicit `nodeName`.
- Typed catalog OpenAPI paths are contract definitions until WP-P3-04 mounts handlers.
- Live generic REST cutoff of catalog plurals ships with typed APIs in WP-P3-04. WP-P3-02 publishes and tests the catalog reservation contract.
