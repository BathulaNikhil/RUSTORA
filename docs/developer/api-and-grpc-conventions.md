# REST and gRPC API Contract Conventions

References: `ADR-014`, `api/README.md`, `03-TECHNICAL-SPECIFICATIONS.md` §2 & §3.

## 1. Contract-First Workflow

1. Edit or add the canonical schema under `api/`:
   - REST OpenAPI: `api/openapi/<version>/*.openapi.yaml`
   - gRPC Protobuf: `api/proto/rustora/<version>/*.proto`
2. Regenerate / compile via `cargo build -p rustora-api` (runs `crates/rustora-api/build.rs` using `tonic-prost-build` + `protoc-bin-vendored`).
3. Update server handlers in `crates/rustora-api` and frontend TypeScript contract types in `dashboard/src/api/types.ts`.
4. Add or update contract tests in `tests/tests/foundation_contracts.rs`.

## 2. Error Handling Across Boundaries

All domain failures originate as `rustora_core::RustoraError` with a canonical `ErrorCode`:

| `ErrorCode` | HTTP Status | gRPC `tonic::Code` |
|---|---|---|
| `InvalidArgument` | `400` | `InvalidArgument` |
| `Unauthenticated` | `401` | `Unauthenticated` |
| `PermissionDenied` | `403` | `PermissionDenied` |
| `NotFound` | `404` | `NotFound` |
| `AlreadyExists` | `409` | `AlreadyExists` |
| `Conflict` | `409` | `Aborted` |
| `FailedPrecondition` | `412` | `FailedPrecondition` |
| `ResourceExhausted` | `429` | `ResourceExhausted` |
| `Unimplemented` | `501` | `Unimplemented` |
| `Unavailable` | `503` | `Unavailable` |
| `Timeout` | `504` | `DeadlineExceeded` |
| `Internal` | `500` | `Internal` |

## 3. Native vs. Kubernetes Compatibility Separation

- Native RUSTORA APIs use `*.rustora.io` groups under `/api/<version>/...`.
- Future Kubernetes-compatible resources will expose standard Kubernetes discovery and paths (`/api/v1`, `/apis/...`) only after `UD-01` freezes the exact target release and API coverage matrix.
- Discovery metadata MUST return `compatibilityStatus: "unverified-foundation"` until repeatable conformance tests pass.

## 4. Phase 3 native catalog (`ADR-032`)

- User/controller execution kind is `Workload` in group `workloads.rustora.io`, plural `workloads`.
- Worker assignment kind is `NodeWorkload` in group `nodes.rustora.io`, plural `nodeworkloads`.
- Operator typed paths are `/api/v1alpha1/namespaces/{namespace}/{plural}` and `/{name}`. Status uses `/{name}/status`. Handlers mount in WP-P3-04.
- Worker ADR-025 paths `/api/v1alpha1/nodes/{name}/workloads*` serve assigned `NodeWorkload` objects and currently return HTTP 501 after authz.
- Catalog plurals are reserved. Generic `/resources/{plural}` cutoff ships with typed APIs in WP-P3-04.
- Secret remains disabled. Cluster-scoped `Node` is enabled for typed operator Get/List only; workers register and heartbeat through the mTLS node routes. No `/api/v1` or Kubernetes conformance claim is made.
- `ObjectMeta` / `OwnerReference` follow accepted ADR-035 / WP-P3-01.
- Typed catalog OpenAPI paths document HTTP 501 and are not mounted runtime handlers.
- Generic watch OpenAPI documents HTTP 412 when a requested `resourceVersion` is compacted and a relist is required. Mid-stream compaction may still surface as an SSE `error` event after HTTP 200.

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
| Node | `nodes.rustora.io` | `nodes` | cluster | `/rustora/v1/nodes.rustora.io/nodes/cluster/{name}` |
