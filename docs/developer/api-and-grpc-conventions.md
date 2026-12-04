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
