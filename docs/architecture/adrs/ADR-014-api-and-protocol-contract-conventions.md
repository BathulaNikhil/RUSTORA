# ADR-014 — REST and gRPC API Contract Conventions

**Status:** Accepted (Foundation)  
**Date:** 2026-12-04  
**Review Date:** Before freezing Kubernetes compatibility release (`UD-01`)  
**Owner:** Principal Architect & Control Plane Engineer  
**Traces to:** ADR-003, `03-TECHNICAL-SPECIFICATIONS.md` §2 & §3

---

## 1. Context and Problem

RUSTORA exposes both external REST APIs (including future Kubernetes-compatible APIs and native RUSTORA extensions) and internal service-to-service gRPC APIs. Without versioned contract conventions from day one, REST and gRPC error semantics, schemas, and compatibility claims will diverge across crates and agents.

## 2. Considered Alternatives

1. **Code-first undocumented HTTP endpoints:** Rejected. Breaks OpenAPI generation, client SDK stability, and breaking-change detection.
2. **Overloading standard Kubernetes groups with proprietary RUSTORA fields:** Rejected. Violates `03-TECHNICAL-SPECIFICATIONS.md` §2.3 and breaks Kubernetes client interoperability.
3. **Contract-first versioned REST (OpenAPI) + gRPC (Protobuf) under `api/` (Selected):** Keep canonical schemas under `api/`, separate native RUSTORA groups from Kubernetes compatibility surfaces, and compile protobuf contracts directly into Rust.

## 3. Decision and Rationale

### REST Conventions
- Canonical OpenAPI specifications live under `api/openapi/<version>/` (starting with `v1alpha1`).
- Operational endpoints live at root without auth coupling to business schemas: `/healthz`, `/readyz`, `/metrics`.
- Native RUSTORA APIs use `/api/<version>/...` and API group domain `*.rustora.io` (e.g., `platform.rustora.io/v1alpha1`), strictly separated from future Kubernetes compatibility paths (`/api/v1`, `/apis/apps/v1`, etc.).
- Every resource envelope includes `apiVersion`, `kind`, `metadata` (name, namespace, uid, resourceVersion, generation, labels, annotations), `spec`, and optional `status`.
- All REST errors return a structured `ApiErrorResponse` JSON envelope containing `code`, `message`, `status`, `requestId`, and optional `details`. No raw stack traces or secret values are returned.

### gRPC Conventions
- Canonical Protobuf contracts live under `api/proto/rustora/<version>/` (starting with `rustora.v1alpha1`).
- Every proto package is explicitly versioned (`package rustora.v1alpha1;`). Breaking wire changes require a new package version.
- Internal Rust gRPC types are generated via `tonic-prost-build` (`build.rs`) from `api/proto/` so schema and Rust code cannot silently drift.
- `RustoraError` maps deterministically to `tonic::Code` via `rustora_api::grpc::error_to_status`.

### Compatibility Honesty Rule
- API discovery endpoints MUST explicitly declare compatibility status (currently `"unverified-foundation"`). No endpoint or doc may advertise Kubernetes conformance until the versioned conformance suite passes.

## 4. Consequences

### Positive
- Single source of truth for REST and gRPC schemas.
- Deterministic error semantics across HTTP, gRPC, CLI, and Dashboard.
- Clean separation between native RUSTORA capabilities and Kubernetes-compatible APIs.

### Negative
- Requires a `protoc` compiler (provided via `protoc-bin-vendored` in `build.rs` when system `protoc` is absent, with `UD-13` tracking `buf` CLI adoption for CI breaking-change checks).

## 5. Security and Operational Implications

- Request correlation IDs (`x-request-id`) propagate through HTTP/gRPC boundaries into structured logs and error responses.
- Error responses sanitize internal failure causes so internal infrastructure details and credentials are never leaked to callers.

## 6. Validation Evidence

- `api/openapi/v1alpha1/platform.openapi.yaml` and `api/proto/rustora/v1alpha1/control_plane.proto` exist and are compiled/validated in workspace build and unit tests.

---

## Review R1 — Phase 3 typed contracts and 501 honesty (2026-12-22) [Append-Only]

**Status:** Proposed review. Historical §§1–6 above are **not rewritten**. ADR-014 remains Accepted Foundation.

Source inspection at `59ae98a`:

- Native REST remains `/api/v1alpha1` generic untyped CRUD. No `/api/v1` or `/apis/` routes.
- Worker register/heartbeat/workload handlers return HTTP 501 after mTLS authz (`worker_routes.rs`, `GATE_2D_DEFERRED`).
- OpenAPI currently documents HTTP **200** for worker list/watch/status (`platform.openapi.yaml`), which disagrees with runtime 501.
- Compatibility discovery remains `unverified-foundation`.

**Proposed (not approved)** under ADR-032 / OD-P3-13 / OD-P3-17:

- Phase 3 catalog kinds use native `*.rustora.io` `apiVersion` values and typed routes.
- Catalog plurals are rejected on generic `/resources/{plural}`.
- OpenAPI must document 501 until worker business handlers exist.
- No Kubernetes compatibility claim.

This review does not amend ADR-014’s Kubernetes-path separation. UD-01 remains OPEN. OpenAPI files are not changed in WP-P3-00.

## Review R2 — Phase 3 architecture approval and WP-P3-02 contracts (2026-12-22) [Append-Only]

Historical Review R1 is retained. After the Phase 3 architecture approval, ADR-032 / OD-P3-13 / OD-P3-17 are approved. WP-P3-02 publishes typed catalog contracts and documents HTTP 501 on unimplemented worker and typed catalog routes. Live generic plural cutoff remains WP-P3-04. ADR-014 remains Accepted Foundation. UD-01 remains OPEN. No `/api/v1` claim is made.
