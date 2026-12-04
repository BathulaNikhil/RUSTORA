# RUSTORA API & Protocol Contracts

This directory is the canonical source of truth for RUSTORA's versioned external REST (OpenAPI) and internal gRPC (Protobuf) contracts (`ADR-014`).

## Layout

```text
api/
├── openapi/
│   └── v1alpha1/
│       └── platform.openapi.yaml      # Native RUSTORA REST foundation contract
└── proto/
    └── rustora/
        └── v1alpha1/
            └── control_plane.proto    # Internal versioned gRPC contract
```

## Versioning & Compatibility Rules

1. **Strict Package & Path Versioning:**
   - REST native APIs use `/api/<version>/...` and API groups under `*.rustora.io` (e.g., `platform.rustora.io/v1alpha1`).
   - gRPC packages are versioned as `rustora.<version>` (e.g., `rustora.v1alpha1`).
   - Future Kubernetes-compatible APIs will live on standard Kubernetes paths (`/api/v1`, `/apis/<group>/<version>`) only after `UD-01` freezes the exact upstream target release and API matrix. Never overload Kubernetes resources with proprietary fields that alter standard semantics.
2. **Breaking Change Policy:**
   - Wire-breaking changes to fields, field numbers, or response semantics MUST introduce a new contract version (`v1alpha2`, `v1beta1`, `v1`).
   - Never reuse removed Protobuf field numbers; mark retired numbers `reserved`.
3. **Deterministic Error Envelopes:**
   - REST errors MUST return `ApiErrorResponse` (`code`, `message`, `status`, `requestId`, optional `details`).
   - gRPC errors MUST map `rustora_core::error::RustoraError` deterministically to `tonic::Code` via `rustora_api::grpc::error_to_status`.
4. **Compatibility Honesty:**
   - Platform metadata endpoints MUST report `compatibilityStatus: "unverified-foundation"` until repeatable conformance tests pass.
