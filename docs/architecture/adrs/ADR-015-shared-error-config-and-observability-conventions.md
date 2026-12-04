# ADR-015 — Shared Error, Configuration, and Observability Conventions

**Status:** Accepted (Foundation)  
**Date:** 2026-12-04  
**Review Date:** End of Phase 1  
**Owner:** Rust Backend Engineer & DevOps Engineer  
**Traces to:** ADR-002, ADR-011, `03-TECHNICAL-SPECIFICATIONS.md` §1.2 & §10

---

## 1. Context and Problem

A multi-crate Rust platform quickly degrades if crates use inconsistent error types (`String`, panics, `unwrap()`), ad-hoc environment variable reads, unredacted secret logging, or divergent health/metrics endpoints.

## 2. Considered Alternatives

1. **Use `anyhow::Error` everywhere in libraries:** Rejected. Loses typed error discrimination required to map domain failures deterministically to HTTP status codes, gRPC status codes, retry policies, and audit outcomes.
2. **Custom hand-rolled logging/metrics per binary:** Rejected. Breaks consistent Prometheus scraping, OpenTelemetry trace correlation, and operational runbooks.
3. **Standardized `rustora-core` + `rustora-observability` conventions (Selected):** Typed `thiserror` errors in all library crates; `anyhow` permitted only at binary `main` boundaries; validated typed configuration; unified `tracing` + Prometheus + health probe registry.

## 3. Decision and Rationale

### Error Handling
- Library crates MUST use typed errors derived with `thiserror` and convert cleanly to/from `rustora_core::error::RustoraError`.
- Production library code MUST NOT call `.unwrap()` or `.expect()` on fallible external/runtime inputs (enforced via workspace Clippy lints `unwrap_used` / `expect_used` in library code, with tests exempted via `#[cfg(test)]`).
- Every `RustoraError` carries a stable machine-readable `ErrorCode`, sanitized user-facing message, and optional structured context.

### Configuration
- Service configuration structs live in typed, `serde`-deserializable structs with explicit `.validate()` methods invoked at startup (fail-fast on invalid bind addresses, timeouts, or conflicting TLS settings).
- Secrets MUST NOT be hardcoded in source code or default configs; secret values/tokens MUST be wrapped in `rustora_security::Redacted<T>` so `Debug` and `Display` always emit `[REDACTED]`.

### Observability
- Every service initializes structured logging via `rustora_observability::init_tracing` supporting JSON (production default) and human-readable (local dev) output with `RUST_LOG` filtering.
- Metrics use `prometheus-client` with explicit metric names, units, and bounded label cardinality (never put unbounded IDs like pod UIDs or request IDs in Prometheus labels).
- Every network service exposes `/healthz` (process liveness), `/readyz` (dependency readiness via `HealthRegistry`), and `/metrics` (Prometheus OpenMetrics/text exposition).
- Telemetry backends (Prometheus scraper, OTLP collector, Loki) MUST NEVER become synchronous blocking dependencies for core orchestration operations.

## 4. Consequences

### Positive
- Consistent operational surface across control plane, worker agents, and future services.
- Compile-time and lint-time guardrails against panics and secret leaks.

### Negative
- Slightly more upfront error-type boilerplate when introducing new domain errors.

## 5. Security and Operational Implications

- Prevents accidental panic-induced DoS on malformed API inputs.
- Prevents secret leakage into structured logs, panic messages, or API responses.

## 6. Validation Evidence

- Unit tests in `rustora-core`, `rustora-observability`, `rustora-security`, and `rustora-api` verify error mapping, config validation, secret redaction, metrics rendering, and `/healthz` + `/readyz` responses.
