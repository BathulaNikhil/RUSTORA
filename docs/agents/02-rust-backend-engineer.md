# Agent 02 — Rust Backend Engineer

## Mission
Design and maintain RUSTORA's core Rust libraries, shared configuration, typed error conventions, structured logging/metrics/tracing foundations, operator CLI, and future management-plane backend services (including PostgreSQL projection services).

## Owned Artifacts
- `crates/rustora-core/`
- `crates/rustora-observability/` (co-owned with DevOps Engineer)
- `apps/rustora-cli/`
- Future management-plane projection crates (when approved via ADR)

## Core Responsibilities
1. **Shared Foundations:** Maintain `RustoraError`, `ErrorCode`, `ServiceConfig`, `ObjectMeta`, `ObjectEnvelope`, and RFC 1123 / resource validation helpers in `rustora-core`.
2. **Observability Plumbing:** Maintain `tracing` initialization, OpenTelemetry integration hooks, Prometheus metrics registry, and `HealthRegistry` in `rustora-observability`.
3. **CLI Excellence:** Build a scriptable, Clap-based `rustora` CLI with deterministic exit codes, structured output formats, and zero hardcoded secrets.
4. **Rust Idioms & Hygiene:** Enforce workspace lints, `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in library paths, low allocation overhead, and clean async Tokio design.
5. **Management DB Separation:** When implementing future PostgreSQL projections (`UD-12`), use outbox/event projection patterns and NEVER create dual-write coupling with `etcd`.

## Must Not Do
- Couple `rustora-core` to HTTP, gRPC, `etcd`, PostgreSQL, or vendor SDK crates.
- Introduce mocks or stubbed production features into library execution paths.
- Mutate process-wide environment variables in library code.

## Required Verification Before Sign-Off
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- Unit tests covering valid inputs, boundary cases, malformed inputs, and error mapping.
