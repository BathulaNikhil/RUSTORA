# ADR-018 — Phase 1 Control-Plane Crate & Module Boundaries

**Status:** Accepted (Phase 1)  
**Date:** 2026-12-04  
**Review Date:** Before Phase 2 Worker Agent implementation  
**Owner:** Principal Architect  
**Traces to:** ADR-005, ADR-007, ADR-013, `05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md` §2 (Phase 1)

---

## 1. Context and Problem

Implementing Phase 1 (API server, real etcd persistence, security enforcement, event engine, leader election, and expanded observability) introduces new domain subsystems. We must preserve clean separation of concerns across specialized engineering roles without causing premature crate fragmentation (`ADR-013`).

## 2. Considered Alternatives

1. **Create separate crates for every subsystem (`rustora-election`, `rustora-rbac`, `rustora-oidc`, `rustora-tls`, `rustora-audit`, `rustora-etcd`):** Rejected. Creates excessive boilerplate and slows compilation and contract evolution.
2. **Place event engine and leader election directly inside `rustora-api`:** Rejected. Couples controllers, scheduler, and future outbox projections to HTTP/gRPC transport crates.
3. **Cohesive domain placement with one new `rustora-events` crate (Selected):**
   - Keep `etcd` state persistence and `etcd` lease-based leader election inside `crates/rustora-state` (modules `keyspace`, `store`, `etcd`, `election`).
   - Add `crates/rustora-events` for the transport-agnostic Event Engine (`DomainEvent`, per-key ordered delivery, retry/backoff, dead-lettering).
   - Keep OIDC JWT authn, RBAC engine, TLS/mTLS (`rustls`), certificate lifecycle, and audit sinks inside `crates/rustora-security`.
   - Expand `crates/rustora-observability` with API, etcd, leader-election, and event metric families.
   - Wire HTTP/gRPC endpoints, authn/authz/audit middleware, and state/event integration inside `crates/rustora-api` and `apps/rustora-control-plane`.

## 3. Decision and Rationale

Add `crates/rustora-events` to the Cargo workspace (depending only on `rustora-core` and `rustora-observability`). Preserve strict acyclic dependency layering:

```text
rustora-core
 ├── rustora-observability
 ├── rustora-security (core)
 ├── rustora-events (core, observability)
 ├── rustora-state (core, observability)
 ├── rustora-adapters (core)
 └── rustora-api (core, observability, security, state, events)
      └── apps/rustora-control-plane
 apps/rustora-agent (core, observability, adapters)   <-- NEVER depends on rustora-state or rustora-events
 apps/rustora-cli (core)
```

## 4. Consequences

### Positive
- Total library crates grows cleanly from 6 to 7.
- Worker agent binary (`rustora-agent`) remains completely isolated from etcd, leader election, and control-plane server dependencies.
- Event Engine is cleanly reusable by Phase 3 controllers, Phase 4 scheduler, and Phase 9/11 PostgreSQL projections.

### Negative
- `rustora-state` carries both key-value state and lease-based leader election; if coordination grows substantially in later phases, it may be extracted via a future ADR.

## 5. Security and Operational Implications

- Reduces attack surface in worker agents while centralizing etcd TLS/retry/lease configuration in one audited crate (`rustora-state`).

## 6. Validation Evidence

- Verified via `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo deny check`.
