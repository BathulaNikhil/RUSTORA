# ADR-013 — Rust Workspace and Crate Boundaries

**Status:** Accepted (Foundation)  
**Date:** 2026-12-04  
**Review Date:** Before Phase 1 Control-Plane implementation kickoff  
**Owner:** Principal Architect  
**Traces to:** ADR-002, ADR-005, `03-TECHNICAL-SPECIFICATIONS.md` §1.1, `05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md` §6

---

## 1. Context and Problem

`03-TECHNICAL-SPECIFICATIONS.md` §1.1 listed 13 wildcard top-level crate groups (`rustora-*-*`), while engineering standards mandate avoiding unnecessary microservices and unnecessary crate fragmentation. Starting with dozens of nearly empty crates creates high coordination overhead, circular-dependency pressure, and boilerplate without delivering architectural isolation. Conversely, putting all code in a single monolithic crate violates strict component boundaries (`02-SYSTEM-ARCHITECTURE.md` §3).

## 2. Considered Alternatives

1. **Single monolithic crate:** Rejected. Violates explicit component ownership boundaries and couples worker-agent dependencies with control-plane server dependencies.
2. **Pre-split 20–30+ fine-grained crates up front:** Rejected. Causes premature crate fragmentation before concrete module size or dependency isolation requires splitting.
3. **Bounded domain library crates + thin binary entrypoints (Selected):** Create one cohesive crate per foundational domain under `crates/` and thin deployable binaries under `apps/`, expanding only when later phases introduce real runtime/control-plane engines.

## 3. Decision and Rationale

Initialize a single Cargo workspace (resolver = `"3"`, Rust edition `2024`) with strict acyclic layering:

### Library Crates (`crates/`)

| Crate | Responsibility | Allowed Workspace Dependencies | Owner |
|---|---|---|---|
| `rustora-core` | Shared errors, config primitives, versioned resource envelope & validation, platform metadata | None | Rust Backend Engineer |
| `rustora-observability` | Structured `tracing` setup, OpenTelemetry hooks, Prometheus metrics registry, `/healthz` & `/readyz` checks | `rustora-core` | Rust Backend Engineer / DevOps |
| `rustora-security` | Identity principals, deny-by-default RBAC authorization traits/types, audit event schema, secret redaction wrapper | `rustora-core` | Security Engineer |
| `rustora-state` | Authoritative etcd keyspace rules, optimistic concurrency types, `StateStore` / watch trait contracts | `rustora-core` | Control Plane Engineer |
| `rustora-adapters` | Replaceable CRI, CNI, CSI, and Infrastructure Provider adapter trait contracts | `rustora-core` | Infrastructure Integration Engineer |
| `rustora-api` | Versioned REST (Axum) & gRPC (Tonic/Prost) server foundations, standard error mapping, middleware, API discovery | `rustora-core`, `rustora-observability`, `rustora-security` | Control Plane Engineer |

### Deployable Binaries (`apps/`)

| Binary | Responsibility | Allowed Workspace Dependencies | Owner |
|---|---|---|---|
| `rustora-control-plane` | Modular control-plane server binary | `rustora-core`, `rustora-observability`, `rustora-security`, `rustora-api` | Control Plane Engineer |
| `rustora-agent` | Lightweight Rust worker node agent binary | `rustora-core`, `rustora-observability`, `rustora-adapters` | Infrastructure Integration Engineer |
| `rustora-cli` | Operator CLI (`rustora`) | `rustora-core` | Rust Backend Engineer |

### Future Phase Expansion Rules

New crates (e.g., `rustora-scheduler`, `rustora-controller`, `rustora-compat`, `rustora-management-db`) may only be introduced via ADR review when entering their respective phases, preserving:
- `apps/rustora-agent` MUST NEVER depend on control-plane state (`rustora-state`), scheduler, or PostgreSQL crates.
- Core orchestration crates MUST NEVER depend on vendor-specific runtime/CNI/CSI/cloud crates directly (always depend on `rustora-adapters` traits).
- `rustora-state` (etcd authoritative) MUST NEVER depend on management-plane PostgreSQL crates.

## 4. Consequences

### Positive
- Clear crate ownership and parallel agent workstreams with minimal merge conflicts.
- Fast compile times and minimal boilerplate in Phase 0/1.
- Enforces the hybrid architecture boundary between control plane and lightweight worker agent at compile time.

### Negative
- Some future domains (scheduler, controllers, Kubernetes compatibility layer) will add crates in later phases, requiring disciplined ADR governance.

## 5. Security and Operational Implications

- Worker agents do not link etcd client or management database code, reducing binary attack surface on worker nodes.
- Shared workspace `[workspace.lints]` enforces consistent security and lint standards across every crate.

## 6. Validation Evidence

- `cargo metadata`, `cargo build --workspace`, `cargo test --workspace`, and `cargo clippy --workspace --all-targets` pass cleanly.
- Dependency graph audited against the acyclic rules above.
