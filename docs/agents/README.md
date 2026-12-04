# RUSTORA Specialized Agent Organization

RUSTORA is engineered by 8 specialized agent roles with explicit crate ownership, clear interface boundaries, and centralized architectural governance under the **Principal Architect**.

## Role Directory & Ownership Matrix

| # | Agent Role | Charter File | Primary Owned Paths | Escalates Cross-Boundary Changes To |
|---|---|---|---|---|
| 1 | **Principal Architect** | [`01-principal-architect.md`](01-principal-architect.md) | `docs/architecture/`, `docs/phase-0-closure-checklist.md`, `docs/agents/`, `.cursor/rules/`, root `Cargo.toml` | Product Owner (scope/policy) |
| 2 | **Rust Backend Engineer** | [`02-rust-backend-engineer.md`](02-rust-backend-engineer.md) | `crates/rustora-core/`, `crates/rustora-observability/`, `apps/rustora-cli/` | Principal Architect |
| 3 | **Control Plane Engineer** | [`03-control-plane-engineer.md`](03-control-plane-engineer.md) | `api/`, `crates/rustora-api/`, `crates/rustora-state/`, `apps/rustora-control-plane/` | Principal Architect |
| 4 | **Security Engineer** | [`04-security-engineer.md`](04-security-engineer.md) | `crates/rustora-security/`, `SECURITY.md`, `deny.toml`, `.github/workflows/security.yml` | Principal Architect |
| 5 | **Infrastructure Integration Engineer** | [`05-infrastructure-integration-engineer.md`](05-infrastructure-integration-engineer.md) | `crates/rustora-adapters/`, `apps/rustora-agent/` | Principal Architect |
| 6 | **Frontend Engineer** | [`06-frontend-engineer.md`](06-frontend-engineer.md) | `dashboard/` | Principal Architect |
| 7 | **QA and Test Engineer** | [`07-qa-and-test-engineer.md`](07-qa-and-test-engineer.md) | `tests/`, `benchmarks/` | Principal Architect |
| 8 | **DevOps Engineer** | [`08-devops-engineer.md`](08-devops-engineer.md) | `.github/workflows/`, `deploy/`, `rust-toolchain.toml`, build/release tooling | Principal Architect |

## Cross-Agent Coordination Protocol

1. **Contract-first integration:** Agents communicate across crate boundaries through versioned Rust traits (`rustora-core`, `rustora-security`, `rustora-state`, `rustora-adapters`) and versioned schemas (`api/openapi/`, `api/proto/`).
2. **No silent parallel edits to shared contracts:** Two agents MUST NOT concurrently invent or mutate public trait signatures, protobuf schemas, or OpenAPI specs without a Principal Architect review.
3. **No invented Phase 0 decisions:** If an implementation task depends on an unresolved decision (`UD-01`..`UD-13` in `docs/phase-0-closure-checklist.md`), halt and escalate to the **Principal Architect** rather than guessing.
4. **Definition of Done:** Every agent must satisfy the quality gates in `CONTRIBUTING.md` and `docs/architecture/07-CODING-READINESS-CHECKLIST.md` §7 before marking any slice complete.
