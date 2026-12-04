# Contributing to RUSTORA

RUSTORA is engineered as a full-scale enterprise container orchestration platform across 15 structured phases (Phase 0 through Phase 14). Every contribution must uphold strict architectural, security, observability, and testing standards.

## Non-Negotiable Engineering Rules

1. **No fake production features:** Never merge placeholder implementations presented as completed functionality or mock implementations inside production execution paths.
2. **Authoritative state boundaries:** `etcd` is the sole authoritative store for cluster orchestration state. Never introduce dual writes with PostgreSQL or let management DB availability block control-plane orchestration.
3. **Adapter isolation:** Container runtime (CRI), networking (CNI), storage (CSI), and cloud/infrastructure providers must stay behind `rustora-adapters` contracts.
4. **Safe Rust by default:** `#![forbid(unsafe_code)]` is enabled workspace-wide. Any exception requires an approved ADR signed by the Principal Architect and Security Engineer (`ADR-016`).
5. **Explicit error handling:** Library crates use typed `thiserror` errors mapped cleanly to `rustora_core::error::RustoraError`. No `.unwrap()` or `.expect()` in production library paths.
6. **Versioned contracts:** All REST OpenAPI and gRPC Protobuf changes live under `api/` and follow `ADR-014`.
7. **Compatibility honesty:** Never claim Kubernetes compatibility or production readiness without repeatable conformance and acceptance test evidence.

## Architecture Decision Process

- Structural changes, new crates, new external protocols, dependency additions with architectural impact, or boundary changes MUST be documented in an ADR under `docs/architecture/adrs/`.
- Existing ADRs in `docs/architecture/06-ARCHITECTURE-DECISIONS.md` must never be silently overwritten; supersede or refine them through new numbered ADRs reviewed by the **Principal Architect**.

## Local Pre-PR Verification Checklist

Before opening a Pull Request, run:

```bash
# Rust checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Frontend checks (when dashboard/ is modified)
cd dashboard
npm run format:check
npm run typecheck
npm run lint
npm run test
npm run build
```

## Definition of Done

A change is not complete until it satisfies `docs/architecture/07-CODING-READINESS-CHECKLIST.md` §7:
- Linked to a requirement/phase workstream and acceptance criteria.
- Reviewed against crate boundaries and API/schema contracts.
- Implemented with explicit error handling, secret hygiene, and telemetry.
- Backed by automated unit and (where applicable) integration/failure-path tests.
- Passes formatting, linting, security, and dependency checks.
- Documentation and ADRs updated truthfully.
