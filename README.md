# RUSTORA

**Enterprise Container Orchestration and Infrastructure Management Platform**

RUSTORA is a Rust-native, enterprise-grade container orchestration and infrastructure management platform with a hybrid control plane, lightweight Rust worker agents, Kubernetes-compatible APIs and workload semantics (governed by a formal conformance program), and a React + TypeScript + Material UI management dashboard.

> **Current Status:** Phase 1 Control Plane Implemented & Verified against real `etcd v3.5.17` (`phase-1-control-plane-foundation`; see [`docs/phase-1-control-plane-report.md`](docs/phase-1-control-plane-report.md)).  
> Formal Phase 0 governance items remain tracked in [`docs/phase-0-closure-checklist.md`](docs/phase-0-closure-checklist.md).  
> RUSTORA does **not** yet claim Kubernetes conformance, runtime/CNI/CSI certification, or production readiness.

---

## Architecture Principles

1. **Full enterprise scope** across all 15 roadmap phases (Phase 0 through Phase 14) — never an MVP throwaway architecture.
2. **Authoritative state separation:** `etcd` is authoritative for cluster orchestration state; PostgreSQL is strictly for management metadata, reporting, and cost projections (never a competing source of truth for workload state).
3. **Replaceable infrastructure integrations:** Container runtime (`containerd` via CRI, preserving `CRI-O` portability), networking (`Cilium` primary / `Calico` alternative via CNI), and storage (`Longhorn` initial candidate / generic CSI) sit behind versioned adapter traits.
4. **Owned control plane:** RUSTORA owns its orchestration control plane, scheduler, and reconciliation engines.
5. **Governed AI operations:** AI features are advisory by default and never hold unrestricted control-plane authority.
6. **Cross-cutting security and observability:** `#![forbid(unsafe_code)]` workspace default, OIDC JWT authentication, deny-by-default RBAC, `rustls` TLS/mTLS, structured audit logging, secret redaction, OpenTelemetry tracing, and Prometheus metrics from day one.

---

## Repository Layout

```text
RUSTORA/
├── api/                    # Versioned OpenAPI (REST) and Protobuf (gRPC) contracts
│   ├── openapi/v1alpha1/
│   └── proto/rustora/v1alpha1/
├── apps/                   # Deployable Rust binaries (thin entrypoints)
│   ├── rustora-control-plane/
│   ├── rustora-agent/
│   └── rustora-cli/
├── benchmarks/             # Performance & scalability benchmark harness conventions
├── crates/                 # Bounded Rust domain libraries (strict acyclic layering)
│   ├── rustora-core/
│   ├── rustora-observability/
│   ├── rustora-security/
│   ├── rustora-events/
│   ├── rustora-state/
│   ├── rustora-adapters/
│   └── rustora-api/
├── dashboard/              # React + TypeScript + Material UI management portal
├── deploy/                 # Local dev dependencies and deployment asset layout
├── docs/
│   ├── agents/             # Specialized engineering agent instructions (8 roles)
│   ├── architecture/       # Phase 0 architecture pack & traceable ADRs (ADR-013..ADR-021)
│   ├── developer/          # Developer onboarding, standards, API & test guides
│   ├── phase-0-closure-checklist.md
│   ├── phase-1-control-plane-report.md
│   └── repository-initialization-report.md
├── tests/                  # Integration, real-etcd, concurrency, leader election & security tests
├── .cursor/rules/          # Persistent Cursor project rules (.mdc)
└── .github/                # CI/CD workflows (including real etcd service job), CODEOWNERS & templates
```

---

## Quick Start (Local Verification)

### Prerequisites
- Rust stable toolchain (pinned via `rust-toolchain.toml` to `1.100.1`, with `rustfmt` and `clippy`)
- `protoc` (`protobuf-compiler` or `PROTOC` env var)
- Real `etcd v3.5.17+` for running the control plane and full integration test suite
- Node.js 22+ and npm 10+

### Rust Workspace

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo test --workspace
# With real etcd running on 127.0.0.1:2379:
RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:2379 cargo test --workspace -- --include-ignored
```

### Frontend Dashboard (`dashboard/`)

```bash
cd dashboard
npm install
npm run typecheck
npm run lint
npm run test
npm run build
```

---

## Key Documentation

- **Phase 1 Control Plane Report:** [`docs/phase-1-control-plane-report.md`](docs/phase-1-control-plane-report.md)
- **Architecture Pack (Phase 0):** [`docs/architecture/README.md`](docs/architecture/README.md)
- **ADR Registry:** [`docs/architecture/adrs/README.md`](docs/architecture/adrs/README.md)
- **Phase 0 Closure Checklist:** [`docs/phase-0-closure-checklist.md`](docs/phase-0-closure-checklist.md)
- **Repository Initialization Report:** [`docs/repository-initialization-report.md`](docs/repository-initialization-report.md)
- **Developer Guide:** [`docs/developer/README.md`](docs/developer/README.md)
- **Agent Organization:** [`docs/agents/README.md`](docs/agents/README.md)
- **Contributing & Quality Gates:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Security Policy:** [`SECURITY.md`](SECURITY.md)

## Licensing

The repository distribution license is an open Phase 0 governance decision (`UD-10` in [`docs/phase-0-closure-checklist.md`](docs/phase-0-closure-checklist.md)). Do not assume or distribute under an unapproved license until formalized.
