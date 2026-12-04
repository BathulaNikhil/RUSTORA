# RUSTORA Developer Guide

Welcome to RUSTORA engineering. This guide covers local setup, crate boundaries, verification commands, running the Phase 1 Control Plane against a real `etcd` cluster, and day-to-day workflows across the 15-phase enterprise roadmap.

## 1. Prerequisites

| Tool | Required Version | Notes |
|---|---|---|
| Rust (`rustup`) | `1.100.1` (pinned in `rust-toolchain.toml`) | Includes `rustfmt` and `clippy`. |
| `protoc` | `protobuf-compiler` (or `PROTOC` env var) | Required by `etcd-client`'s build script. `rustora-api` also bundles `protoc-bin-vendored`. |
| `etcd` | `v3.5.17+` (local binary or Docker Compose) | Required for running the control plane and real-etcd integration test suite. |
| Node.js / npm | Node `22+`, npm `10+` | For `dashboard/` React + TypeScript + Material UI portal. |
| Docker / Podman | Recent stable (optional if running local `etcd`) | Provides full local `etcd` + `PostgreSQL` stack (`deploy/local/docker-compose.yml`). |

### Windows Toolchain Note
`rust-toolchain.toml` pins `channel = "1.100.1"` without a host triple so Linux CI, macOS, and Windows stay portable.
- If you have **Visual Studio C++ Build Tools (MSVC)** installed, ensure Microsoft's `link.exe` precedes Git Bash's `/usr/bin/link.exe` on `PATH` and run `cargo` directly.
- If you use **MinGW-w64 / GNU** (`x86_64-pc-windows-gnu`) instead of MSVC, invoke Cargo with `cargo +stable-x86_64-pc-windows-gnu ...` (or set `RUSTUP_TOOLCHAIN=1.100.1-x86_64-pc-windows-gnu`).
- All cryptographic and TLS dependencies (`rustls`, `tokio-rustls`, `etcd-client`, `jsonwebtoken`, `reqwest`, `rcgen`) use pure-Rust / `ring` backends and do **not** require OpenSSL, CMake, or NASM.
- If system `protoc` is not on `PATH`, set `PROTOC` to the vendored `protoc.exe` binary provided by `protoc-bin-vendored`.

---

## 2. Workspace Architecture & Crate Map (`ADR-013`, `ADR-018`)

```text
rustora-core                  (Zero internal deps: errors, config, retry policy, resource envelope, platform meta)
 ├── rustora-observability    (tracing, OpenTelemetry hooks, Prometheus metrics, /healthz & /readyz)
 ├── rustora-security         (OIDC JWT/JWKS authenticator, deny-by-default RBAC, rustls TLS/mTLS, cert lifecycle, audit sinks, Redacted<T>)
 ├── rustora-events           (DomainEvent, hash-striped per-key ordered delivery, retry/backoff, dead-letter isolation)
 ├── rustora-state            (Authoritative etcd v3 StateStore CRUD/CAS/Txn/Watch + etcd Lease LeaderElector)
 ├── rustora-adapters         (Replaceable CRI, CNI, CSI, and InfrastructureProvider contracts)
 └── rustora-api              (Versioned Axum REST + SSE watch + Tonic gRPC + rustls TLS/mTLS server + authn/authz/audit enforcement)
      └── apps/rustora-control-plane   (Control-plane binary wiring etcd, leader election, OIDC, RBAC, TLS/mTLS, events, REST & gRPC)
 apps/rustora-agent           (Worker node agent binary — decoupled from etcd/PostgreSQL)
 apps/rustora-cli             (Operator CLI binary)
 tests/                       (Unit, API, security, mTLS, event, real-etcd persistence/CAS/watch, and multi-instance leader election tests)
```

---

## 3. Running the Phase 1 Control Plane Locally

### 3.1 Start Real `etcd v3.5.17`
Option A (Docker Compose):
```bash
export RUSTORA_DEV_PG_PASSWORD="change-me-local-dev-only"
docker compose -f deploy/local/docker-compose.yml up -d etcd
```

Option B (Standalone `etcd` binary):
```bash
etcd --name rustora-local --data-dir /tmp/rustora-etcd \
  --listen-client-urls http://127.0.0.1:2379 \
  --advertise-client-urls http://127.0.0.1:2379
```

### 3.2 Validate Configuration & Start Control Plane
```bash
# Validate configuration without binding ports or connecting to etcd
cargo run -p rustora-control-plane -- --validate-config

# Run control plane connected to etcd (protected routes fail closed with 401/403 until OIDC + RBAC policy are supplied)
cargo run -p rustora-control-plane -- \
  --http-bind 127.0.0.1:8080 \
  --grpc-bind 127.0.0.1:9090 \
  --etcd-endpoints http://127.0.0.1:2379 \
  --instance-id cp-local-1 \
  --leader-lease-ttl-secs 10
```

### 3.3 Enabling OIDC Authentication, RBAC Policy, and TLS/mTLS
Supply real OIDC issuer + JWKS (either `--oidc-jwks-uri` or offline `--oidc-jwks-file`), an RBAC policy JSON (`--rbac-policy-file`), and TLS/mTLS certificates (`--tls-enabled --tls-cert ... --tls-key ... [--tls-client-ca ...]`). Never hardcode secrets or tokens in source or config files.

### 3.4 Operational Endpoints
- `GET /healthz` — process liveness probe
- `GET /readyz` — authoritative dependency readiness (`etcd` status + version/revision; returns `503` when `etcd` is unreachable)
- `GET /metrics` — OpenMetrics / Prometheus telemetry (`rustora_http_*`, `rustora_api_errors_total`, `rustora_etcd_*`, `rustora_leader_*`, `rustora_events_*`, `rustora_authz_decisions_total`, `rustora_service_ready`)
- `GET /api/v1alpha1/meta` — platform metadata & truthful compatibility status (`unverified-foundation`)
- `GET /api/v1alpha1/leadership` — protected leadership status (`coordination.rustora.io/leaders`)
- `/api/v1alpha1/namespaces/{namespace}/resources/{resource}[/{name}]` — namespaced CRUD with optimistic concurrency (`resourceVersion`)
- `GET /api/v1alpha1/namespaces/{namespace}/watch/{resource}` — authenticated SSE watch stream backed by etcd MVCC watch
- `/api/v1alpha1/resources/{resource}[/{name}]` — cluster-scoped CRUD

---

## 4. Verification & Testing Commands

### Rust Workspace (Offline Unit + Non-etcd Integration)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo test --workspace
cargo deny check
```

### Full Suite Including Real `etcd` Persistence, Concurrency, Watch & Multi-Instance Leader Election
With a real `etcd` v3 instance running:
```bash
RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:2379 \
  cargo test --workspace -- --include-ignored
```

### Frontend Dashboard (`dashboard/`)
```bash
cd dashboard
npm install
npm run format:check
npm run typecheck
npm run lint
npm run test
npm run build
```

---

## 5. Additional Guides

- [Phase 1 Control Plane Implementation Report](../phase-1-control-plane-report.md)
- [API & gRPC Contract Conventions](api-and-grpc-conventions.md)
- [Testing & Verification Conventions](testing-conventions.md)
- [Phase 0 Closure Checklist](../phase-0-closure-checklist.md)
- [ADR Registry](../architecture/adrs/README.md)
- [Agent Organization](../agents/README.md)
