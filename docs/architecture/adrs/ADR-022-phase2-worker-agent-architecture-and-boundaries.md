# ADR-022 — Phase 2 Worker Agent Architecture & Crate Boundaries

**Status:** Accepted (Phase 2 — Gate 2A)  
**Date:** 2026-12-04  
**Review Date:** Before Phase 3 Workload Controllers  
**Owner:** Principal Architect & Rust Backend Engineer  
**Traces to:** ADR-002, ADR-005, ADR-013, ADR-018, `02-SYSTEM-ARCHITECTURE.md` §2.3 & §3, `03-TECHNICAL-SPECIFICATIONS.md` §7

---

## 1. Context and Problem

Phase 1 delivered the audited Control Plane (`rustora-api`, `rustora-state`, `rustora-security`, `rustora-events`, `rustora-control-plane`), while `apps/rustora-agent` remained a thin preflight stub. Phase 2 introduces full worker node functionality: secure enrollment, persistent node identity, registration, heartbeats, Linux host resource reporting, CRI `containerd` execution, local recovery checkpointing, and graceful shutdown.

Putting all worker daemon logic directly inside `apps/rustora-agent/src/main.rs` would make modular testing and reuse difficult, whereas creating 6+ tiny worker crates would violate `ADR-013` anti-fragmentation principles. At the same time, worker code MUST remain strictly isolated from `rustora-state` (`etcd-client`), `rustora-events`, and PostgreSQL.

## 2. Considered Alternatives

1. **Monolithic logic inside `apps/rustora-agent/src/main.rs`:** Rejected. Prevents clean unit/integration testing of internal worker subsystems from `tests/`.
2. **Multiple fine-grained agent crates (`rustora-agent-enroll`, `rustora-agent-heartbeat`, `rustora-agent-reconcile`):** Rejected. Premature fragmentation (`ADR-013`).
3. **Single cohesive library crate `crates/rustora-node-agent` + thin `apps/rustora-agent` binary (Selected):** Isolates all worker logic in one testable, modular crate with strict dependency boundaries.

## 3. Decision and Rationale

Introduce one new library crate `crates/rustora-node-agent` in the Cargo workspace:

```text
rustora-core
 ├── rustora-observability (core)
 ├── rustora-security (core)
 ├── rustora-adapters (core)
 └── rustora-node-agent (core, observability, security, adapters)
      └── apps/rustora-agent (thin CLI + signal wiring)
```

### Hard Compile-Time Invariants
- `rustora-node-agent` and `apps/rustora-agent` **MUST NEVER** depend on `rustora-state`, `etcd-client`, `rustora-events`, `rustora-api` server internals, or PostgreSQL crates.
- Worker-to-control-plane communication uses **HTTPS + mTLS** (`reqwest` + `rustls` with `ring` provider) against the audited Phase 1 TLS/mTLS server (`ADR-020`), keeping `--grpc-bind` strictly loopback-only until Phase 3 wires and audits Tonic `tls-ring` mTLS.
- All internal worker concurrency uses bounded Tokio channels (`mpsc::channel`), bounded task permits (`tokio::sync::Semaphore`), explicit timeouts, and bounded exponential backoff (`RetryPolicy`).

### Internal Module Layout (`crates/rustora-node-agent/src/`)
- `config.rs`: Validated worker daemon configuration (node name, control-plane HTTPS URL, CA bundle, state dir, CRI socket path, heartbeat interval, concurrency limits, system resource reservations).
- `identity.rs`: Node UID generation/persistence, ECDSA/Ed25519 keypair + CSR generation (`rcgen`), atomic `0600` PEM persistence, certificate expiry inspection (`x509-parser`).
- `enrollment.rs`: Bootstrap enrollment client (`POST /api/v1alpha1/enrollments`, polling for approval, mTLS credential renewal client).
- `client.rs`: Authenticated mTLS HTTPS control-plane client (registration, heartbeat, list workloads, compaction-aware SSE watch stream, status reporting).
- `state.rs`: Atomic local JSON checkpoint store (persisting last known node UID, enrollment ID, and accepted workload statuses for crash-restart recovery without inventing desired state).
- `resources.rs`: Linux host capacity, allocatable, cgroup v2, and resource pressure collector (`ADR-024`).
- `heartbeat.rs`: Periodic heartbeat loop with bounded backoff, disconnect resilience, and automatic re-registration on reconnect.
- `reconciler.rs`: Bounded per-workload reconciliation engine translating desired container/pod specs to `ContainerRuntimeAdapter` operations idempotently, recovering existing runtime containers on restart without duplicates or orphans.
- `diagnostics.rs`: Loopback-only local `/healthz`, `/readyz`, and `/metrics` HTTP server.
- `daemon.rs`: Orchestrated startup, preflight, enrollment/load identity, background task supervision, and ordered graceful shutdown on `SIGINT`/`SIGTERM`.

## 4. Consequences

### Positive
- Preserves strict control-plane vs. worker-agent dependency isolation at compile time.
- Enables thorough unit, integration, and multi-node fault-injection testing of the worker daemon from `tests/`.
- Keeps `apps/rustora-agent` binary lightweight and free of `etcd` or database drivers.

### Negative
- Worker-to-control-plane communication uses HTTPS+mTLS JSON/SSE in Phase 2 rather than gRPC+mTLS; internal protobuf contracts (`node.proto`) are still maintained in parallel so Phase 3+ can optionally add mTLS gRPC without semantic drift.

## 5. Security and Operational Implications

- Worker nodes hold zero `etcd` credentials and zero database credentials.
- All local private keys and checkpoints are written atomically (temp file + rename) with restrictive `0600` file permissions / `0700` directory permissions on Linux.
- Local agent `/healthz`, `/readyz`, `/metrics` bind loopback (`127.0.0.1`) by default; non-loopback diagnostic binds emit warnings and never expose control operations.

## 6. Validation Evidence

- Gate 2A: ADR approved and documented before creating `crates/rustora-node-agent`.
- Gate 2B–2H: Verified via `cargo tree -p rustora-agent` (proving zero `etcd-client` / `rustora-state` / PostgreSQL dependencies), unit tests, real `etcd` + real Linux `containerd` multi-node tests, and `cargo clippy --workspace --all-targets -- -D warnings`.

---

## Review R1 — Controller and agent boundaries before workload controllers (2026-12-22) [Append-Only]

**Status:** Proposed review. Historical §§1–6 above are **not rewritten**. ADR-022 remains Accepted (Phase 2 — Gate 2A). Review Date already required a check before Phase 3 Workload Controllers.

Source inspection at `59ae98a` vs ADR-022 planned modules:

- Present agent modules: `config`, `credentials`, `daemon`, `diagnostics`, `executor`, `state`.
- Absent: `client.rs` live workload consume, `reconciler.rs`, CRI execution path.
- Worker business routes remain 501 (`GATE_2D_DEFERRED`).
- ADR-022 §6 evidence language that “Gate 2B–2H” were verified is **not** treated as source truth. Gates 2D–2H are not started in source. This review does not rewrite that historical evidence sentence.

Hard invariants that remain in force:

- Worker agent MUST NEVER depend on `rustora-state`, `etcd-client`, PostgreSQL, or (proposed) `rustora-controller`.
- Workers hold no etcd credentials.
- `--grpc-bind` stays loopback until leftover transport work is separately authorized (OD-P3-12).

**Proposed (not approved):**

- ADR-033 keeps controllers on the control plane; the agent still talks HTTPS+mTLS only.
- ADR-037 defers long-lived worker SSE watch until CONN-08 policy is approved. ADR-022 `client.rs` planned SSE watch is therefore **not** implemented by Phase 3 default.
- Phase 3 must not claim worker execution.

No agent crate change is authorized by this review.
