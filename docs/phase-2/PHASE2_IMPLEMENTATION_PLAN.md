# RUSTORA — Phase 2 Gated Implementation Plan

- **Status:** Approved Gate 2A Plan (`2026-12-04`)
- **Owner:** Principal Architect
- **Execution Rule:** Strictly gated increments (`2A -> 2B -> 2C -> 2D -> 2E -> 2F -> 2G -> 2H`). Each gate requires passing code review, automated tests, updated `PHASE2_ACCEPTANCE_MATRIX.md`, and zero regressions on Phase 1 before advancing.

---

## 1. Workstream Ownership & Coordination

| Role | Owned Scope in Phase 2 |
| :--- | :--- |
| **Principal Architect** | Gate 2A ADRs (`ADR-022`..`024`), OpenAPI/Protobuf contract governance, crate boundary enforcement, cross-gate sign-off |
| **Rust Backend Engineer** | `rustora-core/src/node.rs`, `rustora-observability` worker metrics, `crates/rustora-node-agent` daemon core, local checkpoint store, bounded task supervisor |
| **Security Engineer** | `rustora-security/src/{ca,enrollment,mtls_authn}.rs`, TLS peer-cert extraction review, replay/revocation/impersonation test suite |
| **Control Plane Engineer** | `rustora-api/src/{server,node_routes,node_controller}.rs`, `apps/rustora-control-plane` wiring, leader-elected `NodeHealthController`, `EtcdRevocationCache` |
| **Infrastructure Engineer** | `rustora-adapters/src/{runtime,cri/*}`, Linux `/proc`/`cgroup v2`/`statvfs` resource collector, `apps/rustora-agent`, container reconciliation |
| **QA Engineer** | Unit, real `etcd`, real Linux `containerd`, multi-node fault-injection, security negative tests, Phase 1 regression verification |
| **DevOps Engineer** | `deploy/phase2-linux-test/` reproducible multi-node Linux + `containerd` + `etcd` harness and `.github/workflows/ci.yml` real Linux `containerd` CI job |

---

## 2. Gated Increment Breakdown

### Gate 2A — Architecture & Contracts (CURRENT GATE)
- **Deliverables:** `ADR-022`, `ADR-023`, `ADR-024`, updated `ADR` index, `api/proto/rustora/v1alpha1/node.proto`, additive `api/openapi/v1alpha1/platform.openapi.yaml`, all 8 `docs/phase-2/` specifications initialized.
- **Exit Criteria:** Contracts & ADRs reviewed, zero Phase 1 regressions (`cargo test --workspace -- --include-ignored` 56/56 passing).

### Gate 2B — Worker Daemon Foundation (`2A` workstream)
- **Deliverables:** `crates/rustora-core/src/node.rs`, `crates/rustora-node-agent` (`config`, `state`, `diagnostics`, bounded worker pool, `daemon` lifecycle), `apps/rustora-agent` CLI + `SIGINT`/`SIGTERM` shutdown, `rustora-observability` worker metrics.
- **Exit Criteria:** Worker daemon validates config, persists/recovers local checkpoint atomically, serves loopback `/healthz`/`/readyz`/`/metrics`, shuts down cleanly, and `cargo tree -p rustora-agent` proves zero `rustora-state`/`etcd-client`/PostgreSQL dependencies.

### Gate 2C — Secure Node Enrollment, mTLS Identity & Revocation (`2B` workstream)
- **Deliverables:** `rustora-security/{ca,enrollment,mtls_authn}.rs`, `rustora-api/src/server.rs` `PeerClientCertificate` extraction, enrollment/approve/reject/renew/revoke routes, `EtcdRevocationCache` (watch + compaction relist), worker `identity.rs` + `enrollment.rs`.
- **Exit Criteria:** Full real-`etcd` + real-`rustls`-mTLS tests pass for manual approval, policy-gated auto-approve, single-use replay rejection, expired/wrong-CA/revoked cert rejection, cross-node impersonation rejection, and secret redaction.

### Gate 2D — Node Registration, Heartbeats & Health Controller (`2C` + `2D` workstreams)
- **Deliverables:** `register` + `heartbeat` + `list/get nodes` routes, leader-elected `NodeHealthController` (`Ready`/`NotReady`/`Unknown` state machine using control-plane wall clock + etcd list/watch + compaction relist), worker `client.rs` + `heartbeat.rs` reconnect/re-register recovery.
- **Exit Criteria:** Real-`etcd` integration tests verify idempotent registration, missed-heartbeat transition (`Ready -> NotReady -> Unknown`), reconnect recovery (`-> Ready`), leader failover continuity, and watch compaction recovery.
- **Gate 2D lock note (2026-12-22):** Approved `Ready` meaning is unchanged. Gate 2D does not invent runtime readiness, so registered nodes remain `Pending` while heartbeat is fresh and become `Unknown` when stale. Recovery restores `Pending`. `Ready`/`NotReady` stay deferred to Gate 2E/2F. See `GATE_2D_ARCHITECTURE_DECISION_LOCK.md`.

### Gate 2E — CRI v1 Adapter & Real `containerd` Connectivity (`2E` workstream)
- **Deliverables:** Expanded `rustora-adapters/src/runtime.rs` (`ContainerRuntimeAdapter`, `RuntimeError`), vendored CRI v1 `api.proto`, `rustora-adapters/src/cri/` Unix-socket `tonic` client, Linux `containerd` test harness (`deploy/phase2-linux-test/`).
- **Exit Criteria:** Real Linux `containerd` tests verify connectivity, `Version`/`Status` capability discovery, OCI image pull & inspect, timeout enforcement, and typed error mapping when `containerd` is unavailable.
- **Gate 2E implementation note (2026-12-23):** CRI v1 client and `ContainerdRuntimeAdapter` are implemented. Real evidence used isolated `containerd v1.7.24` on Ubuntu 24.04.1. Sandbox/container lifecycle remains Gate 2F. Node `Ready`/`NotReady` remains deferred. See `GATE_2E_FINAL_IMPLEMENTATION_REPORT.md`.
- **Gate 2E scope note (2026-12-28):** By owner decision, ADR-038 moves the adapter-level sandbox and container operations from Gate 2F into this gate, with real `containerd` evidence for each. This replaces "Sandbox/container lifecycle remains Gate 2F" in the note above. No agent or API path calls these operations in Gate 2E. Details: `GATE_2E_ARCHITECTURE_DECISION_LOCK.md`, Addendum 2026-12-28. Not implemented yet.

### Gate 2F — Real Container Lifecycle & Crash Recovery (`2F` workstream)
- **Deliverables:** Control-plane node workload assignment CRUD/watch/status endpoints + worker `reconciler.rs` (bounded per-workload pool, sandbox + container `create`/`start`/`stop`/`restart`/`delete`/inspect, deterministic RUSTORA CRI labels, idempotent restart recovery).
- **Exit Criteria:** Real Linux `containerd` + real `etcd` integration tests verify full container lifecycle, status reporting, duplicate operation idempotency, and worker kill/restart recovery with zero duplicate or orphaned containers.
- **Gate 2F scope note (2026-12-28):** Under ADR-038 the individual sandbox and container operations are delivered in Gate 2E. Gate 2F keeps assignment endpoints and execution, `reconciler.rs`, crash/restart recovery, adoption, orphan handling, restart policy, probes, ConfigMap/Secret injection and mounts. Its exit criteria are unchanged.

### Gate 2G — Linux Node Resource & Pressure Reporting (`2G` workstream)
- **Deliverables:** `rustora-node-agent/src/resources.rs` (safe `/proc`, `/sys/fs/cgroup`, `rustix::fs::statvfs`, `capacity` vs `allocatable`, `MemoryPressure`/`DiskPressure`/`PIDPressure` hysteresis) + control-plane server-side resource validation (`allocatable <= capacity`, non-zero invariants).
- **Exit Criteria:** Unit tests + real Linux host tests verify accurate CPU/memory/storage/cgroup-v2 reporting, pressure condition transitions, and rejection of invalid/spoofed resource payloads.

### Gate 2H — Multi-Node Reliability, Fault Injection & Final Acceptance (`2H` workstream)
- **Deliverables:** Multi-node (2+ Linux workers + real `containerd` + real `etcd` + `rustora-control-plane`) fault-injection suite, CI `ubuntu-24.04` real `containerd` job, complete `PHASE2_ACCEPTANCE_MATRIX.md`, `PHASE2_IMPLEMENTATION_REPORT.md`, and `PHASE2_KNOWN_LIMITATIONS.md`.
- **Exit Criteria:** All multi-node, failure, security, and Phase 1 regression tests pass; zero unresolved CRITICAL/HIGH findings; formal Phase 2 sign-off.
