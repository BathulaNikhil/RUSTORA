# RUSTORA — Phase 2 Worker Infrastructure Architecture

- **Document Status:** Approved Gate 2A Design Baseline (`2026-12-04`)
- **Owner:** Principal Architect
- **Traces to:** `ADR-005`, `ADR-006`, `ADR-007`, `ADR-013`, `ADR-014`, `ADR-016`, `ADR-018`–`ADR-024`, `PHASE2_READINESS_REPORT.md`

---

## 1. Architectural Purpose & Scope

Phase 2 delivers the enterprise Rust worker node plane (`rustora-node-agent` + `apps/rustora-agent`), secure mTLS node enrollment & PKI lifecycle, authoritative control-plane node registration and health reconciliation, Linux host resource reporting, and real CRI v1 (`containerd`) container lifecycle execution.

Phase 2 deliberately stops short of Phase 3 Workload Controllers (Deployments/StatefulSets/DaemonSets), Phase 4 Scheduler (filter/score placement), Phase 5 CNI (Cilium/Calico), and Phase 6 CSI (Longhorn), while defining clean contracts that compose seamlessly into those phases.

---

## 2. System Topology & Trust Boundaries

```text
+----------------------------------------------------------------------------------+
| Control Plane (rustora-control-plane)                                            |
|                                                                                  |
|  [OIDC + RBAC + Audit] <---- Operator / Admin HTTPS (TLS 1.2/1.3)                |
|  [Bootstrap Token + CA] <--- Worker Enrollment HTTPS (TLS; single-use token)     |
|  [mTLS ClientCertAuthn] <--- Enrolled Workers HTTPS+mTLS (CN=system:node:<n>)    |
|                                                                                  |
|  +----------------------+   +------------------------+   +--------------------+  |
|  | Node Enrollment & CA |   | Node Lifecycle Routes  |   | NodeHealthController| |
|  | (rustora-security)   |   | (register, heartbeat,  |   | (leader-elected,   |  |
|  |                      |   |  workloads, watch/SSE) |   |  list/watch+relist)|  |
|  +----------+-----------+   +-----------+------------+   +---------+----------+  |
|             |                           |                          |             |
|             +---------------------------+--------------------------+             |
|                                         v                                        |
|                       Authoritative etcd v3 (rustora-state)                      |
|         /rustora/v1/nodes.rustora.io/{enrollmenttokens,enrollments,              |
|                                       revocations,nodes,workloads}/...           |
+----------------------------------------------------------------------------------+
                                          ^
                                          | HTTPS + mTLS (rustls + ring)
                                          | (gRPC remains loopback-only in Phase 2)
                                          v
+----------------------------------------------------------------------------------+
| Linux Worker Node (rustora-agent -> rustora-node-agent)                          |
|                                                                                  |
|  [Identity & Local State]   [Heartbeat & Telemetry]   [Bounded Reconciler Pool]  |
|   - Node UID + 0600 keys     - /proc, /sys/fs/cgroup   - List + SSE watch+relist |
|   - CSR + cert renewal       - statvfs disk capacity   - Label-tagged idempotency|
|   - Atomic JSON checkpoint   - Pressure conditions     - Crash-restart recovery  |
|                                                               |                  |
|                                                               v                  |
|                                       ContainerRuntimeAdapter (rustora-adapters) |
|                                       CRI v1 gRPC over Unix Domain Socket        |
|                                                               |                  |
|                                                               v                  |
|                                       containerd (/run/containerd/containerd.sock)|
|                                       + runc OCI containers (cgroup v2)          |
+----------------------------------------------------------------------------------+
```

---

## 3. Hard Architectural Invariants

1. **Worker Isolation (`ADR-013`, `ADR-018`, `ADR-022`):** `rustora-node-agent` and `apps/rustora-agent` NEVER depend on `rustora-state`, `etcd-client`, `rustora-events`, or PostgreSQL crates.
2. **Authoritative State (`ADR-007`, `ADR-019`):** `etcd` is the sole authoritative store for enrollment tokens, enrollments, revocations, nodes, and assigned node workloads. No PostgreSQL dual writes.
3. **Transport Security (`ADR-020`, `ADR-023`):** Worker-to-control-plane traffic uses HTTPS + mTLS via the audited `rustls` (`ring`) server. The optional Tonic gRPC listener remains loopback-only (`127.0.0.1`/`::1`) until Phase 3 wires and independently audits Tonic `tls-ring` mTLS.
4. **Controller Reconciliation (`PHASE2_READINESS_REPORT.md` RISK-1):** `NodeHealthController` runs strictly under `LeaderElectionHandle::require_leader()`, reconciles from authoritative `etcd` `list` + `watch` with `compact_revision` relist recovery, and never treats `EventEngine` as a durable source of truth.
5. **Replaceable Runtime Boundary (`ADR-006`, `ADR-024`):** All `containerd` interactions go through `ContainerRuntimeAdapter` using standard CRI v1 gRPC so `CRI-O` can be plugged in without modifying worker reconciliation logic.
6. **Memory Safety & Bounded Execution (`ADR-016`):** Workspace-wide `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic`, bounded channels, bounded `Semaphore` concurrency, explicit timeouts on all HTTP and CRI RPCs.

---

## 4. Crate & Module Map

| Crate | Phase 2 Additions | Owner |
| :--- | :--- | :--- |
| `crates/rustora-core` | `src/node.rs`: `NodeSpec`, `NodeStatus`, `NodePhase`, `NodeResources`, `NodeSystemInfo`, `NodeConditionType`, `NodeEnrollmentRecord`, `NodeWorkloadSpec`, `NodeWorkloadStatus`, `ContainerSpec`, `ContainerRuntimeState` | Principal Architect / Rust Backend |
| `crates/rustora-security` | `src/ca.rs` (`NodeCertificateAuthority`, `LocalClusterCa`), `src/enrollment.rs` (bootstrap token minting/hashing/verification, nonce validation), `src/mtls_authn.rs` (`ClientCertAuthenticator`, `RevocationStore` trait) | Security Engineer |
| `crates/rustora-observability` | Worker & node-lifecycle bounded metric families in `src/metrics.rs` | Rust Backend Engineer |
| `crates/rustora-adapters` | Expanded `src/runtime.rs` (`ContainerRuntimeAdapter`, `RuntimeError`, sandbox/container/image/status specs) + `src/cri/` real CRI v1 gRPC client over Unix Domain Socket | Infrastructure Integration Engineer |
| `crates/rustora-api` | `PeerClientCertificate` extraction in `src/server.rs`, `src/node_routes.rs` (enrollment, CA, register, heartbeat, renew, revoke, workloads, status), `src/node_controller.rs` (leader-elected `NodeHealthController` + `EtcdRevocationCache`) | Control Plane Engineer |
| `crates/rustora-node-agent` *(new)* | Modular worker daemon (`config`, `identity`, `enrollment`, `client`, `state`, `resources`, `heartbeat`, `reconciler`, `diagnostics`, `daemon`) | Rust Backend + Infrastructure Engineer |
| `apps/rustora-agent` | Thin CLI entrypoint & `SIGINT`/`SIGTERM` supervision wrapping `rustora-node-agent` | Infrastructure Integration Engineer |
| `apps/rustora-control-plane` | Wire Cluster CA flags, enrollment policy flags, `EtcdRevocationCache`, `NodeHealthController`, and node routes | Control Plane Engineer |
