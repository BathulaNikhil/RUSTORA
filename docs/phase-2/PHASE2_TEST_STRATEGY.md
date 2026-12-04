# RUSTORA — Phase 2 Test Strategy

- **Status:** Approved Gate 2A Test Plan (`2026-12-04`)
- **Owner:** QA Engineer & DevOps Engineer
- **Core Rule:** Zero invented test results; zero mocked `etcd` or mocked `containerd` in integration acceptance paths. Every test command must be repeatable.

---

## 1. Test Pyramid & Verification Layers

### Layer 1: Unit Tests (Cross-Platform — Linux, Windows, macOS)
Run via `cargo test --workspace`:
- **Configuration validation:** `AgentConfig` bounds (node name RFC 1123, HTTPS URL enforcement, heartbeat intervals, concurrency limits, system reservations).
- **Identity & enrollment:** Keypair/CSR generation (`rcgen`), atomic state persistence, bootstrap token SHA-256 hashing & constant-time verify, enrollment state transitions.
- **Certificate validation:** X.509 `CN=system:node:<name>` & `SAN URI` parsing, expiry window checks, revocation serial lookup, clock-skew grace handling.
- **Heartbeat & health state machine:** `Pending -> Ready -> NotReady -> Unknown -> Ready` transitions, missed-heartbeat threshold math, control-plane clock authority.
- **Runtime adapter contracts:** `ContainerSpec` / `PodSandboxSpec` validation, deterministic RUSTORA CRI label builder/parser, `RuntimeError` classification & retryability.
- **Resource calculations:** `/proc/meminfo` & `/proc/cpuinfo` parsers, `allocatable <= capacity` invariants, pressure hysteresis (`MemoryPressure`, `DiskPressure`, `PIDPressure`).
- **Error handling & retries:** Bounded exponential backoff, non-retryable permanent errors vs transient transport errors.

### Layer 2: Control-Plane + Real `etcd v3.5.17` Integration Tests
Run via `RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:23791 cargo test --workspace -- --include-ignored`:
- End-to-end enrollment (manual approval + policy-gated auto-approve) over real `rustls` TLS/mTLS.
- Replay rejection (token reuse & nonce reuse).
- Certificate renewal & immediate revocation propagation across multiple control-plane instances.
- Node registration, idempotent reconnection, heartbeat updates, and `NodeHealthController` failover & watch compaction relist recovery.
- Full Phase 1 regression suite (all 56 baseline tests MUST remain 100% green).

### Layer 3: Real Linux `containerd` Integration Tests (Gates 2E–2H)
Executed on **real Linux (`ubuntu-24.04` in CI and local WSL2 Ubuntu / Docker Linux harness)** with live `containerd` + `runc` + `etcd v3.5.17`:
- Real `containerd` Unix socket connectivity, `Version` and `Status` capability discovery.
- Real OCI image pull & inspect (`registry.k8s.io/pause` + minimal workload image such as `busybox` / `alpine`).
- Real pod sandbox & container `create -> start -> inspect -> stop -> restart -> delete`.
- Accurate real Linux host CPU, memory, ephemeral disk, and cgroup v2 reporting.

### Layer 4: Multi-Node Fault-Injection & Recovery Tests (Gate 2H)
Executed with **>= 2 independent Linux workers** + `rustora-control-plane` + `etcd v3.5.17`:
1. Kill worker mid-container-operation and restart -> recovers without duplicate or orphaned containers.
2. Restart control plane -> workers preserve running containers, reconnect cleanly via mTLS, relist+watch, and converge status.
3. Disconnect/stop `etcd` temporarily -> control plane reports `/readyz = 503`, workers retain accepted workloads, system recovers cleanly when `etcd` returns.
4. Network partition between worker and control plane -> `NodeHealthController` transitions node to `Unknown`, then back to `Ready` upon healing.
5. Revoke worker credentials while running -> next heartbeat/status immediately fails with `401` + `Denied` audit event.
6. Duplicate workload assignment & stale `resourceVersion` status updates -> idempotent handling & CAS conflict recovery without corrupt state.

### Layer 5: Security Negative & Supply-Chain Verification
- Unauthorized worker, invalid/wrong-CA certificate, expired certificate, revoked identity, replay attempt, cross-node impersonation (`worker-1` -> `worker-2`), secret non-leakage in logs, oversized/spoofed resource exhaustion protection.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`.
