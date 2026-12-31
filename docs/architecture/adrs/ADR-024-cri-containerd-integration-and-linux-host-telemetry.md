# ADR-024 — CRI (`containerd`) Runtime Integration & Linux Host Telemetry

**Status:** Accepted (Phase 2 — Gate 2A)  
**Date:** 2026-12-04  
**Review Date:** Before Phase 5 CNI & Phase 6 CSI Integration (`UD-02`, `UD-03`)  
**Owner:** Infrastructure Integration Engineer & Principal Architect  
**Traces to:** ADR-006, ADR-013, ADR-016, `03-TECHNICAL-SPECIFICATIONS.md` §7, `06-ARCHITECTURE-DECISIONS.md` (Update 2)

---

## 1. Context and Problem

Phase 2 requires real container execution on Linux workers via `containerd` using the Container Runtime Interface (CRI), plus accurate reporting of Linux node CPU, memory, ephemeral storage, runtime health, and resource pressure conditions.

Phase 1's `crates/rustora-adapters/src/runtime.rs` only defined a minimal 2-method trait stub (`version`, `pull_image`). We must design a complete, typed, replaceable CRI adapter abstraction (`ADR-006`) and safe Linux host telemetry collection while preserving `#![forbid(unsafe_code)]` (`ADR-016`) and cross-platform compilation for non-Linux developer workstations.

## 2. Considered Alternatives

1. **Shell out to `ctr` / `crictl` CLI binaries:** Rejected. Fragile text parsing, no typed error/timeout control, high process-spawn overhead, and violates enterprise CRI gRPC architecture (`ADR-006`).
2. **Use `containerd`-proprietary gRPC API (`containerd.services.*`):** Rejected. Locks RUSTORA to `containerd` and breaks the `ADR-006` requirement to preserve a clean CRI boundary for `CRI-O`.
3. **Standard Kubernetes CRI v1 gRPC (`runtime.v1.RuntimeService` & `runtime.v1.ImageService`) over Unix Domain Socket via `tonic` behind `ContainerRuntimeAdapter` trait (Selected):** Portable across `containerd 1.7.x / 2.0.x` and `CRI-O`, strongly typed, zero `unsafe` code, and full lifecycle control.

## 3. Decision and Rationale

### 3.1 Target Linux & Runtime Engineering Baseline (`UD-02` / `UD-03` Phase 2 Scope)
- **Tested Phase 2 Linux baseline:** Ubuntu 24.04 LTS (x86_64), Linux kernel `5.15+`, **cgroup v2** unified hierarchy (`/sys/fs/cgroup/cgroup.controllers`). RHEL 9 and Rocky Linux 9 remain approved distribution targets pending multi-distro certification runs (tracked in `PHASE2_KNOWN_LIMITATIONS.md`).
- **Tested CRI runtime baseline:** `containerd` `1.7.x` / `2.0.x` exposing CRI **v1** (`runtime.v1`) on Unix Domain Socket (default `/run/containerd/containerd.sock`) with `runc` OCI runtime.

### 3.2 `ContainerRuntimeAdapter` Trait Expansion (`crates/rustora-adapters/src/runtime.rs`)
Expand the replaceable runtime boundary (never exposing raw `tonic`/protobuf types to callers outside `rustora-adapters`) with:
- **Discovery & Health:** `version()`, `runtime_status()` (`RuntimeReady`, `NetworkReady`, runtime conditions, capability summary).
- **Image Operations:** `pull_image(&ImageSpec)`, `inspect_image(image_ref)`, `list_images()`, `image_fs_info()`.
- **Pod Sandbox Lifecycle:** `run_pod_sandbox(&PodSandboxSpec)`, `stop_pod_sandbox(sandbox_id)`, `remove_pod_sandbox(sandbox_id)`, `pod_sandbox_status(sandbox_id)`, `list_pod_sandboxes(filter)`.
- **Container Lifecycle:** `create_container(sandbox_id, &ContainerSpec)`, `start_container(container_id)`, `stop_container(container_id, grace_secs)`, `remove_container(container_id)`, `container_status(container_id)`, `list_containers(filter)`.
- **Typed Runtime Errors (`RuntimeError`):** Distinct variants (`RuntimeUnavailable`, `Timeout`, `NotFound`, `AlreadyExists`, `ImagePullFailed`, `InvalidSpec`, `PermissionDenied`, `UnsupportedPlatform`, `Internal`) mapped deterministically to `RustoraError` with retryability classification.
- **Explicit Bounds:** Per-operation timeouts (default 30s for lifecycle RPCs, 300s configurable for `pull_image`), bounded response sizes, and deterministic label tagging (`io.rustora.managed=true`, `io.rustora.node=<name>`, `io.rustora.workload.uid=<uid>`, `io.rustora.generation=<gen>`) to guarantee idempotent reconciliation and safe crash-restart recovery.

### 3.3 CRI v1 gRPC Implementation (`crates/rustora-adapters/src/cri/`)
- Vendor canonical Apache-2.0 CRI v1 proto (`api/proto/cri/v1/api.proto`) compiled via `tonic-prost-build` + `protoc-bin-vendored`.
- On `#[cfg(unix)]`, connect `tonic::transport::Endpoint` via `tower::service_fn` returning `hyper_util::rt::TokioIo::new(tokio::net::UnixStream::connect(socket_path))`.
- On `#[cfg(not(unix))]`, return `RuntimeError::UnsupportedPlatform` cleanly without stubbing fake container execution.

### 3.4 Safe Linux Host Resource Telemetry (`crates/rustora-node-agent/src/resources.rs`)
- Preserves `#![forbid(unsafe_code)]` across all RUSTORA crates:
  - **CPU capacity:** Logical CPU count (`std::thread::available_parallelism()` / `/proc/cpuinfo`) converted to `cpu_millicores` (`cores * 1000`).
  - **Memory capacity & available:** Parsed safely from `/proc/meminfo` (`MemTotal`, `MemAvailable`).
  - **Kernel & cgroup v2 verification:** Parsed from `/proc/sys/kernel/osrelease` and `/sys/fs/cgroup/cgroup.controllers`.
  - **Ephemeral filesystem capacity & pressure:** Safe `rustix::fs::statvfs` (already present in `Cargo.lock`, zero `unsafe` in RUSTORA code!) on the container runtime root / agent state directory.
  - **Allocatable calculation:** `allocatable = capacity.saturating_sub(reserved)` (enforcing `allocatable <= capacity` invariants and configurable `system_reserved` / `agent_reserved` thresholds).
  - **Resource pressure conditions:** Deterministic hysteresis evaluation of `MemoryPressure`, `DiskPressure`, and `PIDPressure` (from `/proc/sys/kernel/pid_max` & `/proc/loadavg` / active PID count).

## 4. Consequences

### Positive
- Real OCI container execution on `containerd` using industry-standard CRI v1 gRPC.
- Preserves `CRI-O` replaceability without touching worker reconciliation or control-plane code (`ADR-006`).
- Zero `unsafe` code introduced in workspace crates (`ADR-016`).

### Negative
- Full CRI integration tests require a Linux kernel with `containerd` + `runc` (run via Docker/WSL2 Linux test harness locally and natively on `ubuntu-24.04` in GitHub Actions).
- Phase 2 container networking uses host/default sandbox networking without full Cilium/Calico CNI orchestration (CNI is Phase 5 per `05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md`).

## 5. Security and Operational Implications

- Worker agent never runs containers with unrestricted privileged flags unless explicitly permitted by validated spec policy (Phase 2 defaults to non-privileged containers with read-only/bounded options).
- Image pull timeouts and bounded concurrency prevent a single slow/malicious image pull from starving heartbeats or other workloads.

## 6. Validation Evidence

- Gate 2E: Real Linux `containerd` connectivity, `Version` / `Status` capability discovery, image pull & inspect.
- Gate 2F: Real Linux `containerd` pod sandbox + container create/start/inspect/stop/restart/delete, idempotency, and post-kill recovery tests.
- Gate 2G: Unit & real Linux host resource capacity/allocatable/pressure validation tests.

---

## Review R1 — Gate 2E lifecycle scope (2026-12-28) [Append-Only]

Sections 1 to 6 above are not rewritten, and ADR-024 remains Accepted. By owner decision, ADR-038 moves the pod sandbox and container operations, and their per-operation evidence, from Gate 2F to Gate 2E. Reconciliation and restart recovery stay in Gate 2F. ADR-038 §3.3 lists each point where it differs from this ADR, including the generation label name.
