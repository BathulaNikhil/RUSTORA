# RUSTORA — Phase 2 Known Limitations & Architectural Boundaries

- **Last Updated:** 2026-12-22 (Gate 2C.6 final acceptance review; L-05 closed)
- **Owner:** Principal Architect

This document honestly tracks intentional Phase 2 boundaries and unresolved cross-phase limitations so neither operators nor reviewers misinterpret Phase 2 deliverables as full production certification or Kubernetes conformance.

| ID | Category | Limitation / Boundary | Target Phase / Mitigation |
| :--- | :--- | :--- | :--- |
| **P2-LIM-11** | Cert lifecycle (Gate 2C.6) | Gate **`GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`**. **Closed:** L-01 (`ADR-029`); L-02 ADR-027 Accepted with Conditions; L-04 WP9C; **L-05** Windows MSVC + Ubuntu 24.04.1 four workspace gates EXIT 0 (Windows 164/0/71; Ubuntu 168/0/71). **L-03:** **RISK-ACCEPTED** (**ADR-030 Option B**; keep-alive same-socket 401; TCP kill not implemented). L-06–L-08 unchanged. See `GATE_2C_6_FINAL_ACCEPTANCE_REVIEW.md`. | Self-revoke ADR; CONN-08 if long streams |
| **P2-LIM-01** | Transport | Worker-to-control-plane communication uses HTTPS + mTLS (`rustls`), while `--grpc-bind` remains strictly loopback-only (`127.0.0.1` / `::1`). | Phase 3+ Tonic `tls-ring` mTLS listener + independent audit. |
| **P2-LIM-02** | Networking | Phase 2 executes real `containerd` pod sandboxes and containers using default/host sandbox networking without full Cilium/Calico CNI plugin orchestration, Service VIPs, or NetworkPolicy. | Phase 5 (CNI Networking). |
| **P2-LIM-03** | Storage | Phase 2 does not implement CSI volume provisioning/attach/mount (Longhorn or generic CSI) or persistent volume fencing. | Phase 6 (CSI Storage). |
| **P2-LIM-04** | Scheduling & Workloads | Phase 2 executes explicit node-assigned workloads (`NodeWorkload`) to verify worker runtime lifecycle; automated placement/scoring (Scheduler) and ReplicaSet/Deployment/StatefulSet controllers are out of scope. | Phase 3 (Workload Controllers) & Phase 4 (Scheduler). |
| **P2-LIM-05** | Linux Distribution Matrix (`UD-02`) | Phase 2 real Linux integration testing targets Ubuntu 24.04 LTS (`x86_64`, kernel `5.15+`, cgroup v2, `containerd 1.7.x/2.0.x`). RHEL 9, Rocky Linux 9, and `aarch64` remain uncertified until multi-distro test matrices pass. | Multi-distro certification pipeline prior to Phase 14 release. |
| **P2-LIM-06** | Runtime Matrix (`UD-03`) | `ContainerRuntimeAdapter` preserves the CRI v1 boundary for `CRI-O`, but only `containerd` is tested in Phase 2. | `CRI-O` certification run in runtime matrix expansion. |
| **P2-LIM-07** | External PKI / KMS (`UD-08`) | Built-in `LocalClusterCa` (`rcgen`) signs worker certificates in Phase 2; external Vault PKI / SPIFFE-SPIRE / HSM-backed CA integration is deferred behind the `NodeCertificateAuthority` trait. | Phase 8 (Security & Governance Hardening). |
| **P2-LIM-08** | Non-Linux Hosts | Windows/macOS hosts compile the workspace and pass unit/control-plane/`etcd` tests, but `rustora-agent` container execution requires Linux (`#[cfg(target_os = "linux")]`) and returns `RuntimeError::UnsupportedPlatform` on non-Linux hosts. Furthermore, POSIX `0700`/`0600` filesystem mode bits, parent-directory `fsync` after `rename`, and POSIX `SIGTERM` handling apply only on Unix/Linux; on Windows dev/test hosts, local state files inherit the parent directory NTFS DACL and shutdown handles `Ctrl+C` (`SIGINT`) only. | By design (`02-SYSTEM-ARCHITECTURE.md` §10: Linux is the initial worker-host target). |
| **P2-LIM-09** | Operational Endpoints | `/metrics`, `/healthz`, `/readyz` remain unauthenticated on the control-plane primary listener (and loopback-only on `rustora-agent`); deployment network-policy isolation is required until a dedicated internal admin port is added. | Phase 3 / Phase 10 operational hardening. |
| **P2-LIM-10** | Governance (`UD-10`) | Final repository license selection remains open in `docs/phase-0-closure-checklist.md`. | Stakeholder sign-off before external release. |
