# RUSTORA — Phase 2 Acceptance Matrix

- **Last Updated:** 2026-12-23 (Gate 2E implementation in validation)
- **Overall Phase 2 Status:** `IN_PROGRESS` (Gate 2D accepted with limitations; Gate 2E under acceptance; Gates 2F–2H not started)

| Gate | Description | Required Evidence | Status | Verification Summary |
| :--- | :--- | :--- | :---: | :--- |
| **Gate 2A** | Architecture, ADRs (`ADR-022`..`024`), OpenAPI/Protobuf contracts, and Phase 2 docs | All 3 ADRs, `node.proto`, additive `platform.openapi.yaml`, 8 `docs/phase-2/` docs, Phase 1 56/56 regression green | **APPROVED** | ADRs, contracts, and Phase 2 documentation authored and approved; zero code regressions. |
| **Gate 2B** | Worker daemon foundation (`rustora-node-agent` + `rustora-agent`) | Config validation, local checkpoint recovery, loopback diagnostics, `SIGINT`/`SIGTERM` shutdown, zero `etcd`/PG deps, independent audit + native Linux validation | **ACCEPTED WITH LIMITATIONS (LINUX VALIDATED)** | Independent audit + 2nd-pass remediation complete (0 CRITICAL, 8 HIGH fixed & verified); **75/75** Windows + real `etcd v3.5.17` tests passed; native **Ubuntu 24.04.1 LTS Linux** validation passed (`fmt`, `clippy -D warnings`, **18/18** `rustora-node-agent` tests including `0700`/`0600`, symlink rejection & parent-dir `fsync`, plus live Linux `SIGTERM` exit `0` in `6 ms`); Ubuntu 24.04 CI job added (`GATE_2B_LINUX_VALIDATION_REPORT.md`). Non-blocking boundaries: Windows NTFS DACL dev-only (`P2-LIM-08`), wrap `LocalStateStore::update()` in `spawn_blocking` in future async loops. |
| **Gate 2C** | Secure node enrollment, Cluster CA, mTLS identity, renewal & revocation | Manual + auto-approve enrollment, replay blocked, expired/revoked/impersonated certs rejected, audit events | **ARCHITECTURE PREPARED (NOT STARTED)** | Design deliverables authored (`GATE_2C_ARCHITECTURE.md`, `GATE_2C_SECURITY_DESIGN.md`, `GATE_2C_ENROLLMENT_PROTOCOL.md`, `GATE_2C_CERTIFICATE_LIFECYCLE.md`, `GATE_2C_ACCEPTANCE_MATRIX.md`); awaiting review before code implementation. |
| **Gate 2D** | Node registration, heartbeats & leader-elected `NodeHealthController` | Idempotent register, Pending/Unknown/Revoked health, watch compaction recovery, leader failover | **ACCEPTED WITH LIMITATIONS** | See `GATE_2D_FINAL_IMPLEMENTATION_REPORT.md`. `Ready`/`NotReady` remain deferred to Gate 2E/2F. |
| **Gate 2E** | CRI v1 adapter & real `containerd` connectivity/discovery | Real Linux `containerd` `Version`/`Status`, image pull & inspect, timeouts, typed errors | **IN VALIDATION** | Isolated `containerd v1.7.24` CRI v1 evidence recorded in `GATE_2E_TEST_EVIDENCE.md`. Final verdict pending workspace regression and independent review. |
| **Gate 2F** | Real container lifecycle & crash-restart recovery | Real Linux `containerd` create/start/stop/restart/delete/inspect, idempotency, zero duplicates/orphans after restart | **NOT STARTED** | Pending Gate 2E |
| **Gate 2G** | Linux host resource & pressure reporting | CPU/memory/ephemeral storage capacity & allocatable invariants, cgroup v2, pressure conditions, server validation | **NOT STARTED** | Pending Gate 2D |
| **Gate 2H** | Multi-node Linux reliability, fault injection, security & CI | 2+ Linux workers fault-injection suite, all security negative tests, full regression, real Linux CI job | **NOT STARTED** | Pending Gates 2F & 2G |

## Scope note 2026-12-28 (Gates 2E and 2F)

By owner decision, ADR-038 changes the required evidence. The rows above are kept as written.

- **Gate 2E** also requires real `containerd` evidence for sandbox run/stop/remove/status/list and container create/start/stop/remove/status/list, plus the security, ownership and failure tests in `GATE_2E_ARCHITECTURE_DECISION_LOCK.md`, Addendum 2026-12-28. None of this evidence exists yet. The status stays **IN VALIDATION**.
- **Gate 2F** keeps the evidence for the workload path: assignment execution, restart, idempotency, and zero duplicates or orphans after a restart. The status stays **NOT STARTED**.
- cgroup v2, AppArmor and pod networking cannot be proven on the current test host.

## Gate 2E update 2026-12-29

Sandbox (WP4) and container (WP5) lifecycle operations now have real `containerd` evidence: 22/22 tests passed on 1.7.24 and on 2.0.15. See `GATE_2E_ACCEPTANCE_MATRIX.md` and `GATE_2E_WP5_CONTAINER_LIFECYCLE_TEST_REPORT.md`. WP9 to WP12 are still open, so the Gate 2E status stays **IN VALIDATION**.
