# RUSTORA Test Suite Architecture

This directory hosts cross-crate integration, contract, E2E, conformance, and chaos test suites owned by the **QA and Test Engineer** (`docs/agents/07-qa-and-test-engineer.md`).

## Required Test Layers (`03-TECHNICAL-SPECIFICATIONS.md` §12)

| Layer | Location | Target Phase | Dependencies |
|---|---|---|---|
| Unit tests | Co-located `#[cfg(test)]` in each crate and `dashboard/src/**/*.test.ts*` | Phase 1+ | None (isolated) |
| API & Contract tests | `tests/tests/foundation_contracts.rs` | Phase 1+ | In-process REST & gRPC routers |
| Authoritative State integration | `tests/tests/etcd_*.rs` (upcoming Phase 1) | Phase 1+ | Real `etcd` via `deploy/local/docker-compose.yml` |
| Management DB integration | `tests/tests/postgres_*.rs` (upcoming Phase 1/9) | Phase 1+ | Real `PostgreSQL` via `deploy/local/docker-compose.yml` |
| Runtime / CNI / CSI integration | Linux test runners (Phases 2, 5, 6) | Phase 2/5/6 | `containerd`, `Cilium`/`Calico`, `Longhorn`/CSI |
| Multi-node E2E & Chaos | Dedicated cluster test harness | Phase 7/14 | Multi-node Linux testbeds |
| Kubernetes Conformance | Versioned conformance suite | Phase 13 | Frozen upstream Kubernetes release (`UD-01`) |

## Rules

1. Never use in-memory mocks in production code paths to simulate `etcd`, `PostgreSQL`, CRI, CNI, or CSI.
2. Integration tests requiring external services MUST be gated behind explicit feature flags or environment variables (e.g., `RUSTORA_TEST_ETCD_ENDPOINTS`) so unit + contract tests remain fast while CI integration jobs run real backing services.
3. A green unit-test suite alone NEVER authorizes a production-readiness or Kubernetes-compatibility claim.
