# RUSTORA Architecture Decision Records (ADR) Registry

All architecture decisions in RUSTORA are traceable and immutable once superseded.
Baseline Phase 0 decisions (`ADR-001` through `ADR-012`) live in `docs/architecture/06-ARCHITECTURE-DECISIONS.md` and are preserved untouched. Subsequent detailed ADRs are stored individually in this directory (`docs/architecture/adrs/`).

## ADR Index

| ID | Title | Status | Source |
|---|---|---|---|
| ADR-001 | Product direction | Accepted | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-002 | Primary implementation language (Rust) | Accepted | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-003 | Kubernetes compatibility | Approved direction; exact release target pending | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-004 | Universal deployment | Accepted | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-005 | Hybrid architecture | Accepted | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-006 | Container runtime (CRI / containerd) | Accepted direction | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-007 | Cluster state (etcd authoritative) | Accepted direction | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-008 | Enterprise metadata (PostgreSQL projections) | Proposed (reconciliation tracked in C-01) | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-009 | Networking and storage (CNI / CSI) | Accepted direction | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-010 | Frontend (React + TypeScript + MUI) | Proposed (reconciliation tracked in C-01 / ADR-017) | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-011 | Observability (Prometheus + OpenTelemetry) | Accepted direction | `../06-ARCHITECTURE-DECISIONS.md` |
| ADR-012 | AI operations (advisory, policy-gated) | Proposed | `../06-ARCHITECTURE-DECISIONS.md` |
| [ADR-013](ADR-013-rust-workspace-and-crate-boundaries.md) | Rust workspace and crate boundaries | Accepted (Foundation) | `ADR-013-rust-workspace-and-crate-boundaries.md` |
| [ADR-014](ADR-014-api-and-protocol-contract-conventions.md) | REST and gRPC API contract conventions | Accepted (Foundation) | `ADR-014-api-and-protocol-contract-conventions.md` |
| [ADR-015](ADR-015-shared-error-config-and-observability-conventions.md) | Shared error, configuration, and observability conventions | Accepted (Foundation) | `ADR-015-shared-error-config-and-observability-conventions.md` |
| [ADR-016](ADR-016-security-engineering-and-unsafe-rust-policy.md) | Security engineering and unsafe Rust policy | Accepted (Foundation) | `ADR-016-security-engineering-and-unsafe-rust-policy.md` |
| [ADR-017](ADR-017-frontend-foundation-react-ts-mui.md) | Frontend foundation (React + TypeScript + Material UI) | Accepted (Foundation) | `ADR-017-frontend-foundation-react-ts-mui.md` |
| [ADR-018](ADR-018-phase1-control-plane-boundaries.md) | Phase 1 control-plane crate & module boundaries | Accepted (Phase 1) | `ADR-018-phase1-control-plane-boundaries.md` |
| [ADR-019](ADR-019-etcd-persistence-and-leader-election.md) | Authoritative etcd v3 persistence, concurrency, watch & leader election | Accepted (Phase 1) | `ADR-019-etcd-persistence-and-leader-election.md` |
| [ADR-020](ADR-020-security-oidc-rbac-mtls-audit.md) | Phase 1 security enforcement (OIDC JWT, RBAC, TLS/mTLS & audit) | Accepted (Phase 1) | `ADR-020-security-oidc-rbac-mtls-audit.md` |
| [ADR-021](ADR-021-event-engine-delivery-semantics.md) | Phase 1 event engine delivery semantics, ordering & retry policy | Accepted (Phase 1) | `ADR-021-event-engine-delivery-semantics.md` |
| [ADR-022](ADR-022-phase2-worker-agent-architecture-and-boundaries.md) | Phase 2 worker agent architecture & crate boundaries | Accepted (Phase 2 — Gate 2A) | `ADR-022-phase2-worker-agent-architecture-and-boundaries.md` |
| [ADR-023](ADR-023-secure-node-enrollment-mtls-identity-and-revocation.md) | Secure node enrollment, Cluster CA, mTLS identity & credential revocation | Accepted (Phase 2 — Gate 2A) | `ADR-023-secure-node-enrollment-mtls-identity-and-revocation.md` |
| [ADR-024](ADR-024-cri-containerd-integration-and-linux-host-telemetry.md) | CRI (`containerd`) runtime integration & Linux host telemetry | Accepted (Phase 2 — Gate 2A) | `ADR-024-cri-containerd-integration-and-linux-host-telemetry.md` |
| [ADR-025](ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md) | Gate 2C.5 worker mTLS authentication & authorization decision lock | Accepted (Phase 2 — Gate 2C.5 WP0) | `ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md` |
| [ADR-026](ADR-026-gate-2c6-certificate-lifecycle-decision-lock.md) | Gate 2C.6 certificate lifecycle decision lock (renew/rotate/revoke/cache) | **Proposed** (Phase 2 — Gate 2C.6 WP 2C.6.1) | `ADR-026-gate-2c6-certificate-lifecycle-decision-lock.md` |
| [ADR-027](ADR-027-rotation-confirmation-timer-only.md) | Gate 2C.6.3 rotation confirmation: timer-only grace end (`UD-2C6-04`) | **Accepted with Conditions** (Phase 2 — WP 2C.6.9-B) | `ADR-027-rotation-confirmation-timer-only.md` |
| [ADR-028](ADR-028-certificate-revocation-schema-and-authorization.md) | Gate 2C.6.4 revocation schema, RBAC, emergency, API lock | **Accepted with Conditions** (Phase 2 — WP 2C.6.4 implemented: `WP_2C_6_4_ACCEPTED_WITH_LIMITATIONS`) | `ADR-028-certificate-revocation-schema-and-authorization.md` |
| [ADR-029](ADR-029-durable-security-audit-postgresql.md) | Durable security audit persistence (PostgreSQL; closes `UD-2C6-05`) | **Accepted with Conditions** (Phase 2 — WP 2C.6.9-A) | `ADR-029-durable-security-audit-postgresql.md` |
| [ADR-030](ADR-030-revoked-session-connection-termination.md) | Revoked session connection termination policy (L-03) | **Accepted with Conditions** (Phase 2 — WP 2C.6.10-A; Option B) | `ADR-030-revoked-session-connection-termination.md` |

## ADR Policy

Per `docs/architecture/06-ARCHITECTURE-DECISIONS.md`, every new ADR must include:
1. Context and problem
2. Considered alternatives
3. Decision and rationale
4. Positive and negative consequences
5. Security and operational implications
6. Validation evidence
7. Status and review date

The **Principal Architect** owns ADR numbering, cross-domain review, and conflict resolution.
