# ADR-033 — `rustora-controller` Crate Boundary

- **Status:** **Accepted** (user approval 2026-12-22). Historical Proposed text remains. WP-P3-05 is not authorized by this acceptance.
- **Date:** 2026-12-22
- **Owner:** Principal Architect & Control Plane Engineer
- **Traces to:** ADR-013, ADR-018, ADR-022, ADR-031
- **Review Date:** Before WP-P3-05

---

## 1. Context

ADR-013 allows a future `rustora-controller` crate only via ADR. ADR-018 keeps Event Engine and leader election out of `rustora-api`. ADR-022 forbids the worker agent from depending on `rustora-state`. No controller crate exists at `59ae98a`.

## 2. Problem

Putting reconcile loops in `rustora-api` or `apps/rustora-control-plane/src/main.rs` would mix transport, persistence, and controller logic and make leader-only recovery hard to test.

## 3. Decision (Proposed)

1. Create library crate `crates/rustora-controller` only after this ADR is approved and WP-P3-05 is authorized.
2. Allowed dependencies: `rustora-core`, `rustora-observability`, `rustora-state`, optional `rustora-events` for advisory wake-up only.
3. Forbidden: `rustora-api`, `rustora-adapters`, CRI/CNI/CSI, PostgreSQL, direct `etcd-client`.
4. Host the controller manager **in-process** in `apps/rustora-control-plane`. A separate controller-manager binary is deferred (UD-11 OPEN).
5. `rustora-node-agent` / `apps/rustora-agent` MUST NEVER depend on `rustora-controller` or `rustora-state`.
6. Controllers persist only through `StateStore` / `Keyspace`. They are not HTTP clients of the public API in Phase 3.

## 4. Alternatives considered

1. Controllers inside `rustora-api`. Rejected: ADR-018.
2. Controllers only in `main.rs`. Rejected: untestable composition.
3. Separate process in Phase 3. Deferred: packaging UD-11 open; current CP already elects one leader.
4. One crate per controller. Rejected: ADR-013 anti-fragmentation.

## 5. Consequences

- Workspace membership and `Cargo.toml` change only in WP-P3-05, not in WP-P3-00.
- Control-plane binary gains a library dependency after approval.

## 6. Security considerations

In-process controllers bypass HTTP RBAC (trust boundary 8). Compensating controls: named controller identity in audit, leader fencing, CAS, code review, tests. Workers remain etcd-free.

## 7. Reliability considerations

Manager start/stop follows process leadership. Failover restarts informers from etcd.

## 8. Compatibility considerations

No public API change from the crate itself. Typed APIs remain in `rustora-api`.

## 9. Dependencies

ADR-013, ADR-018, ADR-031, ADR-034.

## 10. Acceptance criteria

1. After implementation WP: `cargo tree -p rustora-controller` shows no `rustora-api` / adapters / sqlx.
2. `cargo tree -p rustora-agent` still shows no `rustora-state` / `rustora-controller`.
3. This ADR remains Proposed until explicit approval.

## 11. Supersession / amendment history

Proposed expansion of ADR-013 future-crate rule. ADR-013 historical text is not rewritten; an append-only review is attached to ADR-013.

- Phase 3 architecture approval (2026-12-22): user Accepted ADR-033. WP-P3-05 remains unauthorized.
- WP-P3-05 implementation (2026-12-22): `crates/rustora-controller` exists under this boundary. Historical Proposed text is retained. ReplicaSet business logic remains WP-P3-06.
