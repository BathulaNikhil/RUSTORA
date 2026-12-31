# Gate 2D — Node Registration and Heartbeat Report

- **Date:** 2026-12-22
- **Track:** Phase 2 close-out. This is not a Phase 3 work package.
- **Verdict:** **`GATE_2D_NOT_COMPLETE`**
- **Source status:** worker register/heartbeat/workload handlers remain HTTP 501 after mTLS authz.

## Approved criteria

From `PHASE2_IMPLEMENTATION_PLAN.md` and `PHASE2_ACCEPTANCE_MATRIX.md`:

- register + heartbeat + list/get nodes
- leader-elected NodeHealthController
- Ready/NotReady/Unknown transitions
- watch compaction recovery
- leader failover
- real-etcd integration tests

## Current source

- `crates/rustora-api/src/worker_routes.rs` returns HTTP 501 with Gate 2D deferral after authn/authz.
- Catalog `Node` remains `enabled: false`.
- No `NodeHealthController` exists.
- DaemonSet tests used isolated fixture Node records, not registered workers.

## Evidence

No Gate 2D real mTLS registration/heartbeat suite was executed because the handlers are unimplemented. Gate 2C.5/2C.6 security suites remained green and continue to prove the auth boundary in front of the 501 handlers.

## Known limitations

Phase 3 DaemonSet eligibility uses fixture inventory until this gate ships. Live node registration is not claimed.

## Final verdict

**`GATE_2D_NOT_COMPLETE`**
