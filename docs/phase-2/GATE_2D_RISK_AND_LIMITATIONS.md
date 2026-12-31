# Gate 2D Risk and Limitations

- **Date:** 2026-12-23
- **Scope:** Phase 2 Gate 2D only

## Intentional limitations

| ID | Limitation | Disposition |
| :--- | :--- | :--- |
| G2D-LIM-01 | `Ready` and `NotReady` remain unreachable until Gate 2E/2F establish runtime readiness | Deferred. Approved `Ready` definition unchanged. |
| G2D-LIM-02 | Host capacity/allocatable collection and pressure conditions remain Gate 2G | Agent currently reports placeholder inventory `1` and `unreported` runtime strings. |
| G2D-LIM-03 | Workload list/watch/status remain HTTP 501 | Gate 2F / ADR-037 |
| G2D-LIM-04 | No Node deletion API | Revoked objects are retained as tombstones |
| G2D-LIM-05 | Gate 2D missing-StateStore path returns 503. Shared etcd process stop/start is covered by the existing Phase 3 outage regression, not a Gate 2D-only outage harness | Unique Gate 2D prefixes are used. Unrelated etcd keys are not deleted. |
| G2D-LIM-06 | Windows WP9A durable audit persist test requires `RUSTORA_TEST_DATABASE_URL` | Historical Windows limitation: local Postgres authentication differs from Ubuntu. Ubuntu remains the durable-audit evidence platform. |
| G2D-LIM-07 | Gate 2C L-03 idle TLS sockets are not killed | ADR-030 Option B unchanged |
| G2D-LIM-08 | No Kubernetes conformance claim | Unchanged |

## Residual risks

1. Stale detection latency is bounded by `heartbeat_grace_secs` plus controller resync (30s default).
2. Placeholder agent inventory must not be treated as host telemetry.
3. Re-registration after revocation requires a later Issued enrollment of the bound UID. A remaining valid serial issued before revocation cannot clear `Revoked`.
4. Compaction recovery was tested against the shared local etcd using unique key prefixes; current keys were not deleted.
5. Independent review findings are recorded in the final implementation report. The independent reviewer re-ran Windows Gate 2D tests and inspected source; Gate 2C/Phase 3/Ubuntu workspace counts were collected by the orchestrator and recorded in `GATE_2D_TEST_EVIDENCE.md`.

6. `status.heartbeatLive` can remain true after grace expiry until the leader controller writes `Unknown`.
7. Control-plane TLS remains configurable; the worker client requires HTTPS.

## Out of scope

Gate 2E CRI, Gate 2F workload execution, Gate 2G telemetry, Gate 2H multi-node reliability, and Phase 4+ were not implemented.
