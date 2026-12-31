# Gate 2D Node Management Implementation Report

- **Date:** 2026-12-28
- **Verdict:** `GATE_2D_ACCEPTED_WITH_LIMITATIONS`
- **Companions:** `GATE_2D_NODE_MANAGEMENT_ACCEPTANCE_MATRIX.md`, `GATE_2D_NODE_MANAGEMENT_TEST_REPORT.md`

## 1. Baseline

Branch `main`, HEAD `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`, unchanged throughout. The working tree was already dirty with uncommitted Phase 3, Gate 2D and Gate 2E work, and was preserved. Nothing was staged, committed, pushed, reset, cleaned or stashed. Gate 2D itself exists only in this uncommitted tree.

## 2. Architecture and decisions used

`GATE_2D_ARCHITECTURE_DECISION_LOCK.md` (PRE-01 to PRE-09) was authoritative. The audit covered the Node domain, persistence, worker and operator routes, health controller, worker agent, security, control-plane wiring and OpenAPI. No new architecture decision was recorded.

## 3. Existing implementation reused

Most of Gate 2D already existed and was verified against the lock without change: Node domain and persistence, registration and heartbeat handlers, `NodeHealthController`, operator get, admin revocation tombstone, OpenAPI, and control-plane wiring.

## 4. Work packages

| WP | Result |
| :--- | :--- |
| WP1 audit | All PRE-01 to PRE-09 surfaces present |
| WP2 domain and persistence | Verified, no change |
| WP3 registration | Verified, no change |
| WP4 heartbeat | Verified, no change |
| WP5 NodeHealthController | Verified, no change |
| WP6 operator APIs | List pagination validation fixed |
| WP7 worker client | First pass reported complete; later source checks found the defects in section 5 items 2 to 5, which were fixed |
| WP8 security review | No critical, high or medium findings; predates the WP7 fixes, which the independent review in section 10 covered |
| WP9 tests and acceptance | Tests added, both platforms validated, reports written |

WP1 to WP8 ran as sequential subagents. The WP7 fixes and WP9 were done by the orchestrator.

## 5. Changes made in this pass

1. **Operator list validation.** `GET /api/v1alpha1/nodes` now uses the same validator as the typed catalog lists. An empty `continueToken`, or one over 1024 bytes, returns 400. Validation runs after authentication and authorization, except query-string type errors such as `limit=abc`, which the framework rejects first.
2. **Registration no longer gives up permanently.** Previously, 4 failed attempts over about 350 ms of backoff ended worker liveness until the process restarted. The worker now waits one heartbeat interval after a failed burst and tries again until it succeeds or shuts down.
3. **Shutdown is prompt.** Interval waits, backoff waits and in-flight requests now stop within about 50 ms of the shutdown flag. Previously shutdown could wait a full heartbeat interval, up to 300 s.
4. **Transient 409 is retried.** A register 409 reporting a concurrent update is now retryable. Identity-conflict and revoked 409s still stop the loop.
5. **Liveness failures are logged immediately.** A rejected registration or a client setup failure was previously logged only at daemon shutdown. PRE-09 requires "stop and log". This fix was checked by source inspection; no test asserts log output.

One related behavior change: a register 400 now stops the loop at once, because resending the same payload normally cannot succeed. The exception is a corrupt stored Node, which also returns 400.

The lock requires "reconnect with bounded backoff". Each delay is bounded; the total number of attempts is not. This reading should be confirmed by the reviewer.

## 6. API contracts

| Operation | Auth | Success | Errors |
| :--- | :--- | :--- | :--- |
| `PUT /api/v1alpha1/nodes/{name}/register` | Worker mTLS | 201 create, 200 reconnect | 400, 401, 403, 409, 503 |
| `POST /api/v1alpha1/nodes/{name}/heartbeat` | Worker mTLS | 200 | 400, 401, 403, 404, 409, 503 |
| `GET /api/v1alpha1/nodes` | OIDC + RBAC | 200 | 400, 401, 403, 503 |
| `GET /api/v1alpha1/nodes/{name}` | OIDC + RBAC | 200 | 400, 401, 403, 404, 503 |

A body UID that differs from the certificate returns 403. A UID that differs from the stored Node returns 409. Refer to `platform.openapi.yaml` for the published contract.

## 7. Persistence, CAS and fencing

One Node object at `/rustora/v1/nodes.rustora.io/nodes/cluster/{name}` through `StateStore`. Creates require absence, updates require the expected version, with 8 attempts in total before 409. Health controller writes are leader-only and fenced. There is no Node delete API.

## 8. NodeHealth transitions

| From | Event | To |
| :--- | :--- | :--- |
| none | First registration | `Pending` |
| `Pending` | Heartbeat older than grace, or missing | `Unknown` |
| `Unknown` | Valid heartbeat or reconnect | `Pending` |
| any | Admin revocation | `Revoked` |
| `Revoked` | Registration under a later Issued enrollment | `Pending` |

Defaults are a 10 s interval and 40 s grace, evaluated by watch plus a 30 s resync. `Ready` and `NotReady` are unreachable in Gate 2D.

## 9. Worker reconnect behavior

| Condition | Worker action |
| :--- | :--- |
| Control plane unavailable or 5xx | Retry |
| Register 409, concurrent update | Retry |
| Heartbeat 404 | Register again |
| Heartbeat 400 or identity-conflict 409 | Log and retry each interval |
| 401, 403, revoked 409, register identity-conflict 409, register 400 | Stop the liveness loop and log |
| Shutdown | Stop promptly |

## 10. Security

The WP8 review found no identity-boundary bypass. An independent read-only acceptance review then covered the final registration retry, client and list changes. It found no critical or high issues and recommended this verdict. Its finding about delayed logging was fixed afterwards (section 5 item 5). Open findings from both reviews, by source inspection:

- Admin revoke skips the Node tombstone if `ApiState` has no StateStore. Production always attaches one.
- Operator get validates the node name before authentication, so a malformed name returns 400 instead of 401.
- An etcd credential fault on the Node read or write path can reach the worker as 401 or 403 and stop its liveness loop.
- If a register request is cancelled after the etcd write, its `register_created` audit event may be missing. The earlier authorization audit is still written.

The worker has no etcd or PostgreSQL dependency. The WP7 fixes add no logging of keys, certificates or response bodies.

## 11. Changed files

Source and tests:

- `crates/rustora-api/src/node_routes.rs`
- `crates/rustora-node-agent/src/client.rs`
- `crates/rustora-node-agent/src/daemon.rs`
- `crates/rustora-node-agent/src/heartbeat.rs`
- `tests/tests/gate2d_node_registration.rs`
- `tests/tests/gate2d_worker_reconnect.rs` (new)

Documentation:

- `docs/phase-2/GATE_2D_WORKER_RECONNECT_DESIGN.md`
- `docs/phase-2/GATE_2D_NODE_MANAGEMENT_IMPLEMENTATION_REPORT.md` (new)
- `docs/phase-2/GATE_2D_NODE_MANAGEMENT_TEST_REPORT.md` (new)
- `docs/phase-2/GATE_2D_NODE_MANAGEMENT_ACCEPTANCE_MATRIX.md` (new)

The six source and test files were also copied to the Ubuntu validation worktree. Earlier Gate 2D reports were left unchanged.

## 12. Validation

Formatting, workspace clippy with all features, the workspace test build, `cargo deny`, and all etcd-free tests in scope passed on Windows and Ubuntu 24.04.1. Commands, counts, and tests not executed are in the test report.

## 13. Limitations, risks and deferred work

- No live-etcd test was run on 2026-12-28. The updated worker client is tested only against a scripted server.
- Heartbeat timestamps have no clock-skew tolerance, as the lock specifies. If one control-plane replica's clock runs a second or more ahead of the leader's, a healthy node can briefly become `Unknown`, which also removes DaemonSet eligibility. Replicas need synchronized clocks.
- After a permanent rejection the daemon keeps running without liveness until restarted.
- The worker reads its certificate once, and the agent has no renewal path. Replaced credentials need a restart.
- Retry delays have no jitter, so many workers could reconnect together after an outage.
- Worker capacity and runtime fields are placeholders until Gate 2G.
- Stale detection can lag by the grace period plus the 30 s resync.
- Items in `GATE_2D_RISK_AND_LIMITATIONS.md` still apply.
- Gate 2E runtime, Gate 2F workloads, Gate 2G telemetry and Gate 2H reliability are deferred.

## 14. Preservation

No Phase 3 or Gate 2C.6 source changed in this pass, and no Gate 2E to 2H work was started or extended. Existing Gate 2E files remain as they were.
