# Gate 2D Worker Reconnect Design

- **Date:** 2026-12-22 (updated 2026-12-28)
- **Lock:** `G2D-PRE-09`
- **Crate:** `rustora-node-agent`
- **Modules:** `client.rs`, `heartbeat.rs`

## Scope

The worker establishes and maintains node liveness:

- mTLS HTTPS client using `build_client_tls_config`
- `PUT .../register` then periodic `POST .../heartbeat`
- identity bound to the local node name and UID
- register retry in bursts of `AgentConfig.retry_policy.max_attempts` with capped backoff; after a burst fails, the worker waits one heartbeat interval and starts another, until it succeeds or the daemon shuts down
- heartbeat retry on the configured interval after transient failure
- 401/403 stop the liveness loop
- register 400, revoked 409, and identity-conflict 409 stop the liveness loop
- register 409 reporting a concurrent update (server CAS retries exhausted) is retried
- 404 on heartbeat triggers re-registration
- revoked 409 stops the liveness loop
- if a CA bundle is configured, the daemon waits for live credentials before starting liveness
- graceful shutdown via the daemon `shutting_down` flag, checked every 50 ms during interval waits, backoff waits, and in-flight requests
- structured tracing logs

The daemon starts the loop only when a CA bundle and live credentials exist.

## Isolation

`rustora-node-agent` does not depend on `rustora-state` or `etcd-client`. The worker never receives etcd credentials.

## Deferred

Workload watch, workload reconciliation, CRI/containerd, container lifecycle, and host pressure telemetry are out of Gate 2D. Until Gate 2G, the agent reports placeholder inventory values of `1` for capacity/allocatable and `unreported` runtime strings. Those values satisfy the published numeric minimums and are not host telemetry.

Heartbeat failures other than authentication currently wait one heartbeat interval rather than a separate exponential heartbeat backoff. Registration uses the approved bounded backoff policy for each burst. Retry delays have no jitter.

When the loop stops on a permanent rejection, the daemon logs the error and keeps running without liveness until it is restarted. The mTLS client loads its certificate once at loop start; the agent has no certificate renewal path yet, so replaced credential files also need a restart.
