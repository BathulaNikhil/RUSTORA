# Gate 2D Node Health State Machine

- **Date:** 2026-12-22
- **Lock:** `G2D-PRE-01`, `G2D-PRE-06`, `G2D-PRE-07`
- **Approved `Ready` definition (unchanged):** fresh heartbeat **and** `RuntimeReady == True` **and** `Ready == True`

Gate 2D does not invent runtime readiness or host pressure. It therefore never writes `Ready` or `NotReady`.

## Phases in Gate 2D

| Phase | Meaning |
| :--- | :--- |
| `Pending` | Registered and heartbeat fresh. Runtime/readiness is not established. |
| `Ready` | Approved meaning preserved. Unreachable in Gate 2D. |
| `NotReady` | Approved meaning preserved. Unreachable in Gate 2D. Missed heartbeats do not enter `NotReady`. |
| `Unknown` | Heartbeat stale or stored timestamp missing/invalid. Written only by the leader `NodeHealthController`. |
| `Revoked` | Sticky tombstone. Heartbeat, same-serial register, and health evaluation cannot clear it. |

Separate liveness observation: `status.heartbeatLive` is server-computed. It is true only when the heartbeat is fresh and the phase is not `Revoked`. It is not `Ready`.

## Transitions

```text
(no object) --register--> Pending
Pending --stale grace--> Unknown
Unknown --valid heartbeat or reconnect--> Pending
Pending|Unknown --admin revoke--> Revoked
Revoked --same serial heartbeat/register--> rejected
Revoked --later Issued re-enrollment + register of bound UID--> Pending
```

## Timing

- Authoritative clock: control-plane wall clock.
- Freshness uses server receive time written to `status.lastHeartbeatTime`.
- Worker timestamps are not accepted.
- Defaults: interval `10s`, grace `40s`, grace `>= 3 * interval`, interval `1..=300`.
- Config: `--heartbeat-interval-secs` / `RUSTORA_HEARTBEAT_INTERVAL_SECS` and `--heartbeat-grace-secs` / `RUSTORA_HEARTBEAT_GRACE_SECS`.
- Evaluation is watch-driven plus the controller manager 30s resync. Stale detection does not wait for an HTTP request.
- Restart retains the last stored phase until the leader lists and evaluates.

## Concurrency

- REST registration and heartbeat may run on followers and use CAS.
- `NodeHealthController` is leader-elected and writes through `FencedStore`.
- The controller rereads before writing `Unknown`. A newer heartbeat wins on CAS.
- Revoked status is not overwritten by heartbeat or health evaluation.
