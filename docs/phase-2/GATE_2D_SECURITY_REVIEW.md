# Gate 2D Security Review

- **Date:** 2026-12-23
- **Scope:** Phase 2 Gate 2D node registration, heartbeat, NodeHealth, operator Node reads, and worker mTLS client
- **Reviewer:** Independent security specialist (did not implement the Gate 2D handlers)
- **Lock:** `GATE_2D_ARCHITECTURE_DECISION_LOCK.md`

## Verdict

No cross-node, unauthenticated, or worker-to-operator identity-boundary bypass was found.

One medium revocation-stickiness finding was identified and then closed before acceptance:

- A `Revoked` Node previously returned to `Pending` when any still-valid serial differed from the stored serial.
- Recovery now requires a later Issued enrollment of the bound UID whose current serial was issued after `status.revokedAt`.
- Remaining valid serials, including grace serials issued before revocation, cannot clear `Revoked`.

## Findings

| ID | Severity | Status | Finding |
| :--- | :--- | :--- | :--- |
| G2D-SEC-01 | Medium | Closed | Revoked recovery previously accepted any serial different from the stored serial. Recovery now requires a later Issued enrollment and `issued_at_unix > revoked_at`. |
| G2D-SEC-02 | Low | Closed | Missing stored serial previously allowed any authenticated serial to clear `Revoked`. Missing or outstanding serials now fail closed with 409. |

## Controls that held

| Area | Result |
| :--- | :--- |
| Identity impersonation | Path name must match the mTLS certificate. Body `nodeUid` must match the session UID. A stored UID mismatch is 409 and does not replace the object. |
| Certificate binding | Worker routes use the peer certificate, Issued directory, and enrollment eligibility. |
| UID mismatch | Same name and different UID cannot take over a Node, including after revoke. |
| Protected fields | Register/heartbeat cannot set phase, timestamps, `heartbeatLive`, `unschedulable`, or identity. Conditions are stored as observations only. |
| Operator RBAC | `GET /api/v1alpha1/nodes` and `/{name}` require OIDC and `nodes.rustora.io/nodes`. Worker principals are denied. |
| Worker list/get | Operator Node routes are off the mTLS nest. |
| CAS / fencing | Register/heartbeat use bounded `MustNotExist` / `ExpectedVersion`. `NodeHealthController` writes through the leader fence. |
| Worker etcd isolation | `rustora-node-agent` has no `etcd-client` or `rustora-state` dependency. |
| Generic Node CRUD | Catalog Node is Get/List only. Generic `/resources/nodes` remains rejected. |

## Evidence

- `tests/tests/gate2d_node_registration.rs`: anonymous 401, cross-node 403, UID mismatch 403, heartbeat UID mismatch 403, unknown heartbeat 404, UID conflict 409, revoked heartbeat/register 409, admin HTTP revoke tombstone, later-enrollment recovery, operator OIDC, worker operator-get 401, worker crate isolation.
- Windows and Ubuntu Gate 2D suites: 10/10 passed.
- Gate 2C.5 and Gate 2C.6 suites passed on both platforms after the Node revoke side effect. Windows Gate 2C.6 was 39 passed with persist skipped. Ubuntu Gate 2C.6 was 40 passed.


## Residual notes

- Worker-supplied labels are accepted on register, as the lock allows. They can affect later DaemonSet selectors. That is scheduling trust, not identity impersonation.
- Control-plane `--tls-enabled` remains configurable and is not forced by Gate 2D. Worker client requires HTTPS.
- No Kubernetes conformance or production-readiness claim is made.
