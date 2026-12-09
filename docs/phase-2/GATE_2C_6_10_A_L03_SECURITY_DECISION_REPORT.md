# RUSTORA — Gate 2C.6.10-A L-03 Security Decision Report

- **Date:** 2026-12-08
- **ADR:** ADR-030 **Accepted with Conditions** — **Option B**
- **Verdict:** **`WP_2C_6_10_A_ACCEPTED_WITH_LIMITATIONS`**
- **L-03 disposition:** **RISK-ACCEPTED** (request-level enforcement; TCP kill not implemented)

---

## 1. Current behavior (inspected)

1. Node establishes mTLS; peer leaf captured once per TLS connection (`server.rs`).
2. Admin revoke writes create-only etcd key; cache watches / point-get.
3. Existing keep-alive socket is **not** aborted.
4. Next protected worker HTTP request → middleware → `authenticate` → `RevocationLookup::status` → **401** if Revoked.
5. In-flight request may finish; idle socket grants no capability.
6. Reconnect with revoked leaf denied on subsequent authn.
7. gRPC is loopback OIDC — outside worker cert revoke path.
8. No connection registry / kill switch exists.

## 2. Decision

**Option B — request-level revocation enforcement is sufficient** for Phase 2.

Rationale: matches ADR-028 §2.5; fail-closed per request; avoids unbounded transport redesign; residual risk of idle open sockets is accepted and documented.

Option A rejected for this gate. Option C deferred until long-lived worker streams ship (CONN-08).

## 3. Implementation under Option B

- No transport kill feature added (would falsely claim L-03 closed as TCP kill).
- Added regression: `t_l03_keepalive_same_socket_revoked_denied` in `gate2c6_wp5_revocation_cache.rs` — same TLS socket, revoke mid-session, next request 401.
- Evidence (2026-12-08, Windows gnu 1.100.1, etcd 3.5.17): **PASS** `1 passed; 0 failed` via `--include-ignored`.

## 4. Threat residual (accepted)

| Risk | Acceptance |
| :--- | :--- |
| Idle TLS after revoke | RISK-ACCEPTED — no grant without request |
| One in-flight request completes | RISK-ACCEPTED — ADR-028 |
| Future long streams | CONN-08 — new ADR before ship |

## 5. L-03 tracking

Do **not** mark L-03 CLOSED as “TCP termination implemented.”  
Mark **RISK-ACCEPTED** under ADR-030 Option B with keep-alive regression evidence.

## 6. Stop

No Option A transport kill work started. Phase 3 not started. Gate 2C.6 not auto-promoted.
