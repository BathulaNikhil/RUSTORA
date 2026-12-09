# RUSTORA — Gate 2C.6.10 Final Report

- **Date:** 2026-12-08
- **Package verdict:** **`WP_2C_6_10_ACCEPTED_WITH_LIMITATIONS`**
- **Gate 2C.6 status recommendation:** Remain **`GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`** — do **not** auto-promote to unconditional acceptance. Do **not** start Phase 3.

---

## 1. Executive assessment

WP 2C.6.10 closed the formal L-03 security decision (**ADR-030 Option B**, request-level revocation; TCP kill **RISK-ACCEPTED / not implemented**) with a keep-alive same-socket regression, and completed a full Windows `cargo test --workspace` for the first time in this gate series. Ubuntu 24.04.1 re-validation is blocked by a hung WSL VM without elevation, so L-05 stays **PARTIALLY CLOSED**.

---

## 2. L-03 architecture decision

| Item | Result |
| :--- | :--- |
| ADR | `docs/architecture/adrs/ADR-030-revoked-session-connection-termination.md` |
| Selected option | **B — Request-level revocation enforcement** |
| TCP/TLS forced kill | **Not required** for Phase 2; **not implemented** |
| L-03 tracking | **RISK-ACCEPTED** (not CLOSED as “TCP kill done”) |
| Report | `GATE_2C_6_10_A_L03_SECURITY_DECISION_REPORT.md` |

## 3. Approved connection enforcement behavior

- Peer leaf captured once per TLS connection; **every** protected worker HTTP request re-runs authn including `RevocationLookup::status`.
- After revoke: next request → **401**; idle sockets may remain open without capability.
- In-flight request may complete (ADR-028).
- Cache never returns stale `NotRevoked`.
- gRPC remains loopback OIDC (outside worker mTLS revoke path).
- Future long-lived worker streams gated by **CONN-08**.

## 4. Implementation changes

| Change | Notes |
| :--- | :--- |
| ADR-030 + ADR index | Decision record |
| `t_l03_keepalive_same_socket_revoked_denied` | Keep-alive same TLS socket → revoke → next GET 401 |
| No transport kill registry | Would falsely claim Option A |

## 5. Connection / partition test evidence

| Scenario | Evidence |
| :--- | :--- |
| Revoke + new connection | `t_rev_admin_revoke_persists_and_rejects_mtls` **PASS** |
| Revoke idle keep-alive / same socket | `t_l03_keepalive_same_socket_revoked_denied` **PASS** |
| Multi-instance cache | `t_cache_multi_instance_propagation` **PASS** |
| Degraded cache fail-closed | `t_cache_degraded_point_get_and_fail_closed` **PASS** |
| Compaction / snapshot | WP5 suite **PASS** |
| Emergency / idempotency | WP4 suite **PASS** |
| Partition / CP restart | Prior WP9C (Ubuntu) retained; WSL not re-run this WP |
| Cross-regression batch (Win, etcd 3.5.17) | WP4+WP5 `--include-ignored` → **9/9 PASS** |

Real etcd **3.5.17**, real rustls/mTLS. No claim of forced socket teardown.

## 6–7. L-05 Windows / Ubuntu

See `GATE_2C_6_10_B_FULL_WORKSPACE_VALIDATION_REPORT.md`.

| Platform | fmt | clippy WS | deny | `cargo test --workspace` |
| :--- | :---: | :---: | :---: | :--- |
| Windows gnu 1.100.1 | PASS | PASS | PASS | **EXIT 0** — 164 pass / 0 fail / 71 ignored |
| Ubuntu 24.04.1 | Not re-run | Not re-run | Not re-run | **Blocked** — WSL/Docker unresponsive; host paging-file exhaustion; user toolchain missing (see B report addendum) |

## 8. Ignored-test classification

Intentionally ignored for live etcd (~66) or PostgreSQL (3). None unexpectedly ignored. +1 L-03 keep-alive ignore vs prior Ubuntu 65.

## 9. Regression evidence

Windows WP4+WP5 include-ignored: **9/9**. Workspace: **0 failed**.

## 10. Findings and severity

| ID | Severity | Finding |
| :--- | :--- | :--- |
| F-01 | Info / accepted | Idle TLS after revoke remains open — ADR-030 residual |
| F-02 | Medium (env) | Ubuntu 24.04.1 WSL / Docker unresponsive; host “paging file too small”; rustup install hung; cannot refresh Linux WS evidence without host reboot / larger page file |
| F-03 | Info | C: disk exhaustion required reclaim before Windows WS success |

No Critical/High product security regression found.

## 11. Remaining limitations

| ID | Disposition |
| :--- | :--- |
| L-01 | CLOSED (ADR-029) |
| L-02 | CLOSED WITH CONDITIONS (ADR-027) |
| L-03 | **RISK-ACCEPTED** (ADR-030 Option B) |
| L-04 | CLOSED (WP9C) |
| L-05 | **PARTIALLY CLOSED** (Windows done; Ubuntu blocked) |
| L-06–L-08 | Unchanged |

## 12. Source files inspected / changed

**Inspected (representative):** `server.rs` peer capture; `worker_authz` / `mtls_authn`; `EtcdRevocationCache`; WP4/WP5/WP9C tests; ADR-028/029.

**Changed:**

- `docs/architecture/adrs/ADR-030-revoked-session-connection-termination.md`
- `docs/architecture/adrs/README.md`
- `tests/tests/gate2c6_wp5_revocation_cache.rs` (+ keep-alive L-03 test)
- `docs/phase-2/GATE_2C_6_10_A_L03_SECURITY_DECISION_REPORT.md`
- `docs/phase-2/GATE_2C_6_10_B_FULL_WORKSPACE_VALIDATION_REPORT.md`
- `docs/phase-2/GATE_2C_6_10_FINAL_REPORT.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md`
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`

## 13. Gate 2C.6 status recommendation

**Retain `GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`.**  
Do not promote unconditionally. Do not begin Phase 3. Await explicit authorization for further work (e.g. Ubuntu host reset, CONN-08 streams, Option A kill design).

---

## Final verdict

```
WP_2C_6_10_ACCEPTED_WITH_LIMITATIONS
```
