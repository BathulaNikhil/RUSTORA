# RUSTORA — Gate 2C.6 Test Acceptance Matrix

- **Gate:** Gate 2C.6
- **Date:** 2026-12-22
- **Status:** **`GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`**; L-05 **CLOSED** after Windows MSVC + Ubuntu 24.04.1 workspace gates (`GATE_2C_6_FINAL_ACCEPTANCE_REVIEW.md`) — do not auto-promote
- **Normative:** `ADR-026`, `ADR-027` (**Accepted with Conditions**), `ADR-028` (**Accepted with Conditions**), `ADR-029` (**Accepted with Conditions**), `GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md`
- **Rules:** Prefer real rustls + real etcd. Mocks alone are insufficient for Critical/High. No K8s conformance claims.

---

## 1. Environment keys

| Key | Meaning |
| :--- | :--- |
| **Unit** | In-process fixtures |
| **TLS-Live** | Real rustls HTTPS |
| **etcd-Real** | Real etcd v3.5.17 |
| **Agent-FS** | Real filesystem atomic install (Linux preferred) |

---

## 2. Renewal tests

| ID | Case | Env | Expected | WP 2C.6.2 evidence |
| :--- | :--- | :--- | :--- | :--- |
| **T-REN-01** | Valid mTLS renew with fresh CSR | TLS-Live + etcd | 200; new serial; enrollment pointer updated; previous set with grace | **PASS** `gate2c6_wp2_certificate_renewal` |
| **T-REN-02** | Renew without client cert | TLS-Live | 401 | **PASS** |
| **T-REN-03** | Cross-node path renew | TLS-Live + etcd | 403 | **PASS** |
| **T-REN-04** | Renew with revoked current serial | TLS-Live + etcd | 401 | **PASS** |
| **T-REN-05** | Renew with expired leaf | TLS-Live + etcd | 401; no new serial | **PASS** via WP6 `t_exp_02_expired_cannot_renew_over_mtls` + WP7 expired path (final Gate 2C.6.8 reconciliation) |
| **T-REN-06** | Caller-supplied TTL ignored / absent | Unit + TLS | CA policy TTL only | **PASS** (no TTL field; CA default) |
| **T-REN-07** | Concurrent renew race | etcd-Real | Exactly one winner | **PASS** |
| **T-REN-08** | Serial collision | etcd-Real | Fail closed; no overwrite | **PASS** (KeyNotExists + retry path) |
| **T-REN-09** | Audit sink failure on renew | Unit/Int | No success without audit | **PASS** (unit) |
| **T-REN-10** | Reuse private key (if detectable) | Unit | Rejected by policy/tests | **PASS** (unit) |

---

## 3. Rotation / overlap tests

| ID | Case | Env | Expected | WP 2C.6.3 evidence |
| :--- | :--- | :--- | :--- | :--- |
| **T-ROT-01** | Old serial authenticates during grace | TLS-Live + etcd | Allow | **PASS** `t_rot_old_cert_accepted_during_grace` |
| **T-ROT-02** | Old serial denied after grace + supersede revoke | TLS-Live + etcd | 401 | **PASS** `t_rot_old_cert_rejected_after_grace_supersession` + `t_rot_grace_supersession_*` |
| **T-ROT-03** | New serial authenticates immediately | TLS-Live + etcd | Allow | **PASS** delivery after renew/activate |
| **T-ROT-04** | Crash before atomic promote | Agent-FS | Old live creds remain; `*.next` cleaned | **PASS** unit `recover_on_startup_discards_staged_next_files` |
| **T-ROT-05** | Atomic promote + recovery | Agent-FS | Promote + `.prev` recovery; symlink/corrupt journal denied | **PASS** credentials unit suite (Windows); Linux Agent-FS **not claimed** |
| **T-ROT-06** | Keep-alive / delivery after previous superseded | TLS-Live + etcd | Old 401; new 200 | **PASS** `t_rot_old_cert_rejected_after_grace_supersession` |
| **T-ROT-07** | Cross-node credential delivery | TLS-Live + etcd | 403 | **PASS** `t_rot_cross_node_delivery_rejected` |
| **T-ROT-08** | Confirm RPC | — | N/A this gate | **DEFERRED** via ADR-027 timer-only (`UD-2C6-04`) |

---

## 4. Revocation tests

| ID | Case | Env | Expected | WP 2C.6.4 evidence |
| :--- | :--- | :--- | :--- | :--- |
| **T-REV-01** | Admin revoke current serial | etcd + OIDC | Key created; 401 on next worker call | **PASS** `t_rev_admin_revoke_persists_and_rejects_mtls` (Win + Ubuntu 24.04.1, etcd 3.5.17) |
| **T-REV-02** | Admin revoke all node serials | etcd + OIDC | Current + previous revoked; enrollment `Revoked` | **PASS** Emergency path `t_rev_emergency_forces_previous_in_grace` (+ enrollment `Revoked` when no remaining serials in T-REV-01) |
| **T-REV-03** | Idempotent re-revoke | etcd | Success without mutation | **PASS** replay in `t_rev_admin_revoke_persists_and_rejects_mtls` (`alreadyRevoked=true`) |
| **T-REV-04** | Unauthorized revoke | OIDC | 401/403 | **PASS** `t_rev_delete_does_not_imply_revoke_and_anonymous_denied` + RBAC unit Delete≠Revoke |
| **T-REV-05** | Revoke then renew | TLS + etcd | Renew denied | **PASS** regression `t_ren_04_revoked_serial_cannot_renew` |
| **T-REV-06** | Revoke success requires audit | Unit | Fail closed | **PASS** shared WP6 audit fail-closed + revoke path emits RequestReceived/ResponseComplete (tracing-only; UD-2C6-05) |
| **T-REV-07** | Create-only revocation domain | etcd | No overwrite of unrelated records | **PASS** admin v2 `KeyNotExists` + WP 2C.6.3 grace v1 preserved; idempotency conflict `t_rev_idempotency_conflict_different_serial` |

---

## 5. Cache / watch tests

| ID | Case | Env | Expected | WP 2C.6.5 evidence |
| :--- | :--- | :--- | :--- | :--- |
| **T-CACHE-01** | Startup list before serving | etcd | initialized; until then deny or point-get only | **PASS** `wait_until_healthy` before mTLS; Initializing uses point-get |
| **T-CACHE-02** | Watch Put adds serial | etcd | Revoked visible | **PASS** `t_cache_snapshot_watch_and_mtls_revoke` |
| **T-CACHE-03** | Compaction → relist | etcd | No dropped revocations | **PASS** `t_cache_compaction_resnapshot` (Revoked retained via cache/point-get) |
| **T-CACHE-04** | Disconnect beyond max_stale | etcd | healthy=false; no stale NotRevoked | **PASS** stop → `Stopped`; freshness requires watch |
| **T-CACHE-05** | Stale cache + point-get OK | etcd | Correct NotRevoked/Revoked via get | **PASS** `t_cache_degraded_point_get_and_fail_closed` |
| **T-CACHE-06** | Stale cache + etcd down | Int | Deny | **PASS** unit/mtls fail-closed on point-get Err (shared authenticator path) |
| **T-CACHE-07** | Multi-instance both caches | etcd | Both reject revoked serial | **PASS** `t_cache_multi_instance_propagation` |
| **T-CACHE-08** | CP restart rehydrate | etcd | Revoked still rejected | **PASS** stop+point-get + new snapshot on `start()`; CP wires start/stop |

---

## 6. Expiry / re-enrollment tests

| ID | Case | Env | Expected | WP 2C.6.6 evidence |
| :--- | :--- | :--- | :--- | :--- |
| **T-EXP-01** | Short-TTL expiry rejects auth | TLS-Live + etcd | 401 / Unauthenticated + audit reason | **PASS** `t_exp_01_expired_certificate_rejected_at_mtls` |
| **T-EXP-02** | Expired cannot renew | TLS-Live + etcd | 401 / handshake fail; no serial bump | **PASS** `t_exp_02_expired_cannot_renew_over_mtls` |
| **T-EXP-03** | Re-enroll after expiry | etcd + TLS | New enrollment + serial; same `node_uid`; old retired | **PASS** `t_exp_03_bootstrap_reenroll_preserves_node_uid` |
| **T-EXP-04** | Foreign UID blocked; reassign after admin revoke | etcd | Conflict then Issued after revoke | **PASS** `t_exp_04_foreign_uid_blocked_until_admin_revoke` |
| **T-EXP-05** | Concurrent recovery | etcd-Real | Exactly one Issued winner | **PASS** `t_exp_05_concurrent_recovery_single_winner` |
| **T-EXP-06** | Re-enroll after revoke | etcd + TLS | New bootstrap; old serial stays revoked | **PASS** `t_exp_06_revoked_serial_stays_revoked_after_reenroll` |
| **T-EXP-FS** | Missing/corrupt local creds | Agent-FS | Requires bootstrap re-enroll | **PASS** `t_exp_agent_fs_*` + credentials unit |

---

## 7. Audit tests

| ID | Case | Expected | WP 2C.6.7 evidence |
| :--- | :--- | :--- | :--- |
| **T-AUD-L01** | Renew success/failure audited | Allowed/Denied/Failed; no secrets | **PASS** prior renew + WP7 revoke/renew trails |
| **T-AUD-L02** | Revoke committed audited | Allowed | **PASS** WP7 `Action::Revoke` present |
| **T-AUD-L03** | Cache stale / watch recovery audited | Present; scrubbed | **PASS** prior WP5 + WP7 degraded deny |
| **T-AUD-L04** | Redaction regression | PEM/JWT/bootstrap absent | **PASS** WP7 `assert_no_secrets` |

---

## 7b. Consolidated adversarial / cross-component (WP 2C.6.7)

| ID | Case | Env | Expected | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **T-ADV-01** | Renew vs emergency revoke (Barrier, 8×) | etcd | Old leaf never auths after settle | **PASS** `t_adv_renew_vs_revoke_*` Win+Ubuntu |
| **T-ADV-02** | Auto-approve mint without global policy | etcd | PermissionDenied | **PASS** |
| **T-ADV-03** | Cross-node / spoofed session renew | etcd | Denied | **PASS** |
| **T-ADV-04** | Expired cannot auth/renew; bootstrap recovers UID | etcd+mTLS | Deny then Issued same UID | **PASS** |
| **T-ADV-05** | Dual cache instances after revoke | etcd | Both deny | **PASS** |
| **T-ADV-06** | Concurrent token replay re-enroll | etcd | Exactly one Issued | **PASS** |
| **T-ADV-07** | Revoke then renew + secret redaction | etcd | Renew denied; no PEM secrets | **PASS** |
| **T-ADV-08** | Cache stop after revoke | etcd | Still Unauthenticated | **PASS** |
| **T-ADV-FS** | Corrupt local credentials | Agent-FS | Requires bootstrap | **PASS** |

---

## 8. Gate 2C.5 regression (mandatory)

| ID | Suite | Expected |
| :--- | :--- | :--- |
| **T-REG-01** | WP3 authenticator | PASS |
| **T-REG-02** | WP4 authz | PASS |
| **T-REG-03** | WP5 routes 501 | PASS |
| **T-REG-04** | WP6 audit sanitize | PASS |
| **T-REG-05** | WP7 CP wiring | PASS |
| **T-REG-06** | Gate 2C.3/2C.4 enrollment | PASS |

---

## 9. Deferred (not Gate 2C.6 closure blockers if listed)

| ID | Topic |
| :--- | :--- |
| Durable audit recovery | Future ADR |
| Worker self-revoke | UD-2C6-01 |
| Optional rotation-confirm RPC | `UD-2C6-04` closed; **ADR-027 Accepted with Conditions** (timer-only). Optional future confirm = separate ADR only |

---

## 10. Acceptance criteria (Gate 2C.6 gate close)

1. All Critical/High rows in architecture threat table mapped to passing tests.  
2. Windows + Linux evidence packages (Linux required for Agent-FS).  
3. No stale-cache Allow.  
4. No revoked/expired authentication.  
5. Explicit statement renew/revoke implemented; durable audit still tracing-only unless ADR changes.

### Final Gate 2C.6.8 execution (2026-12-08)

| Platform | Lifecycle WP2–WP7 (`--include-ignored`) | fmt | deny | Notes |
| :--- | :--- | :---: | :---: | :--- |
| Windows gnu 1.100.1 + etcd 3.5.17 | **34/34 PASS** | PASS | PASS | Scoped clippy PASS; full workspace clippy/test **environment-blocked** (paging/mmap) |
| Ubuntu 24.04.1 + etcd 3.5.17 | **34/34 PASS** | PASS | PASS | Scoped clippy PASS; `cargo test --workspace --locked` → 168 pass / 0 fail / 65 ignored |

**Verdict:** `GATE_2C_6_ACCEPTED_WITH_LIMITATIONS` — limitations L-01–L-08 retained in `PHASE2_KNOWN_LIMITATIONS.md` / final report.

### WP 2C.6.9 remediation rows

| ID | Topic | Disposition |
| :--- | :--- | :--- |
| L-01 | Durable audit | **CLOSED WITH EVIDENCE** — ADR-029 + `PgAuditSink` + Ubuntu 3/3 |
| L-02 | ADR-027 | **CLOSED WITH EVIDENCE** — Accepted with Conditions; no confirm RPC |
| L-03 | TCP kill / session terminate | **RISK-ACCEPTED** — ADR-030 Option B; request-level enforcement; keep-alive same-socket 401 (`t_l03_keepalive_same_socket_revoked_denied`); TCP kill **not** implemented |
| L-04 | Partition tooling | **CLOSED WITH EVIDENCE** — WP9C 2/2 Ubuntu |
| L-05 | Full workspace | **CLOSED** — Windows MSVC four gates EXIT 0 (164/0/71); Ubuntu 24.04.1 four gates EXIT 0 (168/0/71). Ignored infra tests not counted as passed. See `GATE_2C_6_FINAL_ACCEPTANCE_REVIEW.md` |

### WP 2C.6.10 disposition (2026-12-08)

| Workstream | Verdict | Notes |
| :--- | :--- | :--- |
| A — L-03 | `WP_2C_6_10_A_ACCEPTED_WITH_LIMITATIONS` | ADR-030 Option B; L-03 **RISK-ACCEPTED** |
| B — L-05 | `WP_2C_6_10_B_ACCEPTED_WITH_LIMITATIONS` | Windows WS complete; Ubuntu blocked at that date |

### 2026-12-22 workspace close and acceptance review

| Platform | fmt | clippy WS | deny | `cargo test --workspace` |
| :--- | :---: | :---: | :---: | :--- |
| Windows MSVC 1.100.1 | PASS | PASS | PASS | EXIT 0 — 164 / 0 / 71 |
| Ubuntu 24.04.1 | PASS | PASS | PASS | EXIT 0 — 168 / 0 / 71 |

**Review recommendation:** retain **`GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`**. L-05 **CLOSED**. L-03 **RISK-ACCEPTED**. Do not start Phase 3. See `GATE_2C_6_FINAL_ACCEPTANCE_REVIEW.md`.
