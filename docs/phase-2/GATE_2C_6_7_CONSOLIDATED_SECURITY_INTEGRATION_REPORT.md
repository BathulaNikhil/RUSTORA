# RUSTORA — Gate 2C.6 WP 2C.6.7 Consolidated Security Integration Report

- **Gate / WP:** Gate 2C.6 — WP 2C.6.7 Consolidated Certificate Lifecycle Security Integration
- **Date:** 2026-12-08
- **Normative:** ADR-023 §3.5, ADR-026, ADR-027 (**Proposed**, unchanged), ADR-028 (Accepted with Conditions), WP 2C.6.2–2C.6.6 reports
- **Verdict:** **`WP_2C_6_7_ACCEPTED_WITH_LIMITATIONS`**
- **Explicit non-start:** WP **2C.6.8 was not started**.

---

## 1. Source and test inventory

### Implementation surfaces inspected

| Area | Paths |
| :--- | :--- |
| CA / identity | `crates/rustora-security/src/{ca,node_identity,tls}.rs` |
| Enrollment | `crates/rustora-security/src/enrollment.rs`, `crates/rustora-api/src/enrollment_store.rs` |
| mTLS / authz | `crates/rustora-security/src/{mtls_authn,worker_authz}.rs`, `crates/rustora-api/src/worker_{authz,routes}.rs` |
| Revoke / cache | `crates/rustora-api/src/{admin_credential_routes,revocation_cache}.rs` |
| Agent creds | `crates/rustora-node-agent/src/{credentials,daemon,state}.rs` |
| etcd | `crates/rustora-state/src/etcd.rs` |
| Audit | `crates/rustora-security/src/audit.rs` |

### Existing suite inventory (executed with `--include-ignored` where marked)

| Suite | Type | Real etcd | Real mTLS | FS | Default ignored | WP2C.6.7 execution |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `gate2c_bootstrap_enrollment` | Int | Y | N | N | Y | Covered by prior Gate 2C.3 evidence + WP7 token races |
| `gate2c_enrollment_approval` | Int | Y | HTTP TLS | N | Y | Covered by prior Gate 2C.4 evidence + WP7 auto-approve |
| `gate2c5_wp3` authenticator | Int/Unit | Y | Y | N | mixed | Prior Gate 2C.5 |
| `gate2c5_wp4–wp7` | Int | mixed | mixed | N | mixed | Prior Gate 2C.5 |
| `gate2c6_wp2_certificate_renewal` | Int | Y | Y | N | Y | **Win 5/5 PASS** |
| `gate2c6_wp3_certificate_rotation` | Int+Unit | Y | Y | Y | Y | Prior WP 2C.6.3 (not re-executed this pass) |
| `gate2c6_wp4_certificate_revocation` | Int | Y | Y | N | Y | **Win 4/4 PASS** |
| `gate2c6_wp5_revocation_cache` | Int | Y | Y | N | Y | **Win 4/4; Ubuntu 4/4 PASS** |
| `gate2c6_wp6_expiry_reenrollment` | Int+FS | Y | Y | Y | Y | **Win 7/7; Ubuntu 7/7 PASS** |
| `gate2c6_wp7_consolidated_security` | Int+FS | Y | Y | Y | Y | **Win 9/9; Ubuntu 9/9 PASS** |

Mocks: permitted only in crate unit tests; **not** counted as WP 2C.6.7 integration evidence.

---

## 2. Security invariants — verification evidence

| Invariant family | Evidence |
| :--- | :--- |
| Identity from TLS + etcd records; headers irrelevant | WP7 `t_adv_header_spoof_*`; Gate 2C.5 forged-header tests |
| Expired / NYV / revoked / superseded denied | WP6 + WP7 expiry; WP4/WP5 revoke; WP3 grace supersession |
| Expired cannot renew | WP6 `t_exp_02`; WP7 `t_adv_expired_*` |
| Revocation immutable / Delete≠Revoke | WP4 `t_rev_delete_*`; WP7 revoke audit `Action::Revoke` |
| Cache never stale `NotRevoked` | WP5 + WP7 `t_adv_cache_degraded_*` |
| Private keys worker-side; secrets redacted | WP7 audit `assert_no_secrets`; Gate 2C.3/2C.4 non-leakage |
| UID continuity; no silent foreign reclaim | WP6 + WP7 concurrent re-enroll / foreign UID |

---

## 3. Adversarial results by component (WP7 suite)

| Test | Component focus | Env | Result |
| :--- | :--- | :--- | :--- |
| `t_adv_renew_vs_revoke_barrier_never_leaves_revoked_authn` | Renew×Revoke race (8 iters, Barrier) | etcd | PASS |
| `t_adv_auto_approve_requires_global_and_token_grant` | Enrollment policy | etcd | PASS (mint denied without global) |
| `t_adv_header_spoof_and_cross_node_cannot_override_mtls_identity` | Identity | etcd+mTLS | PASS |
| `t_adv_expired_cannot_auth_renew_or_bypass_bootstrap` | Expiry / re-enroll | etcd+mTLS | PASS |
| `t_adv_multi_cache_instances_reject_revoked_consistently` | Cache multi-instance | etcd | PASS |
| `t_adv_concurrent_reenroll_and_token_replay_single_active_identity` | Token single-use | etcd | PASS |
| `t_adv_revoke_then_renew_and_secret_redaction` | Revoke→renew + audit | etcd | PASS |
| `t_adv_cache_degraded_never_not_revoked_for_revoked_serial` | Cache stop/degrade | etcd | PASS |
| `t_adv_agent_fs_corrupt_and_mismatch_require_reenroll` | Agent FS | FS | PASS |

**Executed ignored-integration count (WP7):** 8 ignored tests executed via `--include-ignored` + 1 always-on FS test = **9/9**.

---

## 4. Cross-component race results

| Race | Sync | Iterations | Failures | Result |
| :--- | :--- | ---: | ---: | :--- |
| Renew vs Emergency revoke | `tokio::sync::Barrier` | 8 | 0 | PASS — revoked/presented old leaf never authenticates after settle |
| Concurrent same-token re-enroll | Barrier | 1 race | 0 | PASS — exactly one Issued |
| Multi-cache revoke observe | wait-until-contains | 1 | 0 | PASS — both instances deny |

---

## 5. Failure injection / crash recovery

| Scenario | Evidence |
| :--- | :--- |
| Cache stopped after revoke | WP7 degraded test — auth still Unauthenticated |
| Corrupt/missing local credentials | WP7 FS + WP6 agent inspect |
| Audit secret non-leakage under renew/revoke/reenroll | WP7 `assert_no_secrets` |
| Ambiguous / concurrent commit safety | Prior Gate 2C.3/2C.4 + WP2 renew race + WP7 races |

Disk-full and true network-partition TCP kill remain environmental limitations (not newly instrumented).

---

## 6. Multi-control-plane consistency

Two `EtcdRevocationCache` instances on one etcd keyspace both observed admin revoke and rejected mTLS (`t_adv_multi_cache_instances_*`). Complements WP 2C.6.5 `t_cache_multi_instance_propagation`.

---

## 7. Audit and secret-leakage

- Trails inspected for bootstrap token plaintext, PEM private keys, `BEGIN PRIVATE`.
- No leaks observed in WP7 recording sink serialization.
- Tracing-only durability remains (`UD-2C6-05`) — **not** claimed durable.

---

## 8. Findings

| ID | Severity | Finding | Disposition |
| :--- | :--- | :--- | :--- |
| F-267-01 | Info (positive) | Auto-approve mint is **PermissionDenied** when `allow_global_auto_approve=false` even if token requests `auto_approve=true` | Confirmed correct; regression in WP7 |
| — | — | No Critical/High lifecycle defects requiring remediation in this WP | — |

No Medium/High defects found that weaken accepted invariants. No architectural change required.

---

## 9. Remediation

None required beyond adversarial regression tests added in `tests/tests/gate2c6_wp7_consolidated_security.rs`.

---

## 10. Windows / Linux validation

### Windows (`1.100.1-x86_64-pc-windows-gnu`, etcd **3.5.17** native)

| Command | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy -p rustora-security -p rustora-api -p rustora-node-agent -p rustora-integration-tests --all-targets -- -D warnings` | PASS |
| `cargo deny check` | PASS |
| WP7 `--include-ignored` | **9/9 PASS** |
| WP2 / WP4 / WP5 / WP6 regressions | **5+4+4+7 PASS** |

### Ubuntu **24.04.1 LTS** (WSL `/root/rustora-linux-work`, rustc 1.100.1, etcd **3.5.17**)

| Gate | Result |
| :--- | :--- |
| FMT | PASS |
| CLIPPY (`-D warnings`, includes WP7) | **PASS** (clears WP 2C.6.6 Linux clippy carry-forward) |
| WP7 | **9/9 PASS** |
| WP6 | **7/7 PASS** |
| WP5 | **4/4 PASS** (after `cargo clean -p rustora-integration-tests` cleared stale Exec-format binary) |

Scripts: `tmp-wp267-linux-verify.sh`, `tmp-wp267-linux-wp5.sh`.

---

## 11. Remaining risks / deferred

1. Durable audit backend (`UD-2C6-05`) — tracing-only.
2. ADR-027 remains **Proposed** — no confirmation RPC invented.
3. Worker self-revoke (`UD-2C6-01`) unresolved.
4. Full `cargo test --workspace` not re-run end-to-end in this WP (scoped lifecycle suites + clippy/deny/fmt executed).
5. Not every enumerated scenario in the WP brief has a dedicated new test name; coverage is via WP7 + prior Gate 2C.3–2C.6.6 suites mapped in §1–§3.
6. TCP kill / true partition tooling still limited on Windows hosts.

---

## 12. Exact changed files (WP 2C.6.7)

- `tests/tests/gate2c6_wp7_consolidated_security.rs` (**new**)
- `docs/phase-2/GATE_2C_6_7_CONSOLIDATED_SECURITY_INTEGRATION_REPORT.md` (**new**)
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md`

No production lifecycle code changes required for Critical/High defects.

---

## 13. Final WP 2C.6.7 verdict

**`WP_2C_6_7_ACCEPTED_WITH_LIMITATIONS`**

Integrated lifecycle adversarially exercised on real etcd 3.5.17 + rustls + filesystem. Renew×revoke, token replay, multi-cache, expiry/re-enroll, degraded cache, and secret-redaction paths pass on Windows and Ubuntu. WP 2C.6.8 not started.
