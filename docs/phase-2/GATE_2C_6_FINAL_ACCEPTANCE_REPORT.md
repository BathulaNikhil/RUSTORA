# RUSTORA — Gate 2C.6 Final Acceptance Report (WP 2C.6.8)

- **Gate / WP:** Gate 2C.6 — WP 2C.6.8 Final Certificate Lifecycle Acceptance
- **Date:** 2026-12-08
- **Authority:** Evidence closure only (no new lifecycle features; no Phase 3)
- **Normative:** ADR-023 §3.5, ADR-026 (Accepted), ADR-027 (**Proposed**, unchanged), ADR-028 (**Accepted with Conditions**)
- **Final verdict:** **`GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Executive decision

Gate 2C.6 certificate lifecycle (enrollment continuity, renewal, rotation/grace supersession, administrative revocation, revision-pinned revocation cache, expiry / bootstrap re-enrollment, and consolidated adversarial verification) is **accepted with documented limitations**.

Core security invariants are evidenced on **Windows** and **Ubuntu 24.04.1** against **real etcd 3.5.17** and **real rustls/mTLS**. No Critical or High defect remains unresolved. Unconditional acceptance is **not** warranted because durable audit, ADR-027 acceptance, TCP teardown, background renewal, full Windows workspace verification, and selected deferred decisions remain open by design or environment.

**Explicit non-claims:** not production-ready certification; not Kubernetes conformance; not regulatory audit readiness; Phase 3 not started.

---

## 2. Scope and authorization

### Authorized (executed)

- Final source / architecture consistency review against accepted ADRs and architecture docs
- Evidence verification vs WP 2C.6.1–2C.6.7 reports
- Acceptance-matrix and known-limitations reconciliation
- Final regression: fmt, scoped/workspace clippy where runnable, `cargo deny`, Gate 2C.6.2–2C.6.7 lifecycle suites
- Attempted `cargo test --workspace` on both platforms
- Documentation corrections for accurate acceptance only

### Not authorized (not performed)

- New certificate lifecycle features
- Background renewal controller
- Confirmation RPC / ADR-027 acceptance
- Durable audit backend
- New RBAC actions or role grants
- Certificate schema redesign / ADR-027–028 decision changes
- New enrollment / renewal / rotation / revocation behavior
- Phase 3 or any subsequent work package

No production defect requiring silent architectural change was discovered. No implementation code was changed in WP 2C.6.8.

---

## 3. Architecture consistency review

Spot-checked against live source (not report summaries alone). **No architecture drift requiring remediation was found.**

| Area | Expected | Observation |
| :--- | :--- | :--- |
| CA / identity | Two-tier CA; strict CSR; SAN/issuer; UID continuity | Preserved in `rustora-security` CA / `node_identity` / enrollment paths |
| Enrollment | Digest-only tokens; single-use; manual default; dual auto-approve grants; atomic consume | `allow_global_auto_approve && token_record.auto_approve_granted`; WP7 mint deny without global |
| Renewal | mTLS self-scope; fresh keypair; CA TTL; atomic persist | `assert_renewable`; WP2/WP7 evidence |
| Rotation | Staging/journal; promote; grace; supersession revoke; no confirm RPC | WP3 suite; ADR-027 remains Proposed |
| Revocation | Immutable v1 grace + v2 admin; `Action::Revoke`; Idempotency-Key; Emergency/Compromised; etcd key presence | `admin_credential_routes` + `enrollment_store` revoke; ADR-028 |
| Cache | Revision-pinned snapshot; watch from next rev; compaction recovery; no stale `NotRevoked`; point-get fallback | `EtcdRevocationCache`: cached `NotRevoked` only when Healthy+fresh; else point-get |
| Expiry / recovery | notBefore/notAfter; expired deny; bootstrap re-enroll same UID; no silent foreign reclaim | WP6/WP7; `plan_node_identity_admission` |

**Inconsistencies recorded:** none that contradict accepted architecture. Remaining gaps are **documented limitations** (L-01–L-08), not silent deviations.

---

## 4. Work-package acceptance summary

| Work package | Prior verdict | Final disposition |
| :--- | :--- | :--- |
| WP 2C.6.1 | ACCEPTED WITH LIMITATIONS | **Retained** — architecture/ADR lock intact; deferred UDs remain |
| WP 2C.6.2 | ACCEPTED WITH LIMITATIONS | **Retained** — renewal verified; tracing-only audit / no background renew |
| WP 2C.6.3 | ACCEPTED WITH LIMITATIONS | **Retained** — rotation/grace verified; ADR-027 Proposed; no confirm RPC |
| WP 2C.6.4 | ACCEPTED WITH LIMITATIONS | **Retained** — revoke+ADR-028; no TCP kill; UD-2C6-01 deferred |
| WP 2C.6.5 | ACCEPTED WITH LIMITATIONS | **Retained** — cache invariants hold; partition tooling limited |
| WP 2C.6.6 | ACCEPTED WITH LIMITATIONS | **Retained** — expiry/re-enroll; lost-checkpoint admin revoke retained |
| WP 2C.6.7 | ACCEPTED WITH LIMITATIONS | **Retained** — adversarial suite 9/9 Win+Ubuntu; F-267-01 Info confirmed |

Prior accepted-with-limitations packages are **not** upgraded to unconditional acceptance.

---

## 5. Final security criteria matrix

| # | Criterion | Result | Evidence |
| ---: | :--- | :--- | :--- |
| 1 | Unauthorized node identities cannot authenticate | **PASS** | mTLS authenticator + WP5/WP7 revoke deny |
| 2 | Header/session identity spoofing is rejected | **PASS** | WP2 spoof; WP7 `t_adv_header_spoof_*` |
| 3 | Bootstrap token replay is prevented | **PASS** | WP7 concurrent token replay; Gate 2C.3 carry-forward |
| 4 | Concurrent token consumption is safe | **PASS** | WP7 Barrier race — single Issued |
| 5 | Enrollment approval is properly authorized | **PASS** | WP7 auto-approve mint PermissionDenied without global |
| 6 | Renewal requires a fresh keypair | **PASS** | WP2 unit/integration key reuse reject |
| 7 | Renewal is node-scoped | **PASS** | WP2/WP7 cross-node deny |
| 8 | Expired certificates cannot renew | **PASS** | WP6 `t_exp_02`; WP7 expired path |
| 9 | Rotation is crash-recoverable | **PASS WITH LIMITATION** | Agent credential recover units; Linux Agent-FS breadth still bounded (T-ROT-05 note) |
| 10 | Credential files cannot mismatch during promotion | **PASS** | `credentials` recover/promote units + WP6/WP7 FS |
| 11 | Superseded certificates cannot regain access | **PASS** | WP3 grace supersession revoke |
| 12 | Revocation is authorized and idempotent | **PASS** | WP4 admin revoke + Idempotency-Key |
| 13 | Revocation records are immutable | **PASS** | Create-only keys; WP4 overwrite/conflict tests |
| 14 | Emergency revocation follows ADR-028 | **PASS** | WP4 emergency forces previous-in-grace |
| 15 | Revocation cache never returns stale `NotRevoked` | **PASS** | Cache Healthy-only cached NotRevoked; WP5/WP7 |
| 16 | Cache degradation uses authoritative fallback or denies | **PASS** | Point-get / fail-closed; WP5/WP7 degraded |
| 17 | Expired and revoked credentials cannot authenticate | **PASS** | WP4–WP7 |
| 18 | Re-enrollment preserves intended node identity | **PASS** | WP6/WP7 same `node_uid`; foreign UID blocked |
| 19 | Concurrent lifecycle ops do not contradict authority | **PASS** | Renew×revoke; concurrent renew/reenroll |
| 20 | Sensitive credentials not exposed | **PASS** | WP7 `assert_no_secrets`; audit redaction units |
| 21 | Audit failure follows accepted fail-closed/best-effort | **PASS WITH LIMITATION** | Fail-closed paths evidenced; durability still tracing-only (L-01 / UD-2C6-05) |
| 22 | Windows validation evidence is reproducible | **PASS** | Final Win lifecycle 34/34 + fmt/deny/scoped clippy |
| 23 | Ubuntu 24.04.1 validation evidence is reproducible | **PASS** | Final Ubuntu LIFE 34/34 + fmt/clippy/deny; WS 168 pass / 0 fail |

No criterion is marked PASS without executable evidence. No Critical/High FAIL remains.

---

## 6. Test execution evidence (WP 2C.6.8 final)

### Lifecycle integration suites (authoritative for Gate 2C.6)

Command (both platforms):

```text
cargo test -p rustora-integration-tests \
  --test gate2c6_wp2_certificate_renewal \
  --test gate2c6_wp3_certificate_rotation \
  --test gate2c6_wp4_certificate_revocation \
  --test gate2c6_wp5_revocation_cache \
  --test gate2c6_wp6_expiry_reenrollment \
  --test gate2c6_wp7_consolidated_security \
  -- --include-ignored --test-threads=1
```

| Suite | Windows | Ubuntu 24.04.1 |
| :--- | :--- | :--- |
| WP2 renewal | 5/5 | 5/5 |
| WP3 rotation | 5/5 | 5/5 |
| WP4 revocation | 4/4 | 4/4 |
| WP5 cache | 4/4 | 4/4 |
| WP6 expiry/reenroll | 7/7 | 7/7 |
| WP7 consolidated | 9/9 | 9/9 |
| **Total** | **34/34** | **34/34** |

Ignored tests counted only when executed via `--include-ignored`.

### Toolchain gates

| Gate | Windows (`1.100.1-x86_64-pc-windows-gnu`) | Ubuntu 24.04.1 (`rustc 1.100.1`) |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** | **PASS** |
| Clippy lifecycle packages `-D warnings` | **PASS** | **PASS** (clears WP 2C.6.6 Linux clippy carry-forward) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **NOT COMPLETE** — environment mmap/paging failure (os error 1455) | Not re-run as full workspace in final script (scoped lifecycle clippy PASS) |
| `cargo deny check` | **PASS** | **PASS** |

### Real dependencies

- etcd **3.5.17** (Windows native + Ubuntu WSL)
- Real **rustls/mTLS** in lifecycle suites
- Multi-cache + Barrier concurrency + audit secret redaction covered in WP7

---

## 7. Windows and Ubuntu validation

### Windows

- Toolchain: `rustup run 1.100.1-x86_64-pc-windows-gnu`
- etcd 3.5.17 on `http://127.0.0.1:2379`
- Lifecycle suites: **PASS 34/34**
- fmt / deny / scoped clippy: **PASS**
- Full workspace clippy/test: **environment-blocked** (see §8)

### Ubuntu 24.04.1 LTS (WSL `/root/rustora-linux-work`)

- Script: `tmp-wp268-linux-verify.sh`
- OS / rustc / etcd recorded in `tmp-wp268-linux-summary.txt`
- FMT / CLIPPY (scoped) / LIFE / WS: all **exit 0**
- LIFE: **34/34 PASS**
- WP 2C.6.6 Linux clippy carry-forward: **cleared**

---

## 8. Full workspace test disposition (L-05)

| Platform | Command | Result | Classification |
| :--- | :--- | :--- | :--- |
| Ubuntu 24.04.1 | `cargo test --workspace --locked` | **exit 0** — aggregate **168 passed, 0 failed, 65 ignored** | Application OK for non-ignored tests; ignored Gate 2C.6 suites **not** counted as passes here (executed separately under LIFE with `--include-ignored`) |
| Windows | `cargo test --workspace -- --include-ignored --test-threads=1` | **FAIL to compile** — `paging file is too small` / invalid metadata mmap (os error **1455**) | **Environment failure**, not an application test assertion failure |
| Windows retry | `cargo test --workspace --locked -- --test-threads=1` with `CARGO_BUILD_JOBS=1` | **FAIL to compile** — toolchain/std metadata stub / missing crates after prior mmap pressure | **Environment failure** |

Scoped Gate 2C.6 lifecycle evidence remains authoritative for this gate. Full Windows workspace green is **not** claimed.

---

## 9. Findings register and dispositions

| ID | Severity | Description | Component | Evidence | Disposition | Remaining risk | Regression |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| F-267-01 | Info (positive) | Auto-approve mint returns `PermissionDenied` without global policy even if token requests `auto_approve=true` | Enrollment mint / policy | WP7 `t_adv_auto_approve_requires_global_and_token_grant` | **Confirmed correct / retained informational** | None — documents intended deny | WP7 test |

No Critical or High findings remain open from WP 2C.6.7 or this final review.

---

## 10. Known limitations (explicit disposition)

| ID | Topic | Disposition |
| :--- | :--- | :--- |
| **L-01** | Durable audit backend | **RETAINED** — tracing-only; no durable/tamper-proof/SIEM/regulatory claim (`UD-2C6-05`) |
| **L-02** | ADR-027 | **RETAINED Proposed** — no confirmation RPC; not marked Accepted |
| **L-03** | TCP connection teardown | **RETAINED** — subsequent auth/requests denied; existing TCP/TLS sessions not forcibly killed |
| **L-04** | Partition / failure tooling | **RETAINED** — exercised: cache stop/degrade, compaction resnapshot, Barrier races, FS corrupt/missing. **Not** exercised: true TCP-kill / network partition injection |
| **L-05** | Full workspace validation | **RETAINED with update** — Ubuntu WS non-ignored PASS; Windows WS environment-blocked; lifecycle suites PASS both |
| **L-06** | Background renewal | **RETAINED** — no automatic renewal scheduler |
| **L-07** | Lost checkpoint / node reassignment | **RETAINED** — admin revoke required before name reassignment where applicable |
| **L-08** | Deferred decisions | **RETAINED** — `UD-2C6-01` (worker self-revoke) and `UD-2C6-05` remain deferred |

---

## 11. Deferred decisions

| ID | Topic | Status |
| :--- | :--- | :--- |
| UD-2C6-01 | Worker self-revoke | **Deferred** — unresolved |
| UD-2C6-05 | Durable audit backend | **Deferred** — tracing-only |
| ADR-027 | Timer-only rotation confirmation stance | **Proposed** — not Accepted; no confirm RPC invented |
| Optional future confirm RPC | Beyond Gate 2C.6 | Open |

Do not treat Gate 2C.6 closure as implicit resolution of the above.

---

## 12. Exact source and documentation files inspected

### Documents

- `docs/phase-2/GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md`
- `docs/phase-2/GATE_2C_6_IMPLEMENTATION_PLAN.md`
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- `docs/architecture/adrs/ADR-026-gate-2c6-certificate-lifecycle-decision-lock.md`
- `docs/architecture/adrs/ADR-027-rotation-confirmation-timer-only.md` (Proposed)
- `docs/architecture/adrs/ADR-028-certificate-revocation-schema-and-authorization.md`
- `docs/phase-2/GATE_2C_6_WP1_ARCHITECTURE_DECISION_LOCK_REPORT.md`
- `docs/phase-2/GATE_2C_6_2_CERTIFICATE_RENEWAL_IMPLEMENTATION_REPORT.md`
- `docs/phase-2/GATE_2C_6_3_CERTIFICATE_ROTATION_IMPLEMENTATION_REPORT.md`
- `docs/phase-2/GATE_2C_6_4_CERTIFICATE_REVOCATION_IMPLEMENTATION_REPORT.md`
- `docs/phase-2/GATE_2C_6_4_ADR_028_ARCHITECTURE_REVIEW_REPORT.md`
- `docs/phase-2/GATE_2C_6_5_REVOCATION_CACHE_IMPLEMENTATION_REPORT.md`
- `docs/phase-2/GATE_2C_6_6_EXPIRY_REENROLLMENT_IMPLEMENTATION_REPORT.md`
- `docs/phase-2/GATE_2C_6_7_CONSOLIDATED_SECURITY_INTEGRATION_REPORT.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md`

### Implementation / tests (representative)

- `crates/rustora-security/src/{ca,node_identity,tls,enrollment,mtls_authn,worker_authz,audit}.rs`
- `crates/rustora-api/src/{enrollment_store,admin_credential_routes,revocation_cache,worker_routes,worker_authz}.rs`
- `crates/rustora-node-agent/src/{credentials,daemon,state}.rs`
- `tests/tests/gate2c6_wp{2,3,4,5,6}_*.rs`
- `tests/tests/gate2c6_wp7_consolidated_security.rs`

### Execution artifacts

- `tmp-wp268-linux-summary.txt`, `tmp-wp268-linux.log`, `tmp-wp268-linux-verify.sh`
- `tmp-wp268-win-life.txt`, `tmp-wp268-win-workspace.txt`, `tmp-wp268-win-workspace2.txt`, `tmp-wp268-win-clippy-ws.txt`

---

## 13. Exact files changed (WP 2C.6.8)

- `docs/phase-2/GATE_2C_6_FINAL_ACCEPTANCE_REPORT.md` (**new**)
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md` (final gate status)
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md` (P2-LIM-11 closure disposition)

No production Rust sources modified.

---

## 14. Remaining risks

1. Tracing-only audit may lose trails under process crash (L-01 / UD-2C6-05).
2. Existing TLS connections may continue until natural close after revoke (L-03).
3. True network-partition / TCP-kill behavior not lab-proven (L-04).
4. Windows full-workspace compile under memory pressure not demonstrated in this pass (L-05).
5. No background renewal — operators must drive renew/rotate (L-06).
6. Worker self-revoke policy undecided (UD-2C6-01).
7. ADR-027 remains Proposed — timer-only supersession is implemented behaviorally, but ADR acceptance is separate.

None of the above overturn the verified lifecycle security invariants for Gate 2C.6 closure **with limitations**.

---

## 15. Explicit Gate 2C.6 closure decision

**`GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`**

Gate 2C.6 is closed for certificate lifecycle acceptance under the limitations in §10–§11.  
**Stop condition:** do not start Phase 3 or any new implementation work package without explicit authorization.
