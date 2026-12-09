# RUSTORA — Gate 2C.6 WP 2C.6.6 Implementation Report

- **Gate / WP:** Gate 2C.6 — WP 2C.6.6 Certificate Expiry, Bootstrap Re-enrollment, Recovery
- **Date:** 2026-12-07
- **Normative:** `ADR-023` §3.5, `ADR-026` (`PROPOSAL-2C6-EXPIRY-01`), Gate 2C.3–2C.5, WP 2C.6.2–2C.6.5
- **Verdict:** **`WP_2C_6_6_ACCEPTED_WITH_LIMITATIONS`**
- **Explicit non-start:** WP 2C.6.7 and WP 2C.6.8 were **not started**. ADR-027 status unchanged (Proposed).

---

## 1. Source-to-implementation mapping

| Lifecycle invariant | Implementation | Tests |
| :--- | :--- | :--- |
| Expired leaf cannot authenticate | `verify_node_certificate_der` + `ClientCertAuthenticator` (`certificate_expired_or_not_yet_valid`) | `mtls_authn` unit; `t_exp_01` |
| Expired leaf cannot renew | Authn deny + `EnrollmentRecord::assert_renewable` + renew defense `session.not_after_unix` | enrollment unit; `t_exp_02` |
| Re-enroll via existing bootstrap + approval | `consume_bootstrap_token_and_enroll` + Gate 2C.3/2C.4 paths | `t_exp_03`, `t_exp_06` |
| Preserve `node_uid` on recovery | Submitter UID + `plan_node_identity_admission` CAS-retire same-UID expired Issued | `t_exp_03`, `t_exp_05` |
| No silent foreign UID / name squatting | Conflict until admin revoke of bound Issued | `t_exp_04` |
| Single-use bootstrap tokens | Existing token CAS consume | Gate 2C.3 + concurrent `t_exp_05` |
| Lost/corrupt local credentials | `CredentialManager::inspect_live_credentials` → bootstrap required | agent unit + `t_exp_agent_fs_*` |
| Revoked serial stays revoked | Revocation key immutable; authn revoke check | `t_exp_06` |
| Revocation cache unchanged | No cache API changes; expiry independent of cache | WP 2C.6.5 regression |

---

## 2. Expiry enforcement design

- Validity uses certificate `notBefore` / `notAfter` with **server** `now_unix` (`auth_now_unix` / request time).
- Exclusive end: `now >= not_after` denies (same as Gate 2C.2 leaf verify).
- Enforced on the authentication path itself — no background expiry monitor required.
- Audit reason code: `worker_mtls_denied:certificate_expired_or_not_yet_valid`.

---

## 3. Renewal / expiry interaction

- Valid Issued serial renews under WP 2C.6.2 rules.
- Expired presenting serial → Unauthenticated (`bootstrap re-enrollment is required`).
- Revoked / superseded / `IssuedPendingAudit` renew denials preserved.
- CA remains authoritative for TTL; no caller-supplied expiry.

---

## 4. Bootstrap re-enrollment protocol

Uses **existing** Gate 2C.3 token mint/consume and Gate 2C.4 approval (manual default; auto only under global policy + per-token grant):

1. Worker generates fresh key + CSR.
2. Admin mints single-use bootstrap token (digest-only persistence).
3. Worker submits `EnrollmentSubmitRequest` with **checkpoint `node_uid`**.
4. Control plane plans admission, consumes token, issues or pendings enrollment.
5. Old recoverable enrollment is CAS-retired to `Revoked` in the **same** transaction.

No new enrollment protocol or expiry grace period.

---

## 5. Node identity continuity

`plan_node_identity_admission`:

- Same name + live Pending → conflict (serialize concurrent recovery).
- Same name + Issued/IssuedPendingAudit + **foreign UID** → conflict (admin revoke required).
- Same name + same UID + recoverable (expired Issued / etc.) → retirees for atomic `Revoked` put.
- Same name + same UID + live unexpired Issued → conflict (renew or revoke).

Matching names alone never prove continuity — UID must match for recovery without admin reassignment.

---

## 6. Lost / corrupt credential recovery (worker)

`CredentialManager::inspect_live_credentials` classifies:

- Missing / Corrupt / KeyCertMismatch / ExpiredOrNotYetValid / IdentityMismatch / Ready

`WorkerDaemon::initialize` inspects after journal recovery and warns when bootstrap re-enrollment is required. Never invents a new `node_uid` (checkpoint remains authoritative locally; control plane remains cluster authority).

---

## 7. Offline recovery

Nodes offline past `notAfter` cannot authenticate or renew. They must obtain a new bootstrap token and re-enroll with the preserved UID. Revoked nodes remain blocked by immutable revocation records.

---

## 8. Concurrency and persistence

- Retiree `ModRevisionEquals` + token revision + `KeyNotExists` enrollment/cert keys in one txn.
- Concurrent same-UID recovery: exactly one winner (`t_exp_05`).
- Ambiguous commits continue to re-read authoritative state (existing Gate 2C.3/2C.4 patterns).

---

## 9. Revocation-cache integration

Expiry checks run in leaf verify before directory/revocation. Cache Healthy/degraded/point-get semantics from WP 2C.6.5 unchanged. Cache entries cannot resurrect expired or revoked certificates.

---

## 10. Audit coverage

| Event | Mechanism |
| :--- | :--- |
| Expiry auth deny | `mtls_authn` Denied reason |
| Renewal denied expired | renew path audit + authn |
| Re-enrollment identity reject | `re-enrollment identity continuity rejected` |
| Token/enrollment success/fail | existing enrollment audits |
| Local corrupt/missing | worker tracing warn (no secrets) |

Secrets (bootstrap token plaintext, private keys) are never logged. Durable audit backend still tracing-only (`UD-2C6-05`).

---

## 11. Failure and recovery behavior

Uncertain etcd / CA / revocation / audit states remain fail-closed. Partial recovery cannot leave two active Issued enrollments for the same recoverable identity.

---

## 12. Exact changed files (WP 2C.6.6)

- `crates/rustora-security/src/enrollment.rs` — expiry renew guard; recoverable helper; unit coverage
- `crates/rustora-security/src/mtls_authn.rs` — expiry deny reason (prior + unit)
- `crates/rustora-api/src/enrollment_store.rs` — admission planning; CAS retirees; renew notAfter defense
- `crates/rustora-node-agent/src/credentials.rs` — live credential inspect
- `crates/rustora-node-agent/src/daemon.rs` — startup inspect / reenroll warn
- `crates/rustora-node-agent/src/lib.rs` — exports
- `tests/tests/gate2c6_wp6_expiry_reenrollment.rs` — real etcd/mTLS/FS tests
- `docs/phase-2/GATE_2C_6_6_EXPIRY_REENROLLMENT_IMPLEMENTATION_REPORT.md`
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md`

---

## 13. Real etcd / mTLS / filesystem evidence

| Suite | Env | Result |
| :--- | :--- | :--- |
| `gate2c6_wp6_expiry_reenrollment` | etcd **3.5.17**, rustls, FS | See §14 |
| Agent `inspect_live_credentials` | real FS | PASS (unit) |
| Security enrollment state machine | unit | PASS |

Ignored integration tests require `--include-ignored` and live etcd; ignored skips are **not** counted as passes.

---

## 14. Windows / Linux results

### Windows (`1.100.1-x86_64-pc-windows-gnu`, etcd **3.5.17** native `.tools/etcd/etcd-v3.5.17-windows-amd64`)

| Command | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy -p rustora-security -p rustora-api -p rustora-node-agent -p rustora-integration-tests --all-targets -- -D warnings` | PASS |
| `cargo deny check` | PASS (`advisories/bans/licenses/sources ok`) |
| `cargo test -p rustora-api --lib` | **26 passed** |
| `cargo test -p rustora-node-agent --lib` | **22 passed** |
| `cargo test -p rustora-security --lib` | **57 passed** |
| `cargo test -p rustora-integration-tests --test gate2c6_wp6_expiry_reenrollment -- --include-ignored --test-threads=1` | **7 passed / 0 failed / 0 ignored** (executed with `--include-ignored`; real etcd + rustls + FS) |

### Ubuntu **24.04.1 LTS** (WSL `/root/rustora-linux-work`, rustc 1.100.1, etcd **3.5.17**)

Script: `tmp-wp266-linux-verify.sh` → `tmp-wp266-linux-summary.txt` / `tmp-wp266-linux.log` (executed on Linux before host WSL engine hang).

| Gate | Result |
| :--- | :--- |
| FMT | PASS |
| SEC / AGENT / API libs | PASS |
| `gate2c6_wp6_expiry_reenrollment --include-ignored` | **PASS** (`WP6\|0`; real etcd + rustls) |
| WP 2C.6.5 regression | **4/4 PASS** |
| CLIPPY (`-D warnings`) | Failed once on WP6 test lints (`cast_sign_loss`, `single_match_else`); both fixed in-tree. **Post-fix Linux clippy re-execution blocked:** host WSL/Docker Desktop engine hung (`wsl --shutdown` / Docker bootstrap fail). Windows clippy on the fixed sources is green. |

---

## 15. Remaining limitations

1. Durable audit still tracing-only (`UD-2C6-05`).
2. No background renewal controller (out of scope).
3. Lost **checkpoint** (not just credentials) yields a new local UID and requires admin revoke before name reassignment — by design (no silent identity invent).
4. Agent-FS mode bits remain best-effort on Windows (`P2-LIM-08`).
5. WP 2C.6.7 adversarial suite and WP 2C.6.8 gate close not started.

---

## 16. Security review findings

- No permissive expiry grace introduced.
- No dual authn path.
- Bootstrap single-use + digest-only persistence preserved.
- Foreign UID cannot inherit an Issued name without admin revoke.
- Revoked serials remain immutable and denied after successful re-enrollment of the node.
