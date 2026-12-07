# RUSTORA — Gate 2C.6 WP 2C.6.3 Certificate Rotation Implementation Report

- **Gate / WP:** Gate 2C.6 — WP 2C.6.3 Certificate Rotation
- **Date:** 2026-12-07
- **Authority:** ADR-026 (`OVERLAP-01`, `ROTATE-01`); ADR-027 (Proposed — timer-only grace / closes `UD-2C6-04` for this gate)
- **Verdict:** **`WP_2C_6_3_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Implementation summary

Production rotation lifecycle after WP 2C.6.2 renew:

1. **Delivery** — Authenticated `GET /api/v1alpha1/nodes/{name}/credentials` returns public issued material only (chain, CA bundle, serials, generation). Identity from mTLS session; self-scope + enrollment binding; idempotent; triggers grace completion when due.
2. **Staging / activation (worker)** — `CredentialManager` validates leaf (or leaf-first chain), proves private-key/SPKI match, stages `.next` files, journals `Staged` → `Promoting` → `Activated`, promotes via `.prev` backups, recovers on daemon/preflight startup.
3. **Bounded overlap** — Previous serial remains mTLS-eligible only while `now < previous_serial_valid_until_unix` (default 300s from renew).
4. **Grace supersession** — Timer-only (`ADR-027`): when server time reaches the deadline, create-only `RevocationRecord` (`rotation_grace_superseded`) + clear `previous_*` under CAS/`KeyNotExists`. Idempotent. Old serial fails closed thereafter.
5. **Confirmation RPC** — **Not implemented.** ADR-027 selects timer-only grace end; inventing an unbound confirm protocol is forbidden. Local activation proof is journal + file promote + subsequent mTLS with the new leaf.

**Not started:** WP 2C.6.4 admin revoke, 2C.6.5 revocation cache/watch, 2C.6.6 expiry/re-enroll, 2C.6.7+, 2C.6.8.

---

## 2. Exact changed files

| Path | Change |
| :--- | :--- |
| `docs/architecture/adrs/ADR-027-rotation-confirmation-timer-only.md` | **Created** — Proposed timer-only grace (closes `UD-2C6-04` for Gate 2C.6) |
| `docs/architecture/adrs/README.md` | Indexed ADR-027 |
| `crates/rustora-security/src/enrollment.rs` | `previous_grace_elapsed`, `RevocationRecord::rotation_grace_superseded` |
| `crates/rustora-security/src/worker_authz.rs` | `WorkerSelfOperation::GetCredentials` |
| `crates/rustora-security/src/lib.rs` | Export revocation helpers as needed |
| `crates/rustora-api/src/enrollment_store.rs` | `deliver_current_credentials`, `complete_rotation_grace_if_due`, unit tests |
| `crates/rustora-api/src/worker_routes.rs` | Production `GET …/credentials` |
| `crates/rustora-api/src/worker_authz.rs` | Classify GET credentials |
| `api/openapi/v1alpha1/platform.openapi.yaml` | Document GET credentials |
| `crates/rustora-node-agent/src/credentials.rs` | **Created** — staging, validation, journal, promote, recovery |
| `crates/rustora-node-agent/src/lib.rs` | Export credential manager |
| `crates/rustora-node-agent/src/daemon.rs` | `recover_on_startup` during initialize |
| `crates/rustora-node-agent/Cargo.toml` | `rcgen` / `ring` for SPKI proof |
| `apps/rustora-agent/src/main.rs` | Preflight runs credential journal recovery |
| `tests/Cargo.toml` | Depend on `rustora-node-agent` |
| `tests/tests/gate2c6_wp3_certificate_rotation.rs` | **Created** — real etcd + rustls + FS/agent tests |
| `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md` | Rotation evidence |
| `docs/phase-2/GATE_2C_6_3_CERTIFICATE_ROTATION_IMPLEMENTATION_REPORT.md` | **This report** |

---

## 3. State machine and persistence

### Control plane (etcd authoritative)

| State | Representation |
| :--- | :--- |
| Active cert | `EnrollmentRecord.issued_serial_hex` + issued PEM fields (`Issued`) |
| Replacement issued | Same pointer after renew; `rotation_generation++`; `previous_serial_*` set |
| Delivered | Idempotent GET of current issued material (no separate “delivered” key — delivery is read of authoritative record) |
| Previous in grace | `previous_serial_hex` + `previous_serial_valid_until_unix`; `accepts_serial_for_mtls` |
| Previous superseded | Create-only `revocations/<serial>` + cleared `previous_*` |
| Failed / recovery | Fail-closed on CAS conflict / etcd unavailable; no generation rollback |

### Worker-local (recoverable, non-authoritative)

| Phase | Meaning |
| :--- | :--- |
| `Idle` | No in-flight promote |
| `Staged` | `.next` key/cert validated + journaled |
| `Promoting` | Live rewrite in progress; `.prev` backups exist |
| `Activated` | Promote verified; next startup collapses to `Idle` retaining generation/serials |

---

## 4. Delivery and confirmation protocol

### Delivery

- **Authn:** Verified worker mTLS (Gate 2C.5).
- **Authz:** Self-scope `GetCredentials`; path `{name}` must match session node name.
- **Binding:** Session enrollment UID/name/serial eligibility via `accepts_serial_for_mtls`.
- **Body:** Public material only (`RenewNodeCredentialResponse` shape). Never private key.
- **Side effect:** `complete_rotation_grace_if_due` before read.
- **Idempotent:** Repeated GET returns current issued record.

### Confirmation

- **ADR-027 / PROPOSAL-2C6-CONFIRM-01:** Timer-only grace end. **No confirm RPC** in WP 2C.6.3.
- Worker activation is proven locally (journal + promote) and operationally by mTLS with the new leaf during/after overlap.

---

## 5. Credential staging and activation algorithm

1. Generate fresh key + CSR on worker (renew); keep private key local.
2. Persist renew/GET public PEM + local key via `stage_replacement`:
   - Extract first leaf PEM from chain if needed.
   - Verify profile / identity / SPIFFE / serial / SPKI match.
   - Atomic-write `node-key.next.pem` / `node-cert.next.pem`.
   - Journal `Staged`.
3. `activate_staged`:
   - Re-check key/cert match.
   - Journal `Promoting`.
   - Backup live → `.prev`.
   - Write live key then live cert (single-file atomic writes).
   - Verify live pair; on failure restore `.prev`.
   - Remove `.next`; journal `Activated`.
4. Startup `recover_on_startup`:
   - `Staged` → discard `.next`, idle (re-renew/re-stage).
   - `Promoting` → if live pair valid → Activated→Idle; else restore `.prev`.
   - Corrupt journal → fail closed.

---

## 6. Filesystem durability assumptions

- **POSIX:** Single regular-file rename within one directory is atomic; multi-file sets recovered via journal + `.prev`.
- **Windows/NTFS:** Same protocol; permission bits and parent-directory fsync are **best-effort** (shared with Gate 2B checkpoint).
- Supported layout under agent `state_dir` (`0700` on Unix): live / `.next` / `.prev` / `rotation-journal.json`.
- Symlinks rejected; owner-only private writes via existing `atomic_write_private_bytes`.

---

## 7. Crash recovery analysis

| Failure point | Recovery |
| :--- | :--- |
| Before staging | Live unchanged |
| After staging, before promote | Discard `.next`; live kept; re-fetch/renew |
| Mid-promote (torn live) | Restore `.prev` if live mismatch; else complete as Activated |
| After activate, before next GET | Live new cert; grace covers old until timer revoke |
| Lost delivery HTTP response | Idempotent GET |
| Lost renew response | Ambiguous renew fail-closed (WP 2C.6.2); no blind retry |
| etcd down / CAS conflict | Fail closed; concurrent grace completion re-reads + create-only revoke |
| Corrupt journal | Fail closed |
| Old local file after supersession | Authn denies revoked serial |
| Grace elapsed while offline | Supersession on next CP touch; old leaf cannot reconnect |

---

## 8. Grace-period and supersession

- Server-authoritative `Timestamp::now()` only.
- Overlap not extended by polling/delivery.
- Exact previous serial + generation recorded on revoke payload.
- Create-only revocation; never resurrect superseded serial.
- Old cert not revoked at renew time (except future emergency admin revoke in 2C.6.4).

---

## 9. Audit event coverage

Mandatory WP6 `AuditSink` (fail-closed) for:

- Credential delivery requested / succeeded / denied
- Grace deadline reached
- Previous certificate superseded
- (Renew audits remain from WP 2C.6.2)

Worker local stage/activate emits structured tracing (no private key material). Durable audit storage remains tracing-only (known Gate limitation).

HTTP route metrics cover GET/POST credentials with bounded labels (method/route/status).

---

## 10. Test evidence

### Unit

| Suite | Result |
| :--- | :--- |
| `rustora-node-agent` `credentials::*` | **6/6 PASS** (stage/activate, staged discard, promote recovery, mismatch, corrupt journal) |
| `rustora-api` `deliver_credentials_*` / `grace_completion_*` | **PASS** |
| `rustora-security` lib | **53/53 PASS** |

### Real etcd + rustls + FS (`--include-ignored`)

| Test | Result |
| :--- | :--- |
| `t_rot_grace_supersession_revokes_previous_serial` | PASS |
| `t_rot_delivery_and_agent_activate` | PASS |
| `t_rot_old_cert_accepted_during_grace` | PASS |
| `t_rot_old_cert_rejected_after_grace_supersession` | PASS |
| `t_rot_cross_node_delivery_rejected` | PASS |
| Gate 2C.6.2 renew suite | 5/5 PASS |
| Gate 2C.5 WP3/WP5/WP7 regression | 4+5+2 PASS |

### Quality gates (Windows)

| Check | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | PASS |
| `cargo deny check` | PASS (advisories/bans/licenses/sources ok) |

### Platform

| Platform | Evidence |
| :--- | :--- |
| **Windows** (win32 10.0.26300, `1.100.1-x86_64-pc-windows-gnu`, etcd **3.5.17**) | Executed as above |
| **Ubuntu 24.04.1** | **Not available** in this environment — **not claimed** |

### Ignored tests

All `gate2c6_wp3_*` and other Gate 2C etcd suites remain `#[ignore]` by default (require live etcd); executed here with `--include-ignored` against local etcd 3.5.17.

---

## 11. Security findings

- No private keys on control plane delivery path.
- Cross-node delivery rejected (403).
- Superseded serials revoked create-only; authn fails closed.
- Generation monotonic via renew path; no rollback API.
- Confirm RPC not invented; timer-only supersession explicit in ADR-027.
- Symlink / corrupt journal / key-cert mismatch fail closed on worker.

---

## 12. Remaining limitations and risks

1. **ADR-027 Proposed** — Principal Architect should formally Accept; implementation proceeds under ADR-026 `OVERLAP-01`.
2. **No rotation-confirm RPC** — intentional; optional future ADR may add authenticated confirm.
3. **No background renew/activate daemon loop** — APIs + startup recovery shipped; scheduled renew client orchestration is not a separate always-on controller in this WP.
4. **Windows FS durability best-effort** vs Linux preferred for Agent-FS claim.
5. **Ubuntu 24.04.1** validation not run here.
6. **Tracing-only audit durability** unchanged.
7. **`.prev` retention** after activate kept for recovery across grace; cleanup policy after supersession may be tightened later.
8. Admin revoke / EtcdRevocationCache / expiry re-enroll deferred to WP 2C.6.4–2C.6.6.

---

## 13. Acceptance matrix mapping

See updated `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md` §3 (T-ROT-01…06) and §9 (`UD-2C6-04` → ADR-027).

---

## 14. Final verdict

**`WP_2C_6_3_ACCEPTED_WITH_LIMITATIONS`**

Replacement credentials are delivered over authenticated mTLS, validated and durably activated by the real worker credential manager, and previous serials become unusable after the approved bounded overlap via timer-only create-only revocation — with ADR-027 documenting the confirm-RPC deferral and platform/audit limitations listed above.
