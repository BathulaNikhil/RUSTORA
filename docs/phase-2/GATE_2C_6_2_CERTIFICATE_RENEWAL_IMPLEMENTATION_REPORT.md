# RUSTORA — Gate 2C.6 WP 2C.6.2 Certificate Renewal Implementation Report

- **Gate / WP:** Gate 2C.6 — WP 2C.6.2 Certificate Renewal
- **Date:** 2026-12-07
- **Authority:** ADR-026 (Accepted); `PROPOSAL-2C6-RENEW-01` / `OVERLAP-01`; Gate 2C.5 accepted-with-limitations
- **Verdict:** **`WP_2C_6_2_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Implementation summary

Production renew path end-to-end:

1. Worker presents valid mTLS leaf → WP3/WP4 session + self-scope on `POST /api/v1alpha1/nodes/{name}/credentials/renew`.
2. Body is `csrPem` only (fresh PKCS#10 CSR). Identity is taken solely from the TLS session.
3. `EnrollmentService::renew_node_credentials` validates CSR (Gate 2C.2), rejects presenting-key reuse, CAS-updates enrollment + create-only issued certificate under `security.rustora.io`.
4. Prior serial is retained as `previous_serial_*` with default **300s** grace; `rotation_generation` increments.
5. Response returns public cert chain / CA bundle / serial / expiry metadata only — never a private key.
6. Mandatory WP6 audit fail-closed; post-commit audit failure → `IssuedPendingAudit` (previous serial remains grace-eligible).

**Renewal approval policy (authoritative for this WP):** authenticated `Issued` workers receive automatic CA signing (`ADR-023` §3.5 + `PROPOSAL-2C6-RENEW-01`). `UD-2C6-02` (optional admin-approval overlays) remains unresolved and was **not** invented.

**Not started:** WP 2C.6.3 rotation/file promote, 2C.6.4 admin revoke, 2C.6.5 revocation cache, 2C.6.6 expiry/re-enrollment, 2C.6.7+, 2C.6.8.

---

## 2. Exact source files created or modified

| Path | Change |
| :--- | :--- |
| `crates/rustora-security/src/enrollment.rs` | `previous_serial_*`, `rotation_generation`, grace constants, `assert_renewable` / `accepts_serial_for_mtls` |
| `crates/rustora-security/src/mtls_authn.rs` | Grace/previous-serial eligibility; `AuthenticatedNodeSession::for_tests_renew` |
| `crates/rustora-security/src/worker_authz.rs` | `WorkerSelfOperation::RenewCredentials` |
| `crates/rustora-security/src/lib.rs` | Export renew grace constants |
| `crates/rustora-api/src/enrollment_store.rs` | `renew_node_credentials` + atomic commit / ambiguous recovery / audits + unit tests |
| `crates/rustora-api/src/worker_routes.rs` | Production renew handler + response contract |
| `crates/rustora-api/src/worker_authz.rs` | Classify `POST …/credentials/renew` |
| `crates/rustora-api/src/lib.rs` | Export renew request/response types |
| `api/openapi/v1alpha1/platform.openapi.yaml` | Renew docs + `RenewNodeCredentialResponse` + error codes |
| `tests/tests/gate2c6_wp2_certificate_renewal.rs` | **Created** — real etcd + rustls mTLS renew tests |
| `tests/tests/gate2c5_*.rs` / `gate2c_*.rs` | EnrollmentRecord field compat + clippy allow hygiene |
| `docs/architecture/adrs/ADR-026-…md` | Status → Accepted; renew approval baseline clarified |
| `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md` | Renew evidence status |
| `docs/phase-2/GATE_2C_6_2_CERTIFICATE_RENEWAL_IMPLEMENTATION_REPORT.md` | **This report** |

---

## 3. Request / response contract

**Request** (`RenewNodeCredentialRequest`):

```json
{ "csrPem": "<PKCS#10 PEM>" }
```

**Response** (`RenewNodeCredentialResponse`, camelCase):

- `enrollmentId`, `nodeName`, `nodeUid`, `state`
- `certificatePem` (chain), `caCertificatePem`, `serialHex`, `expiresAtUnix`
- `previousSerialHex`, `previousSerialValidUntilUnix`, `rotationGeneration`

No private key fields. Material withheld unless `state == ISSUED`.

---

## 4. etcd schema and transaction behavior

**Namespace:** `security.rustora.io` only (enrollments / issuedcertificates / revocations).

**EnrollmentRecord extensions** (serde-default compatible with Gate 2C.3–2C.5 records):

- `previousSerialHex`, `previousSerialValidUntilUnix`, `rotationGeneration`

**Atomic renew txn:**

1. `ModRevisionEquals(enrollment)`
2. `KeyNotExists(issuedcertificates/<new>)`
3. `KeyNotExists(revocations/<new>)`
4. Put updated enrollment + new `IssuedCertificateRecord`

**Idempotency:** same CSR SPKI already active → return current material without new serial.  
**Concurrency:** revision mismatch → `409 Conflict`.  
**Ambiguous Timeout/Unavailable:** re-read; succeed only if new serial already committed; never blind re-issue.  
**Serial collision:** retry with fresh CSPRNG serial while enrollment revision unchanged (max 3).

---

## 5. Security enforcement

| Control | Behavior |
| :--- | :--- |
| Authn | Verified mTLS + etcd directory/revocation point-get (Gate 2C.5) |
| Authz | Path `{name}` must match session; cross-node → 403 |
| Identity | Never from headers/body/query |
| Fresh key | CSR SPKI ≠ presenting leaf SPKI |
| CSR profile | Gate 2C.2 `validate_node_csr` |
| TTL | CA policy only (`requested_ttl_secs: None`) |
| Fail-closed | etcd/audit/CA/revocation unavailability |

---

## 6. Audit coverage

| Event | Outcome |
| :--- | :--- |
| Renewal requested | Allowed / `RequestReceived` |
| Validation rejected (CSR/size/reuse) | Denied |
| Authorization / renewable check failed | Denied |
| Concurrent conflict | Denied |
| Persistence / CA / ambiguous etcd | Failed |
| Renewal succeeded | Allowed |
| Post-commit audit failure | Failed + `IssuedPendingAudit` |

Schema/redaction: existing WP6. Durability remains tracing-only.

---

## 7. Test commands and results (Windows)

Toolchain: `cargo +1.100.1-x86_64-pc-windows-gnu` (mingw host; MSVC `link.exe` unavailable).

| Command | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **PASS** |
| `cargo deny check` | **PASS** (advisories/bans/licenses/sources ok) |
| `cargo test -p rustora-api renew_` | **PASS** 4/4 |
| `cargo test -p rustora-security --lib` | **PASS** 53/53 |
| `cargo test -p rustora-integration-tests --test gate2c6_wp2_certificate_renewal -- --include-ignored` | **PASS** 5/5 (real etcd 3.5.17 + rustls) |
| Gate 2C.5 wp3 + wp5 `--include-ignored` | **PASS** 4+5 |

**Linux / Ubuntu 24.04.1:** not executed in this environment (WSL present is Kali Rolling, not Ubuntu 24.04.1). Linux results: **not claimed**.

Full `cargo test --workspace` was not exhaustively serialized in this report beyond the suites above; renew + Gate 2C.5 regression evidence above is authoritative for this WP.

---

## 8. Acceptance matrix (renew subset)

| ID | Status |
| :--- | :--- |
| T-REN-01 | **PASS** (integration) |
| T-REN-02 | **PASS** (integration) |
| T-REN-03 | **PASS** (integration) |
| T-REN-04 | **PASS** (integration) |
| T-REN-05 | **LIMITATION** — expired leaf denied by authenticator before renew; dedicated short-TTL renew case not newly instrumented here |
| T-REN-06 | **PASS** (no caller TTL field; CA `requested_ttl_secs: None`) |
| T-REN-07 | **PASS** (integration) |
| T-REN-08 | **PASS** (create-only KeyNotExists + unit collision retry path) |
| T-REN-09 | **PASS** (unit post-commit audit failure) |
| T-REN-10 | **PASS** (unit key-reuse rejection) |
| T-ROT-01 (grace auth) | **PASS** (integration heartbeat 501 with old cert after renew) |
| T-ROT-02+ / revoke / cache / agent | **OUT OF SCOPE** (later WPs) |

---

## 9. Remaining risks and limitations

1. Tracing-only audit durability (WP6 / UD-2C6-05).
2. Grace-end supersession revoke not implemented (later WP).
3. Agent credential file rotation not implemented (WP 2C.6.3).
4. `UD-2C6-02` admin renew-approval overlays not implemented.
5. Dedicated expired-leaf renew API case (T-REN-05) relies on authenticator expiry deny.
6. Linux Ubuntu 24.04.1 validation not run.

---

## 10. Compatibility

- Gate 2C.1–2C.5 APIs preserved; enrollment JSON remains forward-compatible via serde defaults.
- No `nodes.rustora.io` keys introduced.
- No subsequent work package started.
