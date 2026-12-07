# RUSTORA — Gate 2C.5 WP3 ClientCertAuthenticator Report

- **Gate / WP:** Gate 2C.5 — WP3 `ClientCertAuthenticator` and Worker Identity Authentication
- **Date:** 2026-12-07
- **Authority:** `WP0_ACCEPTED`, `WP1_ACCEPTED_WITH_LIMITATIONS`, `WP2_ACCEPTED_WITH_LIMITATIONS`, `ADR-025`
- **WP3 verdict:** **`WP3_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Architecture inspected

| Artifact | Notes |
| :--- | :--- |
| `ADR-025`, ADR-020/023 Amendment A | Point-get revocation; directory = IssuedCertificateRecord + enrollment |
| Gate 2C.5 design docs + WP1/WP2 reports | OptionalVerified + `PeerClientCertificate` prerequisites |
| Gate 2C.3/2C.4 enrollment + acceptance matrix | etcd key layout, enrollment states, issuance records |
| `rustora-security` `node_identity.rs` / `tls.rs` / `enrollment.rs` | `verify_node_certificate_der`, peer extension, eligibility |
| `rustora-api` `enrollment_store.rs` / `server.rs` | Directory/revocation point-get; TLS inject remains WP2 |
| `rustora-state` etcd client | Existing `StateStore` get/put/transact; no second client |
| Cargo.lock | Locked deps; `async-trait` already workspace-pinned |

No new certificate registry. No HTTP worker route mounts (WP5). No self-scope middleware (WP4). No `EtcdRevocationCache` (Gate 2C.6).

---

## 2. Certificate identity validation reused

**Function:** `verify_node_certificate_der` (Gate 2C.2 / `node_identity.rs`).

**Authenticator call:** leaf DER from trusted `PeerClientCertificate` + issuing intermediate CA DER + `now_unix`. Expected identity is **not** taken from the caller; identity is parsed from the certificate, then bound to etcd records.

| Layer | Checks |
| :--- | :--- |
| **TLS (WP1)** | Chain trust to configured client CA; handshake reject for foreign/expired/invalid presented certs |
| **`verify_node_certificate_der` (WP3)** | CN `system:node:<name>`, O=`system:nodes`, SPIFFE URI, RFC1123 name, UUIDv4 UID, validity window, CA=false, ClientAuth EKU, DigitalSignature KU, issuer signature vs issuing CA DER, critical extensions, SPKI binding, serial constraints |
| **Directory / enrollment / revocation (WP3)** | Issued record binding, enrollment `Issued`-only eligibility, fail-closed revocation point-get |

A verified TLS peer certificate alone is **not** sufficient for worker authentication.

---

## 3. `ClientCertAuthenticator` design

**Owner:** `rustora-security::mtls_authn`

**Inputs:** `request_id`, `Option<&PeerClientCertificate>`, `now_unix`.

**Flow (fail closed):**

1. Missing peer → deny (`missing_peer_certificate`).
2. `verify_node_certificate_der`.
3. `RevocationLookup::status(serial)` — only `NotRevoked` continues.
4. `WorkerCertificateDirectory::get_issued_certificate(serial)`.
5. Bind issued record to verified leaf (serial, node name/UID, SPKI, validity window).
6. Load enrollment by issued `enrollment_id`; require eligibility + serial/material consistency.
7. Emit Allowed audit; return `AuthenticatedNodeSession`.

**Boundaries:** Security validation + typed session in `rustora-security`; etcd orchestration via traits implemented by `EnrollmentService` in `rustora-api`. No etcd dependency added to node-agent.

---

## 4. Certificate directory lookup

**Source of truth:** existing `IssuedCertificateRecord` + `EnrollmentRecord` in etcd.

**Keys (unchanged Gate 2C.3 conventions via `Keyspace::resource_key`):**

- Issued: `security.rustora.io` / `issuedcertificates` / `<serial_hex>`
- Enrollment: `security.rustora.io` / `enrollments` / `<enrollment_id>`
- Revocation: `security.rustora.io` / `revocations` / `<serial_hex>`

**Lookup:** deterministic point-get by serial (no unbounded scan). Authentication never creates/overwrites records. Missing / mismatched / inconsistent records deny.

---

## 5. Enrollment eligibility rules

`EnrollmentState::is_eligible_for_worker_mtls_auth()` → **`Issued` only**.

Denied (non-exhaustive): `Pending`, `Rejected`, `Revoked`, `IssuedPendingAudit`, missing enrollment, enrollment identity ≠ peer, missing/mismatched `issued_serial_hex`, missing committed cert chain/CA bundle fields.

Enrollment approval workflow unchanged. No Gate 2D register/heartbeat behavior.

---

## 6. `RevocationLookup` implementation

**Trait:** `RevocationLookup` in `rustora-security` with `RevocationStatus::{NotRevoked, Revoked}`.

**Adapter:** `EnrollmentService` → `get_revocation_payload` point-get:

| Successful get | Decision |
| :--- | :--- |
| Key absent | `NotRevoked` |
| Key present (any payload) | `Revoked` |
| Transport / timeout / store error | `Err` → auth deny (`Unavailable`) |

Schema note: Gate 2C.3 create-only serial domain treats revocation **key presence** as authoritative. Missing key after a **successful** get is non-revoked; lookup failure is never mapped to non-revoked. No watches, cache, compaction recovery, or revoke handlers (Gate 2C.6).

---

## 7. `AuthenticatedNodeSession`

Strongly typed, not deserializable from HTTP. Fields: `Principal` (`WorkerNode`), `NodeIdentity`, `serial_hex`, `public_key_sha256_hex`, `enrollment_id`, timestamps. Safe `Debug` (no PEM/DER dump). Not constructible as cluster admin / OIDC admin.

---

## 8. Authentication error model

Internal reason codes (audit): missing peer, invalid identity, unknown serial, directory mismatch, enrollment missing/ineligible, revoked, revocation/directory unavailable, audit failure.

External surface: sanitized `Unauthenticated` / `Unavailable` without etcd keys, existence oracles, PEMs, tokens, or parsing internals.

No permissive auth cache.

---

## 9. Audit behavior

Uses existing `AuditSink` / `AuditEvent`. Success → `Allowed` (`worker_mtls_authenticated …`). Denials → `Denied` (`worker_mtls_denied:<reason>`). Audit sink failure fails closed (deny).

**Remaining WP6 work:** complete worker endpoint audit routing, authz-stage events, route-level audit correlation for mounted worker APIs — **not** done in WP3.

---

## 10. Security findings and remediation

| Finding | Severity | Remediation |
| :--- | :--- | :--- |
| TLS peer alone must not authenticate | Critical (design) | Directory + eligibility + revocation required — implemented |
| Header/body identity spoof | High | Authenticator has no header/body channel; tested irrelevant |
| Revocation unavailable → allow | Critical | Fail closed to Unavailable |
| `IssuedPendingAudit` authenticate | High | Explicitly ineligible |
| Audit failure → allow | High | Fail closed |

No Critical/High open defects in WP3 scope after remediation.

---

## 11. Exact files changed (WP3)

| File | Change |
| :--- | :--- |
| `crates/rustora-security/src/mtls_authn.rs` | **New** authenticator, traits, session, unit tests |
| `crates/rustora-security/src/lib.rs` | Export WP3 types |
| `crates/rustora-security/src/enrollment.rs` | `is_eligible_for_worker_mtls_auth` |
| `crates/rustora-api/src/enrollment_store.rs` | `get_revocation_payload`; `WorkerCertificateDirectory` + `RevocationLookup` impls |
| `crates/rustora-api/Cargo.toml` | `async-trait` (trait impls) |
| `tests/tests/gate2c5_wp3_client_cert_authenticator.rs` | **New** real etcd + real rustls authn suite |
| `docs/phase-2/GATE_2C_5_WP3_CLIENT_CERT_AUTHENTICATOR_REPORT.md` | This report |
| `docs/phase-2/GATE_2C_5_IMPLEMENTATION_PLAN.md` | WP3 status |
| `docs/phase-2/GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | WP3 evidence notes |
| `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` | WP3 status / SEC rows |

---

## 12. Test commands and results

**Platform:** Windows 10 (`win32 10.0.26300`)  
**Toolchain:** `cargo`/`rustc` **1.100.1**, override target via `+stable-x86_64-pc-windows-gnu` (MSVC `link.exe` unavailable)  
**etcd:** **3.5.17** at `http://127.0.0.1:2379`  
**PROTOC:** vendored win32 `protoc`  
**Locked:** `--locked`

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check` | 0 | PASS |
| `clippy -p rustora-security -p rustora-api -p rustora-core -p rustora-state --all-targets --locked -- -D warnings` | 0 | PASS |
| `cargo +stable-x86_64-pc-windows-gnu deny check` | 1 | **advisories FAILED** (pre-existing `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`; bans/licenses/sources ok) |
| `cargo test -p rustora-security --lib --locked` | 0 | **43 passed**; 0 failed; 0 ignored (includes **5** `mtls_authn` unit tests) |
| `cargo test -p rustora-state --lib --locked` | 0 | **4 passed** |
| `cargo test -p rustora-api --lib --locked` | 0 | **13 passed** |
| `cargo test -p rustora-security --lib tls::tests --locked` | 0 | **12 passed** (WP1 regression) |
| `cargo test -p rustora-integration-tests --test gate2c5_wp2_peer_certificate --locked` | 0 | **8 passed** (WP2 regression) |
| `cargo test … --test control_plane_api_security_events tls_mtls_http_server --locked` | 0 | **1 passed** (Required-mode regression) |
| `cargo test … --test gate2c_enrollment_approval --locked -- --include-ignored --test-threads=1` | 0 | **6 passed** |
| `cargo test … --test gate2c_bootstrap_enrollment --locked -- --include-ignored --test-threads=1` | 0 | **9 passed** |
| `cargo test … --test gate2c5_wp3_client_cert_authenticator --locked -- --include-ignored --test-threads=1` | 0 | **4 passed** |
| `cargo test --workspace --locked` | 0 | **116 passed**; 0 failed; **27 ignored** (ignored = live-etcd suites not auto-run) |

### WP3 integration coverage

| Test | Maps to | Result |
| :--- | :--- | :---: |
| `real_etcd_authenticates_valid_issued_worker` | A / T-AUTH-01 / T-AUD-01 | PASS |
| `real_etcd_denies_unknown_revoked_and_pending_audit` | C/D/E / T-AUTH-02/05 / T-REV | PASS |
| `real_tls_handshake_peer_cert_authenticates_via_etcd` | A + live rustls leaf → authn | PASS |
| `real_etcd_forged_headers_irrelevant_to_authenticator_identity` | F (authenticator has no header channel) | PASS |

Unit suite additionally covers missing peer, revocation unavailable, audit fail-closed, unknown serial, `IssuedPendingAudit`.

---

## 13. Windows / Linux status

| Platform | Status |
| :--- | :--- |
| Windows (gnu toolchain) | **Verified** (commands above) |
| Ubuntu / WSL | **Not verified** — WSL has no `cargo`/`rustc` (`which` empty). Not silently installed. |

Do not claim Linux verification from Windows results.

---

## 14. Known limitations

1. Linux WP3 re-run blocked (no WSL Rust toolchain).
2. Pre-existing `cargo deny` advisory failures (not introduced by WP3).
3. Authenticator is library + etcd adapters; **not** mounted as Axum middleware (WP4) and **no** worker routes (WP5).
4. HTTP 401/403 end-to-end on OpenAPI worker paths deferred to WP4–WP5.
5. Full WP6 audit routing for worker endpoints deferred.
6. Gate 2C.6 revocation watch/cache/compaction/handlers not implemented (by design).
7. No positive authentication result cache (by design / ADR-025).

---

## 15. WP4 dependencies

WP4 must:

1. Consume `AuthenticatedNodeSession` from middleware after `ClientCertAuthenticator`.
2. Enforce node self-scoping / deny cross-node and admin privilege inheritance.
3. Preserve OIDC admin RBAC unchanged on admin routes.
4. Map sanitized auth errors to HTTP without leaking security oracles.
5. Not weaken revocation/directory fail-closed semantics.

**Do not start WP4 until explicitly authorized.**

---

## Distinction (required)

- **WP1/WP2:** Transport verification + trusted peer DER extension.
- **WP3:** Application identity validation + etcd directory + fail-closed revocation → `AuthenticatedNodeSession`.
- **WP4+:** Authorization middleware, route mounts, complete audit wiring, Gate acceptance.

---

## Final WP3 verdict

**`WP3_ACCEPTED_WITH_LIMITATIONS`**

Real rustls peer certificates, real etcd issued/enrollment/revocation point-gets, fail-closed revocation evaluation, and successful `AuthenticatedNodeSession` creation are demonstrated on Windows. Limitations: no Linux re-run; pre-existing deny advisories; no WP4 middleware / WP5 mounts / WP6 full audit / Gate 2C.6 cache.
