# RUSTORA — Gate 2C.6 WP 2C.6.4 Certificate Revocation Implementation Report

- **Gate / WP:** Gate 2C.6 — WP 2C.6.4 Certificate Revocation
- **Date:** 2026-12-07
- **ADR lock:** `ADR-028` (**Accepted with Conditions**)
- **Coding authorization:** Explicit user authorization for WP 2C.6.4 production implementation
- **Verdict:** **`WP_2C_6_4_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Executive summary

Administrator certificate revocation is implemented as production functionality: typed immutable v2 `AdminRevocationRecord` writes, exact-match `Action::Revoke` RBAC on `security.rustora.io/nodecredentials/{name}`, Bearer `POST …/credentials/revoke` with mandatory `Idempotency-Key`, create-only etcd persistence under `security.rustora.io/revocations/cluster/{serial}`, Emergency/Compromised forced previous-in-grace revoke, WP6 audit fail-closed integration, and real etcd 3.5.17 + rustls/mTLS enforcement evidence on Windows and Ubuntu 24.04.1.

Existing v1 rotation-grace records remain immutable and readable. ADR-027 remains **Proposed**. WP 2C.6.5+ were **not started**.

---

## 2. ADR-028 condition → code / test mapping

| ADR-028 decision / condition | Implementation | Tests |
| :--- | :--- | :--- |
| **A Schema v2 + v1 compat** — v2 admin writes; v1 grace immutable; no migration; unknown versions fail closed for typed decode; authn uses **key presence** | `AdminRevocationRecord`, `ParsedRevocationRecord`, `parse_revocation_record_payload` in `crates/rustora-security/src/enrollment.rs`; v1 `RevocationRecord` unchanged; authn path unchanged (presence ⇒ Revoked) | Unit `parses_v1_and_v2_revocation_records_and_rejects_unknown`; mtls `denies_revoked_and_unavailable_revocation`; WP4 real etcd |
| **B RBAC `Action::Revoke`** — exact verb; Delete ≠ Revoke; resource `security.rustora.io/nodecredentials/{name}`; no auto-grant | `Action::Revoke` in `authz.rs`; `RbacAuthorizer` exact match; admin route `enforce_authn_authz(..., Action::Revoke, …)`; worker principals rejected | `rbac::delete_permission_does_not_imply_revoke`, `explicit_revoke_verb_allows_nodecredentials`; WP4 `t_rev_delete_does_not_imply_revoke_and_anonymous_denied` |
| **C Emergency** — same Revoke; force previous-in-grace for Emergency/Compromised; no auth bypass | `RevocationReasonCode::forces_previous_in_grace_revoke`; `RevocationSource::from_admin_reason`; store forces previous | WP4 `t_rev_emergency_forces_previous_in_grace` |
| **D API** — Bearer route + Idempotency-Key; identities from Principal + issued record | `admin_credential_routes.rs`; OpenAPI `platform.openapi.yaml` | WP4 admin/authz/idempotency tests |
| **E Lifecycle / connections** — deny next handshake/HTTP; **no TCP kill claim**; ADR-027 untouched | Documented; mTLS/HTTP 401 after revoke; no connection teardown API | WP4 `t_rev_admin_revoke_persists_and_rejects_mtls`; renew regression `t_ren_04_revoked_serial_cannot_renew` |
| **F Persistence** — create-only `KeyNotExists`; CAS enrollment; idempotent no overwrite; ambiguous re-read | `EnrollmentService::revoke_node_credentials` txn + conflict re-read; `revokeoperations` index | WP4 create/idempotent/conflict; store create-only tests |
| **Deferred** UD-2C6-01 / ADR-027 / WP 2C.6.5 / UD-2C6-05 | Explicitly not implemented | N/A |

---

## 3. Files created and modified (WP 2C.6.4 scope)

### Created
- `crates/rustora-api/src/admin_credential_routes.rs`
- `tests/tests/gate2c6_wp4_certificate_revocation.rs`
- `docs/architecture/adrs/ADR-028-certificate-revocation-schema-and-authorization.md` (prior decision lock)
- `docs/phase-2/GATE_2C_6_4_ADR_028_ARCHITECTURE_REVIEW_REPORT.md` (prior)
- `docs/phase-2/GATE_2C_6_4_CERTIFICATE_REVOCATION_IMPLEMENTATION_REPORT.md` (this file)

### Modified (primary)
- `crates/rustora-security/src/authz.rs` — `Action::Revoke`
- `crates/rustora-security/src/enrollment.rs` — v2 schema, reason/source enums, parse/validate
- `crates/rustora-security/src/lib.rs` — exports
- `crates/rustora-security/src/rbac.rs` — Revoke vs Delete tests / fixture notes
- `crates/rustora-api/src/enrollment_store.rs` — `revoke_node_credentials`, revoke operation keys
- `crates/rustora-api/src/rest.rs` / `lib.rs` — mount admin revoke route
- `api/openapi/v1alpha1/platform.openapi.yaml` — revoke operation + schemas
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md` (P2-LIM-11)

---

## 4. Final v2 schema (`AdminRevocationRecord`)

JSON camelCase; `schemaVersion = 2` required.

| Field | Required | Notes |
| :--- | :---: | :--- |
| `schemaVersion` | yes | Must be `2` |
| `serialHex` | yes | Validated serial |
| `nodeName` | yes | RFC1123; bound to issued record + path |
| `nodeUid` | yes | UUIDv4 from issued record |
| `enrollmentId` | yes | From issued record |
| `issuerSerialHex` | yes | From issued record |
| `spkiSha256Hex` | yes | 64 lowercase hex from issued record |
| `revokedAtUnix` | yes | Control-plane clock |
| `revokedBy` | yes | Authenticated principal subject (sanitized ≤128) |
| `revokedByKind` | yes | `PrincipalKind` |
| `reasonCode` | yes | Closed set; `RotatedSuperseded` not admin-selectable |
| `reasonDetail` | conditional | Required for `Other` |
| `source` | yes | `admin_api` \| `emergency_api` (admin path); grace uses v1 |
| `operationId` | yes | From `Idempotency-Key` (8..=128 printable) |
| `rotationGeneration` | no | From enrollment when known |

No private keys, tokens, or CSR secrets are stored.

---

## 5. Existing v1 compatibility

- WP 2C.6.3 `RevocationRecord` (`schemaVersion=1`, `reason=rotation_grace_superseded`) remains the writer for grace supersession.
- Admin revoke never rewrites v1 payloads to v2.
- Typed decode supports V1 and V2; unknown versions fail closed for admin inspect.
- Authn continues to treat **key presence** as revoked regardless of payload parse success.

---

## 6. RBAC Action / resource

- Verb: `Action::Revoke` (serde `revoke`)
- Resource: `api_group=security.rustora.io`, `resource=nodecredentials`, `name={node}`, cluster-scoped
- Exact verb match only; `Delete` does **not** imply `Revoke`
- Existing roles are **not** auto-granted `Revoke` (operators must add explicit verb)
- Worker mTLS principals cannot invoke the admin Bearer revoke route (`UD-2C6-01` deferred)

---

## 7. API contract

`POST /api/v1alpha1/nodes/{name}/credentials/revoke`

- Security: OIDC `bearerAuth` only
- Header: `Idempotency-Key` required (header wins over body `operationId`)
- Body: `serialHex`, `reasonCode`, optional `reasonDetail`, optional `revokePreviousInGrace` (default `true`; forced `true` for Emergency/Compromised)
- Response 200: `nodeName`, `revokedSerials[]`, `revokedAt` (RFC3339), `operationId`, `alreadyRevoked`
- Errors: 400 / 401 / 403 / 404 / 409 / 503 as ADR-028
- OpenAPI updated to match

---

## 8. Idempotency

- Index key: `security.rustora.io/revokeoperations/cluster/{operationId}`
- Same actor intent (same key + same serial/node) → consistent success; already-revoked → `alreadyRevoked=true` without payload mutation
- Same key + different serial/node → **409** conflict
- Survives process restart (etcd-backed)
- Conflict / ambiguous commit → authoritative re-read of revocation key before success; no blind retry that overwrites

---

## 9. etcd transaction semantics

- Namespace: `security.rustora.io` only
- Revocation key: `…/revocations/cluster/{serial_hex}`
- Create-only: `KeyNotExists(revocation)` (+ previous serial when forced/requested)
- Enrollment update: `ModRevisionEquals` CAS; clear `previous_*` when revoked; set `EnrollmentState::Revoked` when no remaining eligible serials
- Never overwrite/delete committed revocation records via ordinary APIs

---

## 10. mTLS authentication enforcement

Order preserved: TLS validate → identity → directory → **revocation check** → deny revoked / unavailable.

- New connections / next HTTP authn after revoke → **401**
- Established TCP/TLS sessions are **not** torn down by this WP (ADR-028; do not claim TCP kill)
- No revocation cache (WP 2C.6.5 deferred); point-get only
- Malformed/missing lookup never yields permissive `NotRevoked`

---

## 11. Renewal / rotation integration

- Revoked active serial cannot renew (`t_ren_04_revoked_serial_cannot_renew` regression PASS)
- Rotation grace v1 supersession suite still PASS (`gate2c6_wp3_certificate_rotation`)
- Emergency revoke of current forces previous-in-grace revoke while preserving history (create-only additional key; v1 records untouched)
- CAS/create-only prevents contradictory active+revoked success paths

---

## 12. Emergency revocation behavior

- Same `Action::Revoke` + Bearer authn; no bypass
- `reasonCode ∈ {Emergency, Compromised}` ⇒ `source=emergency_api` and `revokePreviousInGrace` forced true
- Previous serial requires issued-certificate SPKI/issuer binding; missing previous issued record ⇒ fail closed
- Audited with emergency note on commit

---

## 13. Audit coverage

Uses existing WP6 `AuditSink` interfaces (tracing-only durability; **UD-2C6-05 deferred**).

Emitted at least for: request received; authz deny (HTTP layer); invalid/missing serial; identity mismatch; commit success; duplicate idempotent; idempotency conflict; persistence failure; emergency/previous force note.

Sensitive material redaction preserved via existing audit sanitizers. Post-commit audit failure fails the HTTP success path without deleting committed revocation keys.

---

## 14. Real etcd / mTLS test evidence

### Windows (`1.100.1-x86_64-pc-windows-gnu`, etcd **3.5.17**)

| Suite | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | PASS |
| `cargo deny check` | PASS (advisories/bans/licenses/sources ok) |
| `cargo test -p rustora-security --lib` | **56 passed** |
| `cargo test -p rustora-api --lib` | **21 passed** |
| `gate2c6_wp4_certificate_revocation --include-ignored` | **4/4 PASS** |
| `gate2c6_wp2_certificate_renewal --include-ignored` | **5/5 PASS** (regression) |
| `gate2c6_wp3_certificate_rotation --include-ignored` | **5/5 PASS** (regression) |
| `cargo test --workspace` (non-ignored) | PASS; ignored etcd suites listed separately |

WP4 cases: admin revoke + mTLS 401 + idempotent replay; Delete≠Revoke + anonymous 401; Emergency forces previous; idempotency conflict 409.

### Linux (Ubuntu **24.04.1 LTS**, rustc 1.100.1, etcd **3.5.17** via WSL)

| Suite | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | PASS |
| `cargo test -p rustora-security --lib` | PASS |
| `cargo test -p rustora-api --lib` | PASS |
| `gate2c6_wp4_certificate_revocation --include-ignored` | **4/4 PASS** |
| `cargo clippy -p rustora-security -p rustora-api -p rustora-integration-tests --all-targets -- -D warnings` | PASS (after syncing Windows sources into Linux worktree) |

---

## 15. Windows / Linux results & ignored tests

- **Ignored tests:** integration suites marked `#[ignore = "requires live etcd server…"]` — including all four WP4 tests — are ignored under default `cargo test --workspace` and **must** be run with `--include-ignored` against live etcd. They **were executed** for this WP and passed on Windows and Ubuntu.
- Approximate ignored count under default workspace run: **~47** (pre-existing Gate 2C etcd suites + WP2/WP3/WP4).
- No ignored/skipped suite was counted as passing without execution.

---

## 16. Remaining risks and limitations

1. **No EtcdRevocationCache / watch** — point-get latency/availability until WP 2C.6.5 (`P2-LIM-11`).
2. **Tracing-only audit durability** — UD-2C6-05 deferred.
3. **Worker self-revoke** — UD-2C6-01 deferred; admin Bearer only.
4. **ADR-027** remains Proposed; no confirmation RPC.
5. **No TCP/TLS connection kill** — by ADR design; keep-alive may complete in-flight authorized work until next authn.
6. **`Action::Revoke` not auto-granted** to legacy ClusterRoles — operators must update bindings (ADR condition).
7. Not every adversarial edge in the mission checklist has a dedicated named integration test (e.g. dedicated post-commit audit-failure revoke unit); covered by shared audit fail-closed patterns + core WP4/etcd/mTLS evidence.
8. WP 2C.6.5–2C.6.8 **not started**.

---

## 17. Explicit non-claims

- WP 2C.6.5 revocation cache/watch — **not started**
- WP 2C.6.6 expiry/re-enrollment — **not started**
- WP 2C.6.7 consolidated security integration — **not started**
- WP 2C.6.8 final acceptance — **not started**
- Durable audit backend — **not started**
- ADR-027 acceptance / confirm RPC — **not done**

---

## 18. Final verdict

**`WP_2C_6_4_ACCEPTED_WITH_LIMITATIONS`**
