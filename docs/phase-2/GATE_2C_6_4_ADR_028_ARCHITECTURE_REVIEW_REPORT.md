# RUSTORA — Gate 2C.6.4 ADR-028 Principal Architect Architecture Review Report

- **Date:** 2026-12-07
- **Reviewer role:** Principal Architect
- **Subject:** `docs/architecture/adrs/ADR-028-certificate-revocation-schema-and-authorization.md`
- **Verdict:** **`ADR_028_ACCEPTED_WITH_CONDITIONS`**
- **WP 2C.6.4 implementation:** **Not authorized** by this review (await explicit coding authorization)
- **Subsequent WPs:** **Not started**

---

## 1. Executive summary

ADR-028’s intent (typed immutable create-only revoke, OIDC admin API, no emergency bypass, key-presence authn, v1 grace compatibility) is sound and aligned with ADR-026 `PROPOSAL-2C6-REVOKE-01`.

Mandatory amendment: **reject** `Action::Delete` on `nodecredentials` as the revoke verb; **accept** dedicated **`Action::Revoke`** (parallel to enrollment `Approve`/`Reject`), with explicit ClusterRole verb updates as an implementation condition. Emergency remains the same RBAC action with forced previous-in-grace revocation for `Emergency`/`Compromised`.

ADR-028 status updated to **Accepted with Conditions**. ADR-027 remains **Proposed**.

---

## 2. Inspected sources

| Artifact | Path / symbol |
| :--- | :--- |
| ADR-028 (pre/post) | `docs/architecture/adrs/ADR-028-…md` |
| ADR-026 | `docs/architecture/adrs/ADR-026-…md` |
| ADR-027 | `docs/architecture/adrs/ADR-027-…md` (Proposed) |
| ADR-023 §3.5 + Amendment A | `docs/architecture/adrs/ADR-023-…md` |
| Architecture §7 | `docs/phase-2/GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md` |
| WP 2C.6.2 / 2C.6.3 / 2C.6.4 blocker reports | `docs/phase-2/GATE_2C_6_*` |
| Gate 2C.5 scope register | `docs/phase-2/GATE_2C_5_SCOPE_AND_DEPENDENCY_REGISTER.md` |
| `RevocationRecord` v1 | `crates/rustora-security/src/enrollment.rs` |
| `Action` / `Authorizer` | `crates/rustora-security/src/authz.rs` |
| `RbacAuthorizer` / `PolicyRule::matches` | `crates/rustora-security/src/rbac.rs` |
| `PrincipalKind` | `crates/rustora-security/src/identity.rs` |
| Enrollment Approve/Reject routes | `crates/rustora-api/src/enrollment_routes.rs` |
| `enforce_authn_authz` | `crates/rustora-api/src/rest.rs` |
| Revocation keys / point-get | `crates/rustora-api/src/enrollment_store.rs` |
| mTLS revoke check | `crates/rustora-security/src/mtls_authn.rs` |
| Worker credential resource name | `crates/rustora-security/src/worker_authz.rs` (`nodecredentials`) |
| OpenAPI revoke stub | `api/openapi/v1alpha1/platform.openapi.yaml` |
| Phase 2 limitations | `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md` |

**Code contracts verified:** authn uses key presence only; RBAC verbs are exact-match lists (no verb inheritance from `Delete`); enrollment admin uses dedicated `Approve`/`Reject`; etcd revoke/issued keys live under `security.rustora.io`.

---

## 3. Decision outcomes

### Accepted

| Decision | Summary |
| :--- | :--- |
| **E** Lifecycle / connections | New handshake + next HTTP deny; no TCP kill claim; renew/rotation/irreversibility/restart locked; ADR-027 untouched |
| **F** Persistence / concurrency | `security.rustora.io/revocations/cluster/<serial>`; create-only; enrollment CAS; ambiguous re-read; immutable payloads |

### Accepted with conditions (amended into ADR-028)

| Decision | Amendment vs original proposal |
| :--- | :--- |
| **A** Schema | v2 required; v1 grace immutable + interpretive map; authn ignores payload parse for Allow; `revokedByKind` = `PrincipalKind`; `Idempotency-Key` → `operationId` |
| **B** RBAC | **`Action::Revoke`** + `security.rustora.io` / `nodecredentials` / `{name}`; ClusterRoles must list `Revoke` explicitly |
| **C** Emergency | Same `Revoke` action; `source=emergency_api`; **force** previous-in-grace revoke for Emergency/Compromised |
| **D** API | Bearer route; required Idempotency-Key; identities from Principal + issued record only |

### Rejected

| Proposal | Rationale |
| :--- | :--- |
| `Action::Delete` on `nodecredentials` | Semantic overload; mission forbade automatic Delete choice; enrollment precedent favors dedicated verbs |
| Payload-parse failure ⇒ `NotRevoked` | Violates Gate 2C.5 fail-closed |
| Rewrite v1 → v2 migration | Unsafe reinterpretation risk |
| Emergency authn/RBAC bypass | Violates ADR-026 invariants |
| Confirm RPC / silent ADR-027 accept | Out of scope; ADR-027 stays Proposed |

### Deferred

| Item | ID / WP |
| :--- | :--- |
| Worker self-revoke | UD-2C6-01 |
| Timer-only confirm acceptance | ADR-027 |
| Revocation watch cache | WP 2C.6.5 |
| Durable audit backend | UD-2C6-05 |

---

## 4. Security implications

- Irreversible per-serial create-only domain preserved.
- Dedicated `Revoke` prevents accidental grant via generic `Delete` on unrelated platform resources, **and** requires conscious policy updates (fail-closed default).
- Emergency cannot skip OIDC/RBAC or audit.
- Compromised/Emergency cannot leave overlapping previous serial authenticatable.
- Established TLS sessions are **not** claimed torn down; only subsequent authn decisions deny — honest vs overclaim.

---

## 5. Compatibility and migration

| Record class | Action |
| :--- | :--- |
| Existing v1 `rotation_grace_superseded` | Leave in place; authn by key presence; optional logical map to `RotatedSuperseded` |
| New admin/emergency | Write schema_version **2** only |
| Unknown version / corrupt payload | Authn: still Revoked if key exists; admin typed decode: fail closed |
| Enrollment RBAC `Approve`/`Reject` | Unchanged |
| etcd api group | Remain `security.rustora.io` (no `nodes.rustora.io` writes) |

**No data migration job** is authorized or required for WP 2C.6.4.

---

## 6. Remaining blockers for implementation coding

1. **Explicit WP 2C.6.4 implementation authorization** (this ADR acceptance alone is insufficient).
2. Implementation must ship `Action::Revoke` + policy fixture updates (condition).
3. OpenAPI request body + `bearerAuth` must match ADR before claiming contract completeness.
4. UD-2C6-01 / ADR-027 / cache / durable audit remain out of scope.

**No mandatory security decision remains unresolved for the ADR itself.**

---

## 7. Deliverables updated

| Deliverable | Change |
| :--- | :--- |
| ADR-028 | Status → **Accepted with Conditions**; decisions A–F locked |
| This report | Created |
| `GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md` | Decision-gate status for revoke |
| `PHASE2_KNOWN_LIMITATIONS.md` | Gate 2C.6 revoke decision closure note |
| ADR registry README | ADR-028 status |

**No source-code changes.**
