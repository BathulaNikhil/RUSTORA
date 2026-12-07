# ADR-028 — Gate 2C.6.4 Certificate Revocation Schema and Authorization Lock

- **Status:** **Accepted with Conditions** (Principal Architect review 2026-12-07)
- **Date:** 2026-12-07 (Proposed); **Accepted:** 2026-12-07
- **Traces to:** `ADR-026` (`PROPOSAL-2C6-REVOKE-01`), `ADR-020`, `ADR-023` Amendment A, `ADR-025`, architecture §7
- **Companion:** `docs/phase-2/GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md` §7
- **Review report:** `docs/phase-2/GATE_2C_6_4_ADR_028_ARCHITECTURE_REVIEW_REPORT.md`
- **Does not elevate:** `ADR-027` (remains **Proposed**; timer-only grace is independent of admin revoke)
- **Does not authorize:** WP 2C.6.4 implementation coding (requires separate explicit WP authorization)

---

## 1. Context

WP 2C.6.4 requires an Accepted typed revocation schema and authorization contract before coding. ADR-026 Accepted selects **PROPOSAL-2C6-REVOKE-01** at policy level. Architecture §7.2 field detail remained “ADR required.” In-tree `RevocationRecord` schema_version **1** exists only for WP 2C.6.3 `rotation_grace_superseded`.

Principal Architect review inspected ADR-026/027, Gate 2C.5–2C.6.3 reports, `enrollment.rs` `RevocationRecord`, `Action`/`RbacAuthorizer`, enrollment `Approve`/`Reject` routes, `mtls_authn` revocation path, etcd keys under `security.rustora.io`, and OpenAPI revoke stub.

---

## 2. Accepted decisions

### 2.1 Schema — `DECISION-2C6-REVOKE-SCHEMA-01` — **ACCEPTED WITH CONDITIONS**

**Authn authority (unchanged):** key **presence** under  
`/rustora/v1/security.rustora.io/revocations/cluster/<serial_hex>`  
⇒ `RevocationStatus::Revoked`. Lookup error / unavailable ⇒ deny. Malformed or unsupported payload **must never** map to `NotRevoked`.

**v2 is necessary** for admin/emergency writes. **v1 is retained** for existing rotation-supersession records. **No migration rewrite** of v1 payloads.

#### 2.1.1 Schema version 1 (existing — immutable)

| Field | Type | Req | Authority / notes |
| :--- | :--- | :---: | :--- |
| `schemaVersion` | `u32` = `1` | yes | Existing WP 2C.6.3 writes |
| `serialHex` | string | yes | Revoked serial |
| `revokedAtUnix` | i64 | yes | Server time at supersession |
| `reason` | string | yes | Literal `rotation_grace_superseded` |
| `enrollmentId` | UUID? | no | Present on grace writes |
| `nodeUid` | UUID? | no | Present on grace writes |
| `rotationGeneration` | u64? | no | Present on grace writes |

**Interpretive mapping (read-only):** v1 `reason == "rotation_grace_superseded"` ≡ logical `reasonCode=RotatedSuperseded`, `source=RotationGrace`. Do **not** rewrite v1 to v2 during admin operations.

#### 2.1.2 Schema version 2 (new admin/emergency writes)

| Field | Type | Req | Validation | Source of authority | Immutable |
| :--- | :--- | :---: | :--- | :--- | :---: |
| `schemaVersion` | `u32` | yes | Must equal `2` | Writer | yes |
| `serialHex` | string | yes | `validate_certificate_serial_hex` | Path of revoke key / issued record | yes |
| `nodeName` | string | yes | RFC1123 node name; must equal path `{name}` and issued record | `IssuedCertificateRecord.node_name` | yes |
| `nodeUid` | UUID | yes | UUIDv4 | `IssuedCertificateRecord.node_uid` | yes |
| `enrollmentId` | UUID | yes | — | `IssuedCertificateRecord.enrollment_id` | yes |
| `issuerSerialHex` | string | yes | Non-empty hex | `IssuedCertificateRecord.issuer_serial_hex` | yes |
| `spkiSha256Hex` | string | yes | 64 lowercase hex | `IssuedCertificateRecord.spki_sha256_hex` | yes |
| `revokedAtUnix` | i64 | yes | Server clock only | Control-plane time | yes |
| `revokedBy` | string | yes | Sanitized subject ≤128 | Authenticated `Principal.subject` (**never** request body) | yes |
| `revokedByKind` | `PrincipalKind` | yes | Serialized as existing `snake_case` PrincipalKind | Authenticated `Principal.kind` | yes |
| `reasonCode` | enum | yes | Closed set §2.3 | Request (validated) | yes |
| `reasonDetail` | string? | no | Sanitized; required non-empty if `Other`; ≤ `MAX_ENROLLMENT_REASON_LEN` | Request | yes |
| `source` | enum | yes | `admin_api` \| `emergency_api` \| `rotation_grace` | Derived from route/reason policy (not forged) | yes |
| `operationId` | string | yes | Printable, bounded (8..=128); from `Idempotency-Key` header (required) | Header | yes |
| `rotationGeneration` | u64? | no | — | Enrollment `rotation_generation` when known | yes |

**Unknown schema versions:**

| Path | Behavior |
| :--- | :--- |
| Authn / `RevocationLookup` | Key present ⇒ `Revoked` regardless of payload parse |
| Admin inspect / typed decode of **new** records | `schemaVersion` ∉ {1,2} or corrupt JSON ⇒ fail closed for that admin operation |
| Duplicate serial key | Create-only conflict ⇒ idempotent success **without mutation** if key already exists |

**Rejected proposal:** Using `Action::Delete` semantics or free-form v1-only string reasons for admin revoke.

---

### 2.2 Authorization — `DECISION-2C6-REVOKE-AUTHZ-01` — **ACCEPTED WITH CONDITIONS** (amends original proposal)

**Rejected:** `Action::Delete` on `nodecredentials` as the revoke verb (semantic overload with generic resource Delete; mission forbade automatic choice).

**Accepted:** dedicated verb parallel to enrollment `Approve` / `Reject`:

| Element | Locked value |
| :--- | :--- |
| Authn | OIDC JWT Bearer via existing `enforce_authn_authz` |
| **Action** | **`Action::Revoke`** (new enum variant; serde `revoke`) |
| api_group | **`security.rustora.io`** (etcd SoT; ADR-023 Amendment A / ADR-026 KEYS-01) |
| resource | **`nodecredentials`** |
| name | Path `{name}` (node name) |
| namespace | `None` (cluster-scoped) |
| Actor | Authenticated `Principal` only |
| Worker mTLS | **Denied** on this route (`UD-2C6-01` unresolved) |
| Post-authz binding | Issued-cert `node_name` / `node_uid` must match path and serial |

**Preserve:** `Action::Approve` and `Action::Reject` enrollment semantics unchanged.

**Condition (mandatory for implementation WP):** `RbacAuthorizer` matches verbs by **exact** `Action` membership (`PolicyRule.verbs.contains`). Adding `Revoke` does **not** inherit from `Delete`/`Update`/`*`-resource rules. Default/admin `ClusterRole` documents and fixtures used for Gate 2C.6.4 **must explicitly include** `Action::Revoke` on `security.rustora.io` / `nodecredentials` (or `resources: ["*"]` **with** `verbs` listing `Revoke`). Policies that omit `Revoke` correctly deny.

**Audit:** RequestReceived + ResponseComplete (or Denied/Failed) with action `Revoke`, resource above, actor subject/kind, serial(s), operationId, outcome; fail-closed on mandatory audit failure; tracing-only durability (UD-2C6-05).

---

### 2.3 Emergency — `DECISION-2C6-REVOKE-EMERGENCY-01` — **ACCEPTED WITH CONDITIONS**

Emergency is a **policy-qualified use of the same `Action::Revoke`**, not a separate RBAC action and **not** an authn/authz bypass.

| Requirement | Lock |
| :--- | :--- |
| Authn | Required OIDC Bearer |
| RBAC | Same `Revoke` on `nodecredentials/{name}` |
| Actor | Explicit from Principal |
| `reasonCode` | `Emergency` |
| `source` | `emergency_api` |
| Audit | Mandatory; distinct reason string including emergency |
| Persistence | Create-only; idempotent |
| Fail-closed | Same as ordinary revoke |

**Grace interaction (condition):** For `reasonCode` ∈ {`Emergency`, `Compromised`}, **`revokePreviousInGrace` is forced `true`** (client cannot leave a previous grace serial authenticatable). Ordinary `Admin` / `Decommissioned` / `Other` honor the request boolean (default `true`).

Emergency does **not** invent confirmation RPC and does **not** accept ADR-027.

**Closed `reasonCode` set:**

| Code | Selectable by admin API | Notes |
| :--- | :---: | :--- |
| `Compromised` | yes | Forces previous-in-grace revoke |
| `Decommissioned` | yes | — |
| `Admin` | yes | Ordinary admin |
| `Emergency` | yes | Same RBAC; forces previous-in-grace revoke |
| `Other` | yes | Requires `reasonDetail` |
| `RotatedSuperseded` | **no** | System / v1 grace only |

---

### 2.4 API — `DECISION-2C6-REVOKE-API-01` — **ACCEPTED WITH CONDITIONS**

| Item | Lock |
| :--- | :--- |
| Method / route | `POST /api/v1alpha1/nodes/{name}/credentials/revoke` |
| Security | `bearerAuth` (OIDC) only |
| Authz | `Revoke` + `security.rustora.io/nodecredentials/{name}` |

**Request (JSON, size-bounded):**

| Field | Req | Notes |
| :--- | :---: | :--- |
| `serialHex` | yes | Target serial |
| `reasonCode` | yes | Admin-selectable set only |
| `reasonDetail` | conditional | Required for `Other` |
| `revokePreviousInGrace` | no | Default `true`; forced `true` for Emergency/Compromised |

**Header:** `Idempotency-Key` **required** (becomes `operationId`). If body also carries `operationId`, **header wins**.

**Identity:** Actor from Bearer Principal; node/serial binding from `IssuedCertificateRecord` + path `{name}` — **never** trust body `nodeUid`/`nodeName`/`revokedBy`.

**Semantics:**

1. Authn + authz `Revoke`.
2. Load issued cert by serial; 404 if missing; 403/409 on node mismatch.
3. Create-only v2 revocation for target serial.
4. If previous-in-grace revoke applies and `previous_serial_hex` set: create-only revoke that serial (skip write if key exists).
5. Clear enrollment `previous_*` when those serials are revoked; if no remaining eligible issued/previous serial, CAS enrollment → `Revoked`.
6. HTTP **200** only after etcd success **and** mandatory audit success. Ambiguous etcd ⇒ authoritative re-read before success or fail-closed retry denial.

**Response:** `nodeName`, `revokedSerials[]`, `revokedAt` (RFC3339 or unix — OpenAPI currently date-time; implementation may emit RFC3339), `operationId`, `alreadyRevoked` (bool).

**Errors:** `400` validation; `401` unauthenticated; `403` authz/scope; `404` unknown serial; `409` conflicting lifecycle; `503` etcd/audit unavailable.

---

### 2.5 Lifecycle & connections — `DECISION-2C6-REVOKE-LIFECYCLE-01` — **ACCEPTED**

| Concern | Lock |
| :--- | :--- |
| New TLS handshake | Revoked serial rejected |
| Next HTTP on keep-alive | Per-request authn ⇒ 401 (Gate 2C.5) |
| In-flight authorized request | May complete; no mid-request abort required |
| TCP teardown | **Not** required; **do not claim** |
| Renew after revoke of active serial | Denied (unauthenticated / not renewable) |
| Rotation / grace | Preserve ADR-026 overlap; admin/emergency may revoke current and/or previous; never reactivate |
| Unactivated replacement (issued, not yet on worker) | Revocable by serial; worker cannot authenticate with it after revoke |
| Irreversibility | No ordinary un-revoke API |
| CP restart | Key presence persists; deny continues |
| ADR-027 | Remains **Proposed**; no confirm RPC |

---

### 2.6 Persistence & concurrency — `DECISION-2C6-REVOKE-PERSIST-01` — **ACCEPTED**

| Item | Lock |
| :--- | :--- |
| Namespace | `security.rustora.io` only (no `nodes.rustora.io` etcd writes) |
| Key | `…/revocations/cluster/<serial_hex>` |
| Encoding | JSON camelCase typed record |
| Create | `KeyNotExists` / create-only txn |
| Enrollment update | `ModRevisionEquals` CAS when clearing previous / setting `Revoked` |
| Idempotency | Same serial already revoked ⇒ 200 + `alreadyRevoked=true`, **no payload mutation**; `operationId` audited for the attempt |
| Ambiguous commit | Re-read revocation key (+ enrollment) before success |
| Concurrent renew/rotate/revoke | CAS conflict ⇒ fail closed or idempotent read; no contradictory active+revoked success |
| Audit order | Prefer pre-commit request audit; success audit after commit; post-commit audit failure ⇒ fail-closed recovery path (must not return 200 without mandatory audit) |

---

## 3. Formal decision table

| ID | Topic | Verdict |
| :--- | :--- | :--- |
| A Schema v2 + v1 compat | RevocationRecord | **ACCEPTED WITH CONDITIONS** |
| B RBAC | `Action::Revoke` + `security.rustora.io/nodecredentials/{name}` | **ACCEPTED WITH CONDITIONS** (Delete proposal **REJECTED**) |
| C Emergency | Same action; forced previous revoke | **ACCEPTED WITH CONDITIONS** |
| D API | Bearer revoke route + Idempotency-Key | **ACCEPTED WITH CONDITIONS** |
| E Lifecycle / connections | No TCP kill; ADR-027 untouched | **ACCEPTED** |
| F Persistence / concurrency | Create-only + CAS | **ACCEPTED** |
| Worker self-revoke | UD-2C6-01 | **DEFERRED** |
| ADR-027 timer-only | Confirm RPC | **DEFERRED** (status unchanged: Proposed) |
| EtcdRevocationCache | WP 2C.6.5 | **DEFERRED** |
| Durable audit backend | UD-2C6-05 | **DEFERRED** |

---

## 4. Alternatives rejected

1. **`Action::Delete` on `nodecredentials`** — Rejected; overload and forbidden automatic choice.
2. **Authn based on typed payload parse success** — Rejected; key presence remains SoT.
3. **Rewrite v1 grace records to v2** — Rejected; unsafe migration risk.
4. **Emergency auth bypass** — Rejected.
5. **Worker self-revoke** — Deferred (UD-2C6-01).
6. **Silent ADR-027 acceptance / confirm RPC** — Rejected.
7. **Overwrite revocation on idempotent retry** — Rejected.

---

## 5. Consequences

- Schema and authorization blockers for WP 2C.6.4 are **cleared at ADR level**.
- **Implementation is not authorized** by this acceptance alone; wait for explicit WP 2C.6.4 coding authorization.
- Implementation must add `Action::Revoke`, v2 record types, Bearer route, OpenAPI request/`bearerAuth`, and explicit ClusterRole verb updates.
- Point-get revocation remains until WP 2C.6.5.

---

## 6. Status

**Accepted with Conditions** by Principal Architect review. Conditions in §2 are normative. Re-open only via a new numbered ADR amendment.
