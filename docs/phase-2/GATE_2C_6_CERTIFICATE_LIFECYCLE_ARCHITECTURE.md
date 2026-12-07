# RUSTORA — Gate 2C.6 Certificate Lifecycle Architecture

- **Gate:** Gate 2C.6 — Certificate Lifecycle Management
- **WP:** **2C.6.1 Architecture and Decision Lock** (docs/ADRs only)
- **Date:** 2026-12-07
- **Status:** **PROPOSED** — awaiting WP 2C.6.1 acceptance
- **Normative ADR:** `docs/architecture/adrs/ADR-026-gate-2c6-certificate-lifecycle-decision-lock.md`
- **Prior art:** `GATE_2C_CERTIFICATE_LIFECYCLE.md`, ADR-023 §3.5, ADR-025 SCOPE-01, Gate 2C.5 final acceptance
- **Implementation:** **Forbidden** in WP 2C.6.1

---

## 1. Purpose

Complete the node certificate lifecycle **without weakening** Gate 2C.5 guarantees:

- Two-tier CA, CSR/identity validation, bootstrap enrollment, approval
- `ClientCertAuthenticator` + `AuthenticatedNodeSession`
- Fail-closed revocation boundary (`RevocationLookup`)
- Worker self-scope, audit scrubbing, control-plane security wiring

Gate 2C.6 adds: renewal, rotation, revocation lifecycle, `EtcdRevocationCache`, expiry, re-enrollment, recovery.

---

## 2. Source baseline (inspected)

| Area | Actual state |
| :--- | :--- |
| Enrollment states | `Pending`, `Issued`, `IssuedPendingAudit`, `Rejected`, `Revoked` — **`Revoked` never written** |
| Issued certs | `IssuedCertificateRecord` at `/rustora/v1/security.rustora.io/issuedcertificates/cluster/<serial>` |
| Revocations | Key **presence** = revoked; payload opaque; `/…/revocations/cluster/<serial>` |
| Authn order | Peer → profile verify → **revocation** → issued record → enrollment `Issued` only |
| OpenAPI | `POST …/credentials/renew` (mTLS), `POST …/credentials/revoke` (Bearer) — **unmounted** |
| Cache | **Absent**; point-get only |
| Watch pattern | `EtcdStateStore::watch` + compaction → `failed_precondition` + relist (tests exist) |
| Worker agent | `agent-checkpoint.json` atomic store; **no** key/cert PEM files yet |
| Keyspace | **`security.rustora.io`** (not ADR-023’s illustrative `nodes.rustora.io`) |

---

## 3. Authoritative vs derived state

```text
┌─────────────────────────────────────────────────────────────┐
│ AUTHORITATIVE (etcd)                                        │
│  enrollments/cluster/<id>                                   │
│  issuedcertificates/cluster/<serial>                        │
│  revocations/cluster/<serial>     ← irrevocable per serial  │
│  bootstraptokens/…                                          │
└───────────────────────────┬─────────────────────────────────┘
                            │ list + watch + point-get
┌───────────────────────────▼─────────────────────────────────┐
│ DERIVED (control-plane memory)                              │
│  EtcdRevocationCache: set(serial), revision, health, stale  │
│  NEVER sole NotRevoked authority when unhealthy/stale       │
└───────────────────────────┬─────────────────────────────────┘
                            │ RevocationLookup trait
┌───────────────────────────▼─────────────────────────────────┐
│ ClientCertAuthenticator (per request)                       │
└─────────────────────────────────────────────────────────────┘

Worker local files = operational credentials (derived); never authoritative for revoke.
```

**Consistency contract:** A serial may be treated as `NotRevoked` only if:

1. Cache is healthy **and** initialized **and** not past `max_stale_secs`, and serial ∉ cache; **or**
2. Authoritative etcd point-get successfully proves key absence.

Otherwise: **deny** (fail closed).

---

## 4. Lifecycle state model

### 4.1 Certificate serial lifecycle (authoritative)

Design concepts mapped to **storage**, not new free-form enums in etcd for every step:

| Concept | Authoritative representation |
| :--- | :--- |
| Issued | `IssuedCertificateRecord` exists; serial ∉ revocations |
| Active for node | Enrollment `state=Issued` and `issued_serial_hex == serial` (or previous-serial grace — §6) |
| Renewal requested | Transient (in-flight request); no durable “requested” required if renew is synchronous |
| Replacement issued | New `IssuedCertificateRecord`; enrollment updated |
| Rotation pending (worker) | Local `*.next` files only |
| Rotation activated | Worker live PEM + checkpoint `cert_serial_hex` match new serial |
| Previous superseded | Past grace → revocation key created for old serial |
| Revoked | Revocation key exists (**irreversible**) |
| Expired | Leaf `not_after < now` (enforced in profile verify); may also later be revoked for hygiene |
| Re-enrollment required | No valid non-revoked unexpired leaf for node; enrollment `Revoked` or credentials lost |

### 4.2 EnrollmentState transitions (extend existing)

```mermaid
stateDiagram-v2
  [*] --> Pending: bootstrap consume
  Pending --> Issued: approve / auto-approve
  Pending --> Rejected: reject
  Pending --> IssuedPendingAudit: rare audit path
  IssuedPendingAudit --> Issued: recover_issuance_audit
  Issued --> Issued: renew (serial pointer update)
  Issued --> Revoked: admin revoke (node-wide / last serial)
  Rejected --> [*]
  Revoked --> [*]: terminal
```

**Forbidden:** `Revoked` → `Issued`; `Rejected` → `Issued` without new enrollment; revoked **serial** → active.

### 4.3 Proposed enrollment field extensions (require ADR-026 acceptance)

| Field | Purpose |
| :--- | :--- |
| `previous_serial_hex: Option<String>` | Prior leaf during rotation grace |
| `previous_serial_valid_until_unix: Option<i64>` | Grace end |
| `rotation_generation: u64` | Monotonic renew counter (concurrency) |

Do **not** invent parallel enrollment rows per renewal.

---

## 5. Renewal protocol

### 5.1 Sequence

```mermaid
sequenceDiagram
  participant W as Worker
  participant TLS as rustls+WP2
  participant Auth as WP3/WP4
  participant API as Renew handler
  participant CA as AuditedNodeCa
  participant E as etcd

  W->>W: Generate fresh P-256 key + CSR
  W->>W: Write node-key.next.pem (0600)
  W->>TLS: POST /credentials/renew (active mTLS)
  TLS->>Auth: Peer + session + self-scope
  Auth->>E: RevocationLookup(current serial)
  Auth-->>API: AuthenticatedNodeSession
  API->>API: validate CSR vs session identity
  API->>CA: issue_node_certificate
  API->>E: txn KeyNotExists(new serial)+KeyNotExists(revocation)+put issued+CAS enrollment
  API->>API: Audit renew success (fail-closed)
  API-->>W: cert chain + CA bundle + serial + expiry
  W->>W: Verify leaf matches next key + profile
  W->>W: Atomic promote next→live; update checkpoint
```

### 5.2 Rules

1. Authority = `AuthenticatedNodeSession` only; path `{name}` must match; OpenAPI body is `csrPem` only (no caller TTL).
2. Fresh keypair every renew (`PROPOSAL-2C6-RENEW-01`).
3. Current serial must be non-revoked and unexpired; enrollment `Issued`.
4. CA selects TTL from policy (`CaPolicy`); worker cannot extend authority via request.
5. Unique serial; collision ⇒ fail closed (existing create-only domain).
6. Concurrent renews: enrollment CAS / `ModRevisionEquals`; exactly one winner; loser retries.
7. Idempotent retry with same CSR after success: return current material if already bound (optional optimization) **or** conflict — prefer conflict unless same SPKI already active (implementation WP).

### 5.3 Thresholds (worker-side)

Reuse `CertificateMetadata::needs_rotation(now, renew_before_secs)`.

| Knob | Default proposal |
| :--- | :--- |
| Renew when remaining lifetime ≤ | **30%** of total validity (≡ ≥70% elapsed) — aligns `GATE_2C_CERTIFICATE_LIFECYCLE.md` |
| Poll cadence | `min(60s, ttl/10)` |
| Configurable | Yes (agent config); security floor TBD (UD-2C6-03) |

---

## 6. Rotation and overlap (`PROPOSAL-2C6-OVERLAP-01`)

### 6.1 Control-plane renew commit

Atomic transaction:

1. `KeyNotExists(issuedcertificates/<new>)`
2. `KeyNotExists(revocations/<new>)`
3. Put new `IssuedCertificateRecord`
4. CAS enrollment: set `previous_serial_hex = old`, `previous_serial_valid_until_unix = now + grace`, `issued_serial_hex = new`, bump `rotation_generation`

**Do not** revoke old serial in the same txn as renew success (avoids install race).

### 6.2 Authenticator eligibility during grace

Leaf serial authenticates iff:

- Profile valid (including unexpired); **and**
- Not revoked; **and**
- Enrollment `Issued`; **and**
- (`issued_serial_hex == serial`) **OR** (`previous_serial_hex == serial` AND `now < previous_serial_valid_until_unix`)

### 6.3 Grace end / supersession

| Trigger | Action |
| :--- | :--- |
| `now >= previous_valid_until` | Write revocation for previous serial (create-only); clear previous_* |
| Admin revoke | Revoke current + previous (all listed); enrollment → `Revoked` |
| Emergency policy | Same as admin revoke |

Default grace **300s**, max **3600s**.

### 6.4 Worker local rotation (`PROPOSAL-2C6-ROTATE-01`)

1. `node-key.next.pem` / `node-cert.next.pem` (0600, no symlinks, Gate 2B guards)
2. Verify returned cert
3. Atomic rename + fsync + parent fsync
4. Update `agent-checkpoint.json` `cert_serial_hex`
5. Hot-swap mTLS client
6. Crash before step 3: delete stale `*.next` on restart; old live creds remain

**Never** revoke old before step 3 completes on the worker; CP grace covers the window.

---

## 7. Revocation design (`PROPOSAL-2C6-REVOKE-01`)

### 7.1 Actors

| Actor | Route | Auth |
| :--- | :--- | :--- |
| OIDC admin | `POST /api/v1alpha1/nodes/{name}/credentials/revoke` | Bearer + RBAC (OpenAPI) |
| Worker self-revoke | **Unresolved** UD-2C6-01 | — |

### 7.2 Proposed typed `RevocationRecord` (new schema — ADR required)

```text
serial_hex: String
node_name: String
node_uid: Uuid
enrollment_id: Uuid
revoked_at_unix: i64
revoked_by: String          # admin subject or system component
reason_code: enum           # Compromised | Decommissioned | RotatedSuperseded | Admin | Other
reason_detail: Option<String>  # sanitized, bounded
```

Create-only put. Idempotent revoke of existing serial ⇒ success with same record (no mutation of reason) **or** 200 with already-revoked — pick one in implementation WP; prefer idempotent success.

### 7.3 Commit requirements before HTTP 200

1. etcd txn committed (revocation key present)
2. Enrollment updated if node-wide / last serial
3. Mandatory audit recorded (fail-closed: if audit fails after commit → `IssuedPendingAudit`-style recovery path or mark revoke-pending-audit — **must not** report success without audit; prefer pre-commit audit where safe, else recover job)

### 7.4 Connection behavior

- Each HTTP request re-checks `RevocationLookup` (Gate 2C.5 already per-request).
- Keep-alive TLS session does **not** grant identity after revoke; next request fails `401`.
- No requirement to tear down TCP immediately (observability only).

---

## 8. `EtcdRevocationCache` (`PROPOSAL-2C6-CACHE-01`)

### 8.1 Behavior

```mermaid
sequenceDiagram
  participant CP as Control plane
  participant C as EtcdRevocationCache
  participant E as etcd

  CP->>C: start()
  C->>E: list prefix revocations/
  C->>C: load set + synced_revision; initialized=true
  C->>E: watch(prefix, start=synced_revision+1)
  loop events
    E-->>C: Put/Delete
    C->>C: update set; advance revision; touch last_event_at
  end
  alt compaction / cancel
    C->>E: list relist
    C->>E: restart watch
  end
  alt disconnected > max_stale_secs
    C->>C: healthy=false
  end
```

### 8.2 Lookup semantics

| Cache state | `status(serial)` |
| :--- | :--- |
| Initialized + healthy + fresh; serial in set | `Revoked` |
| Initialized + healthy + fresh; serial not in set | `NotRevoked` |
| Uninitialized / unhealthy / stale | **Do not** return `NotRevoked` from cache → **point-get** |
| Point-get unavailable | `Err` → authenticator deny |

### 8.3 Knobs

| Knob | Default proposal |
| :--- | :--- |
| `revocation_cache_max_stale_secs` | **30** |
| Retry backoff | Exponential with cap (e.g. 1s…30s) |
| Multi-CP | Each instance runs own cache; etcd is SoT |

### 8.4 Why watch alone is insufficient for “immediate”

Watch reduces latency and etcd QPS but can lag, compact, or disconnect. Gate 2C.6 therefore:

- Uses cache when proven fresh for fast `Revoked`/`NotRevoked`
- Retains point-get as mandatory fallback for uncertain state
- Never serves stale Allow

---

## 9. Expiry and re-enrollment (`PROPOSAL-2C6-EXPIRY-01`)

| Condition | Authn | Renew | Recovery |
| :--- | :--- | :--- | :--- |
| Unexpired, non-revoked, Issued | Allow | Allow (if policy) | — |
| Expired | Deny | **Deny** | New bootstrap + enrollment; **new** enrollment id; **same** `node_uid` only if admin policy binds UID continuity |
| Revoked | Deny | Deny | Re-enrollment after admin issues new bootstrap; old serials remain revoked |
| Lost local key/cert | N/A | N/A | Treat as recovery: bootstrap re-enroll; do not invent private-key escrow |

Node delete/recreate: new enrollment; colliding `node_name` with different live UID remains conflict (existing CSR rules).

---

## 10. Audit requirements (`PROPOSAL-2C6-AUDIT-01`)

Emit via existing WP6 model (`schemaVersion`, `sourceComponent`, sanitize):

| Event | Outcome examples |
| :--- | :--- |
| renew request / success / failure | Allowed / Denied / Failed |
| rotation local activate (worker log + optional CP confirm) | — |
| previous superseded / revoke committed | Allowed |
| revoke denied | Denied |
| cache stale / watch disconnected / re-established / compaction recovery | Failed or informational Denied path on auth |
| expiry / re-enrollment required | Denied / audit ops |

Fail-closed on renew/revoke commit paths. Preserve tracing-only durability limitation. No PEMs, keys, tokens, JWTs in reasons.

---

## 11. Threat and failure model

| Scenario | Expected behavior | Security | Recovery | Audit | Tests |
| :--- | :--- | :--- | :--- | :--- | :--- |
| CA unavailable | Renew fails | No weak cert | Retry | Failed | Yes |
| etcd down | Auth deny; renew/revoke fail | Fail closed | Restore etcd | Denied/Failed | Yes |
| etcd timeout | Same | Fail closed | Retry | Failed | Yes |
| Compaction | Cache relist; auth uses point-get if stale | No stale Allow | Automatic | Cache recovery | Yes |
| Watch interrupt | healthy=false → point-get | Fail closed if both fail | Reconnect | Watch down | Yes |
| Duplicate serial | Txn abort | No overwrite | New serial | Failed | Existing + renew |
| Concurrent renew | One CAS winner | No dual active pointers | Loser retry | Both audited | Yes |
| Renew after revoke | Deny | No resurrection | Re-enroll | Denied | Yes |
| Crash before worker activate | Old cert valid in grace | Bounded window | Retry renew/install | Renew success already | Yes |
| Crash after activate | New cert live | Old revoked at grace end | — | Supersede | Yes |
| Audit sink fail on renew | Fail closed / no success response | No silent success | Retry/recover | — | Yes |
| Compromised key | Admin revoke | Immediate deny next req | Re-enroll | Revoke | Yes |
| Replay old cert after grace | Revoked | Deny | — | Denied | Yes |
| Node identity mismatch | Deny | Deny | — | Denied | Yes |
| Multi-CP | Shared etcd SoT | Consistent revoke | Each cache syncs | — | Yes |

---

## 12. Proposed HTTP surfaces (later WPs — not WP 2C.6.1)

| Method | Path | Authz |
| :--- | :--- | :--- |
| `POST` | `/api/v1alpha1/nodes/{name}/credentials/renew` | mTLS worker self-scope |
| `POST` | `/api/v1alpha1/nodes/{name}/credentials/revoke` | OIDC admin RBAC |

No new routes beyond OpenAPI without ADR.

---

## 13. Disaster recovery

| Loss | Recovery |
| :--- | :--- |
| Worker credentials | Bootstrap re-enroll; revoke orphans if needed |
| Single CP host | Other CPs continue; cache rehydrates on start **before** serving workers if so configured |
| Issuing CA key | Offline root mints new intermediate (Gate 2C.1); existing leaves valid until expiry/renew |
| etcd quorum loss | Cluster unavailable; fail closed (no local Allow cache as authority) |

---

## 14. Files inspected (WP 2C.6.1)

- `crates/rustora-security/src/{ca,node_identity,enrollment,mtls_authn,audit,tls}.rs`
- `crates/rustora-api/src/{enrollment_store,security_wiring,worker_authz,worker_routes,rest}.rs`
- `crates/rustora-state/src/{etcd,keyspace,store}.rs`
- `crates/rustora-node-agent/src/state.rs`
- `apps/rustora-control-plane/src/main.rs`, `apps/rustora-agent/src/main.rs`
- `api/openapi/v1alpha1/platform.openapi.yaml`
- ADRs 016, 020, 022, 023 (+A), 025; Gate 2C.1–2C.5 reports; `GATE_2C_CERTIFICATE_LIFECYCLE.md`
- Tests: `etcd_persistence_and_watch.rs`, Gate 2C.5 WP3–WP7 suites

---

## 15. WP 2C.6.1 verdict recommendation

**`WP_2C_6_1_ACCEPTED_WITH_LIMITATIONS`** once reviewed — limitations = unresolved UD-2C6-* items and no implementation yet (by design).

**STOP** — do not start WP 2C.6.2 until this architecture and ADR-026 are explicitly accepted.
