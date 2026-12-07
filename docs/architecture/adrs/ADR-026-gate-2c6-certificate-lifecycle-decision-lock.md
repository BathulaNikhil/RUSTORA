# ADR-026 — Gate 2C.6 Certificate Lifecycle Decision Lock

- **Status:** **Accepted** (Gate 2C.6 WP 2C.6.1 lock; WP 2C.6.2 renew authorized against this baseline)
- **Date:** 2026-12-07
- **Traces to:** `ADR-016`, `ADR-019`, `ADR-020`, `ADR-022`, `ADR-023` (+ Amendment A), `ADR-025`, `GATE_2C_CERTIFICATE_LIFECYCLE.md`, Gate 2C.5 final acceptance
- **Companion:** `docs/phase-2/GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md`

---

## 1. Context

Gate 2C.5 delivered worker mTLS authentication with fail-closed etcd **point-get** revocation (`RevocationLookup`), enrollment issuance, and five auth-gated worker route stubs. ADR-023 §3.5 and ADR-025 SCOPE-01 assign **renewal, rotation, admin revocation lifecycle, `EtcdRevocationCache` (watch + compaction relist), expiry, and re-enrollment** to Gate 2C.6.

Current source reality (must not be ignored):

- Keys live under `security.rustora.io` (`issuedcertificates`, `revocations`, `enrollments`) — not `nodes.rustora.io` (ADR-023 Amendment A).
- `EnrollmentState::Revoked` exists but is **never written**.
- Revocation is **key presence** with opaque payload (no typed `RevocationRecord` yet).
- OpenAPI defines `POST …/credentials/renew` (`mtlsClientCert`) and `POST …/credentials/revoke` (Bearer) but **no handlers**.
- Worker agent persists `agent-checkpoint.json` only — no credential PEM files or renew client yet.

---

## 2. Decision summary (selected proposals)

| ID | Decision |
| :--- | :--- |
| **PROPOSAL-2C6-KEYS-01** | Retain authoritative keyspace `security.rustora.io` for issued certs and revocations. Do not migrate to `nodes.rustora.io` in Gate 2C.6. |
| **PROPOSAL-2C6-RENEW-01** | Renewal requires active mTLS `AuthenticatedNodeSession`, self-scoped path `{name}`, **fresh worker keypair + CSR**, CA-controlled TTL, unique serial, `KeyNotExists` on new issued + revocation keys. |
| **PROPOSAL-2C6-OVERLAP-01** | Bounded dual-validity after renew: old serial remains eligible until grace expiry or explicit revoke; then old serial is irrevocably revoked. Default grace **300s**, max **3600s**, configurable. |
| **PROPOSAL-2C6-REVOKE-01** | Admin Bearer revoke is authoritative; writes typed revocation record (create-only); sets enrollment `Revoked` when all active/previous serials for that enrollment are revoked (or on node-wide revoke). Irreversible per serial. |
| **PROPOSAL-2C6-CACHE-01** | `EtcdRevocationCache` implements `RevocationLookup`. When cache is uninitialized/unhealthy/stale: **never** return `NotRevoked` from cache; fall back to authoritative point-get (Gate 2C.5 semantics). Stale positive cache entries are forbidden. |
| **PROPOSAL-2C6-ROTATE-01** | Worker local rotation uses Gate 2B atomic private file install (`*.next` → live, `0600`, fsync); fresh key every renew; crash before install keeps old credentials. |
| **PROPOSAL-2C6-EXPIRY-01** | Expired leaf cannot authenticate and cannot renew; recovery requires admin-authorized re-enrollment (new bootstrap). |
| **PROPOSAL-2C6-AUDIT-01** | Reuse WP6 `AuditEvent` / fail-closed rules for renew/revoke/cache health; tracing-only durability remains (no new audit backend). |

---

## 3. Alternatives considered

1. **Immediate old-serial revoke on renew success (no overlap):** Rejected as default — races with delivery/install cause forced re-enrollment after successful issue.
2. **Unbounded dual-validity until old `not_after`:** Rejected — enlarges compromise window after rotation.
3. **Watch-cache-only revocation without point-get fallback:** Rejected — compaction/disconnect would force either fail-open or permanent outage; ADR-025 forbids weakening fail-closed.
4. **Fail-open when cache stale:** Rejected.
5. **Reuse private key across renewals:** Rejected — Gate 2C lifecycle spec requires fresh keypair.
6. **Worker self-revoke as primary path:** Deferred — admin revoke is mandatory; optional worker-initiated self-revoke is unresolved (see §6).
7. **Durable audit backend in 2C.6:** Rejected for this gate (WP6 limitation; separate ADR).

---

## 4. Consequences

- Implementation WPs must introduce a typed `RevocationRecord` and enrollment previous-serial fields (schema change — approved only after this ADR is accepted).
- `ClientCertAuthenticator` eligibility must accept previous serial during grace (authn change — after ADR acceptance).
- Control-plane composition swaps `RevocationLookup` adapter from point-get-only to cache-with-fallback without changing trait fail-closed contract.
- Worker agent gains credential file layout + renew client (ADR-022 boundaries preserved: no etcd in agent).

---

## 5. Non-negotiable invariants

1. Revoked serial never re-authenticates.
2. Superseded serial past grace never re-authenticates.
3. Expired leaf never authenticates and never renews.
4. Unknown / unavailable / stale revocation state ⇒ deny (fail closed).
5. No header/body/query identity authority (ADR-025).
6. No worker→admin privilege inheritance.
7. Create-only serial and revocation domains (`KeyNotExists`).
8. Secrets never appear in audit payloads.

---

## 6. Unresolved (require separate approval before coding)

| ID | Topic |
| :--- | :--- |
| UD-2C6-01 | Whether workers may call self-revoke |
| UD-2C6-02 | Whether renew requires admin approval in some policies |
| UD-2C6-03 | Exact default worker cert TTL product value vs test TTLs (lifecycle doc: 24h) |
| UD-2C6-04 | Optional post-renew “rotation confirmed” RPC vs timer-only grace end |
| UD-2C6-05 | Durable audit backend (explicitly out of Gate 2C.6) |

---

## 7. Status

**Accepted for Gate 2C.6 implementation.** WP 2C.6.2 implements renew against `PROPOSAL-2C6-RENEW-01` / `OVERLAP-01`. Remaining unresolved items in §6 stay deferred and must not be invented by implementers.

**Renewal approval baseline (authoritative for WP 2C.6.2):** authenticated `Issued` workers receive automatic CA signing on renew (`ADR-023` §3.5 + `PROPOSAL-2C6-RENEW-01`). `UD-2C6-02` (optional admin-approval policy overlays) remains unresolved and is **not** implemented.
