# ADR-025 — Gate 2C.5 Worker mTLS Authentication & Authorization Decision Lock

**Status:** Accepted (Phase 2 — Gate 2C.5 WP0 Decision Lock)  
**Date:** 2026-12-07  
**Review Date:** With Gate 2C.5 acceptance and Gate 2C.6 lifecycle design  
**Owner:** Principal Architect & Security Engineer  
**Traces to:** ADR-013, ADR-016, ADR-019, ADR-020, ADR-022, ADR-023, `GATE_2C_5_ARCHITECTURE_REVIEW.md`, `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`  
**Does not rewrite:** Historical decision text in ADR-020 / ADR-022 / ADR-023. This ADR records Gate 2C.5 sequencing, interface contracts, and approved refinements.

---

## 1. Context and Problem

Gate 2C.1–2C.4 delivered Cluster CA, node identity profile verification, bootstrap enrollment, and enrollment approval with real etcd evidence (`GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`). Gate 2C.5 must authenticate workers exclusively from cryptographically verified TLS peer certificates and enforce strict node self-scoping.

Before WP1 coding, five design proposals required an explicit architecture lock:

| Proposal ID | Topic |
| :--- | :--- |
| PROPOSAL-2C5-TLS-01 | Shared-listener OptionalVerified client auth |
| PROPOSAL-2C5-DIR-01 | Temporary certificate→node directory |
| PROPOSAL-2C5-REV-01 | Fail-closed etcd point-get revocation lookup |
| PROPOSAL-2C5-SCOPE-01 | Gate 2C.5 vs 2C.6 ownership split |
| PROPOSAL-2C5-ROUTE-01 | Auth-gated OpenAPI worker stubs |

Prior `GATE_2C_IMPLEMENTATION_PLAN.md` incorrectly bundled renew/revoke/`EtcdRevocationCache` into Gate 2C.5, conflicting with the Gate 2C.5 design mission.

---

## 2. Considered Alternatives

1. **Required client certificates on the shared HTTPS listener for all routes:** Rejected. Breaks OIDC Bearer and bootstrap enrollment flows that must succeed without a worker client certificate on the same listener (`ADR-023` §3.4 intent).
2. **Separate dedicated mTLS-only listener for workers in Gate 2C.5:** Deferred. Increases operational surface; OptionalVerified on the shared audited listener matches accepted Gate 2C architecture.
3. **Trust `X-Forwarded-Client-Cert` / custom identity headers after a TLS-terminating proxy:** Rejected. Violates Gate 2C identity invariants and enables trivial impersonation.
4. **Introduce a second certificate identity registry independent of `IssuedCertificateRecord`:** Rejected. Duplicates authoritative etcd state and risks divergence until Gate 2D node objects exist.
5. **Allow authentication when revocation status is unknown / etcd is down (“fail open”):** Rejected. Critical security failure mode.
6. **Implement renew/revoke watch cache inside Gate 2C.5:** Rejected for this gate. Lifecycle owned by Gate 2C.6 per approved SCOPE-01.
7. **Invent additional worker HTTP endpoints beyond OpenAPI:** Rejected. Contract honesty (`ADR-014`).
8. **Selected set:** OptionalVerified shared listener + `IssuedCertificateRecord` directory + etcd point-get `RevocationLookup` + auth-gated five OpenAPI worker stubs + renew/revoke/cache deferred to Gate 2C.6.

---

## 3. Decision and Rationale

### 3.1 PROPOSAL-2C5-TLS-01 — OptionalVerified (APPROVED)

Shared HTTPS listener uses rustls `WebPkiClientVerifier` configured with **`allow_unauthenticated()`** (application name: `ClientCertMode::OptionalVerified`):

- Client certificates, when presented, are chain-verified during the TLS handshake.
- Invalid / wrong-CA / malformed client certificates **fail the handshake** and never become Axum peer identities.
- Absent client certificates may complete the handshake; **worker middleware still rejects** with `401 Unauthenticated`.
- After a successful handshake, `crates/rustora-api/src/server.rs` (WP2) copies verified `peer_certificates()` into a trusted `PeerClientCertificate` request extension.
- No HTTP header, query parameter, or body field may establish certificate identity.
- OIDC routes continue using existing Bearer `Authenticator` (`ADR-020`); presence of a peer cert must not auto-elevate to administrator.

### 3.2 PROPOSAL-2C5-DIR-01 — IssuedCertificateRecord directory (APPROVED)

Until Gate 2D provides the longer-term node registry, certificate→node resolution uses existing Gate 2C etcd records:

| Step | Authoritative key (default keyspace) | Type |
| :--- | :--- | :--- |
| Serial → issued cert | `/rustora/v1/security.rustora.io/issuedcertificates/cluster/<serial_hex>` | `IssuedCertificateRecord` |
| Enrollment eligibility | `/rustora/v1/security.rustora.io/enrollments/cluster/<enrollment_id>` | `EnrollmentRecord` |
| Revocation point-get | `/rustora/v1/security.rustora.io/revocations/cluster/<serial_hex>` | revocation object (Gate 2C.3+ key helper already exists) |

Lookup semantics (fail closed):

1. Resolve exactly one `IssuedCertificateRecord` by certificate `serial_hex`.
2. Require `record.node_name` / `record.node_uid` match the verified certificate identity (`CN` / SPIFFE).
3. Load linked `EnrollmentRecord`; eligible for worker auth **only** when state is `Issued` (deny `IssuedPendingAudit`, `Rejected`, `Revoked`, missing, ambiguous).
4. Preserve create-only serial uniqueness / `KeyNotExists` collision behavior from Gate 2C.3/2C.4.
5. No second identity registry without a new ADR.

**Migration boundary:** Gate 2D may supersede eligibility with authoritative `Node` objects; TLS extraction and `ClientCertAuthenticator` input (`PeerClientCertificate`) remain unchanged.

### 3.3 PROPOSAL-2C5-REV-01 — RevocationLookup point-get (APPROVED)

Gate 2C.5 defines:

```text
trait RevocationLookup {
  async fn status(&self, serial_hex: &str) -> Result<RevocationStatus, RevocationLookupError>;
}

enum RevocationStatus {
  NotRevoked,
  Revoked { /* metadata without secrets */ },
}

enum RevocationLookupError {
  Unavailable,   // etcd down, timeout, decode failure, ambiguous
  // mapped to fail-closed deny — never Allow
}
```

- Implementation for Gate 2C.5: authoritative etcd **point-get** of `revocations/<serial_hex>` (no watch cache, no permissive local Allow cache).
- Missing revocation key ⇒ `NotRevoked` **only after** successful etcd read proving absence.
- etcd unavailable / timeout / ambiguous / unknown ⇒ **deny** (`503 Unavailable` preferred for infra; `401` for known-revoked).
- Gate 2C.6 `EtcdRevocationCache` (watch + compaction relist) must implement the same trait without weakening fail-closed semantics.

### 3.4 PROPOSAL-2C5-SCOPE-01 — Gate ownership split (APPROVED)

| Concern | Owner |
| :--- | :--- |
| Peer cert extraction, `ClientCertAuthenticator`, directory lookup, point-get revocation boundary, worker middleware, self-scope, auth-gated stubs, worker auth audit, Gate 2C.5 tests | **Gate 2C.5** |
| Credential renew/rotate handlers, admin revoke lifecycle, `EtcdRevocationCache`, expiry/re-enrollment workflows | **Gate 2C.6** |
| Register / heartbeat / workload business semantics | **Gate 2D** |
| External gRPC mTLS | **Phase 3** |

ADR-023 §3.5 remains the **end-state** lifecycle architecture; Gate 2C.5 does not implement that section’s renew/revoke/watch behaviors.

### 3.5 PROPOSAL-2C5-ROUTE-01 — Auth-gated OpenAPI stubs (APPROVED)

Mount **only** these OpenAPI operations (exact methods/paths):

1. `PUT /api/v1alpha1/nodes/{name}/register`
2. `POST /api/v1alpha1/nodes/{name}/heartbeat`
3. `GET /api/v1alpha1/nodes/{name}/workloads`
4. `GET /api/v1alpha1/nodes/{name}/workloads/watch`
5. `PUT /api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status`

Authentication and self-scoped authorization **must run before** stub handling. Authenticated+authorized requests may return an explicit not-implemented response until Gate 2D. Unauthenticated/unauthorized requests must never reach the stub. Do not invent routes. Preserve Bearer auth for documented admin endpoints (`GET /nodes/{name}`, `POST .../credentials/revoke`, enrollment admin, resources, leadership).

---

## 4. Consequences

### Positive
- Removes Gate 2C.5 / 2C.6 ownership ambiguity.
- Preserves shared-listener architecture without weakening rustls verification.
- Reuses Gate 2C.2–2C.4 crypto and etcd records; avoids a parallel identity store.
- Fail-closed revocation boundary is testable before watch cache exists.

### Negative / Limitations
- Point-get revocation has higher per-request etcd cost than a synced cache (acceptable until 2C.6).
- Auth-gated stubs are not production worker business features (Gate 2D).
- OptionalVerified increases reliance on route-level worker enforcement (mandatory security tests).

---

## 5. Security and Operational Implications

Non-negotiable invariants are frozen in `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md` §5 and the Gate 2C.5 architecture review (identity only from verified peer cert; no header/body/query identity; no worker→admin inheritance; fail-closed revocation; audit scrubbing; gRPC loopback-only).

**Affected crates (implementation WPs, not WP0):**
- `rustora-security` — `tls` mode, proposed `mtls_authn`, `RevocationLookup`, RBAC worker rules
- `rustora-api` — `server.rs` extension injection, worker middleware, route stubs
- `rustora-state` — existing keyspace/etcd APIs only (no new dual-write store)
- `rustora-node-agent` / `apps/rustora-agent` — **no Gate 2C.5 dependency expansion**; worker isolation (`ADR-022`) preserved

**Test obligations:** `GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` — Critical/High require real rustls HTTPS and real etcd evidence; mocks cannot be sole evidence.

**Dependencies:** Gate 2D (business handlers); Gate 2C.6 (watch cache + renew/revoke lifecycle).

---

## 6. Validation Evidence

- WP0: decision lock documentation consistency (`GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`).
- WP1–WP7: implementation and acceptance evidence (not claimed by this ADR).

---

## 7. Relationship to Prior ADRs

| ADR | Relationship |
| :--- | :--- |
| ADR-020 | Unchanged Phase 1 OIDC/RBAC/TLS foundation; Gate 2C.5 adds worker mTLS principal path alongside Bearer |
| ADR-022 | Worker crate isolation preserved; control-plane owns authn |
| ADR-023 | End-state enrollment/mTLS/revocation architecture preserved; **gate sequencing and temporary directory/point-get refined by this ADR** |

An append-only amendment note is recorded at the end of ADR-023 pointing here. Historical ADR-023 sections are not rewritten.

---

## Review R1 — Assignment and status authorization before Phase 3 APIs (2026-12-22) [Append-Only]

**Status:** Proposed review. Historical §§1–7 above are **not rewritten**. ADR-025 remains Accepted (Phase 2 — Gate 2C.5 WP0).

ADR-025 §3.4 still owns the sequencing: register/heartbeat/workload **business** semantics are Gate 2D. ADR-025 §3.5 worker paths remain the mounted OpenAPI operations. Identity remains the verified peer certificate.

Source defect observed, not repaired in WP-P3-00:

```text
classify_worker_operation(method, path).unwrap_or(WorkerSelfOperation::ListWorkloads)
```

in `crates/rustora-api/src/worker_authz.rs`. Unknown operations currently fall through to `ListWorkloads`.

**Proposed (not approved)** under OD-P3-18 / WP-P3-03:

- Unknown worker operations **Deny**. Never default to `ListWorkloads`.
- Worker status reports remain self-scoped to the assigned node; workers must not write desired spec.
- Operator Workload APIs stay OIDC+RBAC; worker principals on operator routes remain 403.
- Gate 2C.6 revoke/renew/self-scope behavior is unchanged.

External gRPC mTLS remains leftover transport (ADR-025 §3.4 “Phase 3” label). Product Phase 3 does not open `--grpc-bind` (OD-P3-12). This is a naming clarification, not a rewrite of ADR-025.

No worker authorization code is changed by this review.

## Review R2 — WP-P3-03 unknown-operation Deny (2026-12-22) [Append-Only]

Historical Review R1 is retained. After Phase 3 architecture approval and WP-P3-03 authorization, unknown worker operations are denied. Middleware no longer defaults unknown operations to `ListWorkloads`. Gate 2C.6 revoke/renew/self-scope behavior is unchanged. Worker business handlers remain HTTP 501 after successful authz.
