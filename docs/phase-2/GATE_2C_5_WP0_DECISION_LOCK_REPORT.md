# RUSTORA — Gate 2C.5 WP0 Decision Lock Report

- **Gate:** Gate 2C.5 — Worker mTLS Authentication and Node Authorization
- **Work package:** WP0 — Architecture Decision Lock and Implementation Authorization Baseline
- **Date:** 2026-12-07
- **Predecessor:** `GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`
- **Design verdict (unchanged):** `GATE_2C.5_DESIGN_APPROVED_WITH_LIMITATIONS`
- **WP0 verdict:** **`WP0_ACCEPTED`**

---

## 1. Authorization confirmation

The user explicitly approved all five Gate 2C.5 architecture proposals and authorized **WP0 only** (documentation, decision records, planning, acceptance governance).

- Application source code was **not** modified.
- WP1+ was **not** started.
- Gate 2C.6 was **not** started.

Git baseline at WP0 start: branch `master` with pre-existing dirty tree (Gate 2C.4 sources/docs + Gate 2C.5 design docs). WP0 added/updated documentation and ADRs only.

---

## 2. Five approved architecture decisions

| ID | Decision | Status |
| :--- | :--- | :--- |
| **PROPOSAL-2C5-TLS-01** | OptionalVerified client auth on shared HTTPS listener; verified peer certs only via trusted extensions; worker routes require cert; OIDC Bearer unchanged; no header/body/query identity | **APPROVED** |
| **PROPOSAL-2C5-DIR-01** | Temporary directory = `IssuedCertificateRecord` + enrollment eligibility until Gate 2D | **APPROVED** |
| **PROPOSAL-2C5-REV-01** | Authoritative etcd point-get `RevocationLookup`; unavailable/timeout/ambiguous fail closed; no permissive cache | **APPROVED** |
| **PROPOSAL-2C5-SCOPE-01** | Renew/rotate/revoke lifecycle + `EtcdRevocationCache` → Gate 2C.6; Gate 2C.5 = authn/authz plumbing | **APPROVED** |
| **PROPOSAL-2C5-ROUTE-01** | Auth-gated stubs for exactly five OpenAPI `mtlsClientCert` worker operations | **APPROVED** |

Normative record: `docs/architecture/adrs/ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md`.

---

## 3. ADR changes and decision references

| Artifact | Change |
| :--- | :--- |
| **ADR-025** (new) | Full Gate 2C.5 decision lock (context, alternatives, decisions, consequences, security, validation, crate/test deps) |
| **ADR-023 Amendment A** (append-only) | Gate sequencing + `security.rustora.io` keyspace note; historical §§1–6 preserved |
| **ADR-020 Amendment A** (append-only) | Worker mTLS path alongside OIDC; points to ADR-025 |
| **ADR index** (`docs/architecture/adrs/README.md`) | ADR-025 row added |
| **ADR-022** | Unchanged (worker isolation still binding; referenced by register) |

No silent rewrite of accepted historical ADR decision bodies.

---

## 4. Documents updated

| Document | WP0 update |
| :--- | :--- |
| `GATE_2C_5_ARCHITECTURE_REVIEW.md` | Proposals marked APPROVED; invariants frozen; WP sequence WP0–WP7; limitations clarified |
| `GATE_2C_5_SECURITY_THREAT_MODEL.md` | Decision→threat map with DESIGN_APPROVED / IMPLEMENTATION_PENDING |
| `GATE_2C_5_AUTHORIZATION_MATRIX.md` | Frozen principal/authz rules |
| `GATE_2C_5_ENDPOINT_INVENTORY.md` | Frozen five worker routes + schemas |
| `GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | Requirements frozen; REV point-get tests in scope |
| `GATE_2C_5_IMPLEMENTATION_PLAN.md` | WP0–WP7 freeze; scope lock approved |
| `GATE_2C_5_SCOPE_AND_DEPENDENCY_REGISTER.md` | **New** — 2C.5 / 2C.6 / 2D split + crate isolation |
| `GATE_2C_IMPLEMENTATION_PLAN.md` | 2C.5/2C.6 ownership corrected (DOC-2C5-01) |
| `GATE_2C_ACCEPTANCE_MATRIX.md` | Retargeted G2C-06/07 and G2C-SEC-05..09 ownership notes |

---

## 5. Security invariants frozen

1. Worker identity comes only from a verified TLS peer certificate.
2. HTTP headers never establish node identity.
3. Request-body fields never establish node identity.
4. Query parameters never establish node identity.
5. A worker cannot impersonate another worker.
6. A worker cannot inherit administrator privileges.
7. Certificate directory lookup must be unambiguous.
8. Missing or unavailable revocation status fails closed.
9. Authentication failures must not expose secrets.
10. Audit records must not contain private keys or bootstrap/poll token secrets.
11. Existing gRPC loopback-only restriction remains.
12. Renewal and revocation lifecycle implementation remain in Gate 2C.6.
13. Gate 2D owns worker registration, heartbeat and workload business logic.
14. Authentication-gated stubs cannot bypass authentication or authorization.

---

## 6. Gate 2C.5 implementation work packages

| WP | Title | Status after WP0 |
| :--- | :--- | :--- |
| WP0 | Architecture decision lock | **Complete (this report)** |
| WP1 | OptionalVerified TLS configuration | Pending explicit authorization |
| WP2 | Peer-certificate extraction & extensions | Pending |
| WP3 | ClientCertAuthenticator + directory + point-get revocation | Pending |
| WP4 | Worker authorization middleware & self-scoping | Pending |
| WP5 | Auth-gated OpenAPI worker route mounts | Pending |
| WP6 | Security audit integration | Pending |
| WP7 | Windows/Linux verification & formal acceptance | Pending |

---

## 7. Gate 2C.6 boundary

Gate 2C.6 owns: credential renew/rotate/revoke handlers, expiry/re-enrollment, `EtcdRevocationCache` (watch + compaction), and the worker-agent credential client/rotation work previously listed under Gate 2C.6.

**Not authorized. Untouched by WP0 beyond documentation boundary clarification.**

---

## 8. Gate 2D dependency boundary

Gate 2D owns register/heartbeat/workload business semantics. Gate 2C.5 authenticates eligible enrolled nodes and may serve auth-gated not-implemented stubs only. Temporary `IssuedCertificateRecord` directory migrates when Gate 2D node registry lands (`ADR-025` / dependency register).

---

## 9. Validation performed

| Check | Result |
| :--- | :--- |
| OpenAPI five worker routes vs ROUTE-01 | Match (`PUT register`, `POST heartbeat`, `GET workloads`, `GET workloads/watch`, `PUT workloads/.../status`) |
| etcd key helpers vs DIR-01/REV-01 | Match `EnrollmentStoreService` `issued_certificate_key` / `enrollment_key` / `revocation_key` under `security.rustora.io` |
| ADR numbering | Next free ID was **025** (024 exists); no collision |
| Scope consistency across six Gate 2C.5 docs + phase plan | Renew/revoke/cache no longer attributed to Gate 2C.5 implementation |
| Threat mitigations marked MITIGATED? | **No** — DESIGN_APPROVED / IMPLEMENTATION_PENDING only |
| Application / Cargo / CI / deploy changes in WP0 | **None** |
| Configured markdown link CI | Not run as a separate install; references verified manually against repo paths |
| Existing tests referenced | Gate 2C.1/2C.2 mTLS/profile tests and `gate2c_enrollment_approval` remain historical evidence; Gate 2C.5 suite pending WP7 |

---

## 10. Files changed (WP0)

**Created**
- `docs/architecture/adrs/ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md`
- `docs/phase-2/GATE_2C_5_SCOPE_AND_DEPENDENCY_REGISTER.md`
- `docs/phase-2/GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`

**Updated**
- `docs/architecture/adrs/README.md`
- `docs/architecture/adrs/ADR-020-security-oidc-rbac-mtls-audit.md` (Amendment A)
- `docs/architecture/adrs/ADR-023-secure-node-enrollment-mtls-identity-and-revocation.md` (Amendment A)
- `docs/phase-2/GATE_2C_5_ARCHITECTURE_REVIEW.md`
- `docs/phase-2/GATE_2C_5_SECURITY_THREAT_MODEL.md`
- `docs/phase-2/GATE_2C_5_AUTHORIZATION_MATRIX.md`
- `docs/phase-2/GATE_2C_5_ENDPOINT_INVENTORY.md`
- `docs/phase-2/GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md`
- `docs/phase-2/GATE_2C_5_IMPLEMENTATION_PLAN.md`
- `docs/phase-2/GATE_2C_IMPLEMENTATION_PLAN.md`
- `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md`

---

## 11. Unresolved issues

| ID | Notes | Blocks WP0? |
| :--- | :--- | :---: |
| Bootstrap token **mint** HTTP surface completeness | Old plan mentioned mint in 2C.5; **not** part of approved SCOPE-01. Track separately if still missing. | No |
| OpenAPI `mtlsClientCert` description still says “Cluster CA” | Honesty follow-up (F-2C5-11); not a decision-lock blocker | No |
| ADR-023 historical §3.5 path `nodes.rustora.io/revocations` vs implemented `security.rustora.io` | Documented in ADR-023 Amendment A; implementations follow repo keys | No |
| WP1–WP7 not authorized | Intentional stop | No (by design) |

No critical trust-boundary questions remain open for WP0 acceptance.

---

## 12. Final WP0 verdict

**`WP0_ACCEPTED`**

All five decisions are consistently recorded in ADR-025 and mirrored across Gate 2C.5 governance documents. Phase plan ownership ambiguity (DOC-2C5-01) is closed. Security invariants and WP1–WP7 packages are frozen.

### STOP

Do not begin WP1. Do not modify application code. Do not implement `ClientCertAuthenticator`, TLS OptionalVerified, peer extraction, route mounts, etcd lookup, or audit wiring until **explicit WP1 (or subsequent WP) authorization**.

Awaiting authorization to begin WP1.
