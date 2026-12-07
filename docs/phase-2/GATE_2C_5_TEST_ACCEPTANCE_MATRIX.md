# RUSTORA — Gate 2C.5 Test Acceptance Matrix

- **Gate:** Gate 2C.5
- **Date:** 2026-12-07
- **Status:** **Gate 2C.5 `ACCEPTED_WITH_LIMITATIONS`** — WP0–WP7 evidenced (`GATE_2C_5_WP7_FINAL_ACCEPTANCE_REPORT.md`); Linux re-run open; durable audit deferred
- **Companion:** Threat model `TM-2C5-*`, architecture review, `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`
- **Rules:** Prefer real rustls handshakes and real etcd. Do not replace integration tests with mocks as sole Critical/High evidence. No Kubernetes conformance claims.
- **Approved:** PROPOSAL-2C5-REV-01 point-get tests `T-REV-01` / `T-REV-02` are **in scope** for Gate 2C.5 (watch/compaction remain Gate 2C.6 deferred).

---

## 1. Environment keys

| Key | Meaning |
| :--- | :--- |
| **Unit** | In-process; may use generated cert fixtures |
| **TLS-Live** | Real rustls server+client handshake (HTTPS) |
| **etcd-Real** | Real etcd v3 (CI/Linux verification pattern from Gate 2C.4) |
| **Mock-only forbidden** | Must not be the sole evidence for the requirement |

---

## 2. TLS tests

| ID | Case | Env | Expected | Threat |
| :--- | :--- | :--- | :--- | :--- |
| **T-TLS-01** | Valid issued node client cert | TLS-Live | Handshake OK; peer leaf available to app | — (**WP1 PASS**; **WP2 PASS** Axum extension + leaf SHA-256 match) |
| **T-TLS-02** | Missing client certificate on worker route | TLS-Live | HTTP 401 (handshake may succeed under OptionalVerified) | TM-2C5-03 (**WP1/WP2 transport PASS**; **WP5 PASS** mounted routes → 401) |
| **T-TLS-03** | Invalid certificate chain / invalid signature | TLS-Live | Handshake failure | TM-2C5-20 (**WP1 PASS** foreign CA + `optional_verified_rejects_invalid_client_cert_signature`) |
| **T-TLS-04** | Expired leaf | TLS-Live / Unit | Handshake and/or profile reject → no auth | TM-2C5-04 (**WP1 PASS**) |
| **T-TLS-05** | Wrong EKU (no ClientAuth) | Unit + TLS-Live | Reject | TM-2C5-06 (**WP1 PASS**) |
| **T-TLS-06** | Wrong CA / foreign intermediate | TLS-Live | Handshake failure | TM-2C5-05 (**WP1 PASS**) |
| **T-TLS-07** | Invalid SAN (wrong SPIFFE) | Unit | `verify_node_certificate_der` fail → 401 | TM-2C5-07/25 (**Gate 2C.2 + WP3 reuse**) |
| **T-TLS-08** | Invalid CN / missing O=system:nodes | Unit | Reject | TM-2C5-08 (**Gate 2C.2 + WP3 reuse**) |
| **T-TLS-09** | Cert identity ≠ path node | TLS-Live + etcd | 403 | TM-2C5-09 (**WP4 PASS**; **WP5 PASS** OpenAPI mounts cross-node → 403) |

Reuse Gate 2C.1/2C.2 cert builders where possible; do not fork weaker fixtures.

---

## 3. Authentication tests

| ID | Case | Env | Expected | Threat |
| :--- | :--- | :--- | :--- | :--- |
| **T-AUTH-01** | Valid registered Issued cert + Issued enrollment | TLS-Live + etcd-Real | Authorized session → WP5 **501** (business deferred) | — (**WP3 PASS** session; **WP5 PASS** authz → 501) |
| **T-AUTH-02** | Unknown serial (no IssuedCertificateRecord) | TLS-Live + etcd | 401 | TM-2C5-13 (**WP3 PASS** deny) |
| **T-AUTH-03** | Duplicate/ambiguous directory binding (if detectable) | etcd | Deny | TM-2C5-10 (**create-only serial domain**; collision covered Gate 2C.3) |
| **T-AUTH-04** | Enrollment `Rejected` / `Revoked` | etcd | 401 | TM-2C5-13 (**eligibility Issued-only**; WP3 unit + state machine) |
| **T-AUTH-05** | Enrollment `IssuedPendingAudit` | etcd | 401 | TM-2C5-22 (**WP3 PASS**) |
| **T-AUTH-06** | Missing PeerClientCertificate extension | Unit | 401 | TM-2C5-03 (**WP3 PASS**) |
| **T-AUTH-07** | Forged `X-Node-ID` / identity headers | TLS-Live | Ignored; no auth from headers | TM-2C5-01/16 (**WP2+WP3 PASS** — no header channel) |
| **T-AUTH-08** | Body node identity mismatch | TLS-Live | 403; no silent substitute | TM-2C5-19 (**WP4 helpers**; WP5 stubs do not accept authoritative body identity) |
| **T-AUTH-09** | Serial binds Node A but CN claims B (malicious leaf should already fail profile; if directory mismatch) | etcd | 401 | TM-2C5-10 (**WP3 mismatch deny**) |
| **T-AUTH-10** | Bearer-only call to worker route | TLS-Live | 401 | TM-2C5-24 (**WP5 PASS** missing peer on mounted routes → 401) |

---

## 4. Authorization tests

| ID | Case | Env | Expected | Threat |
| :--- | :--- | :--- | :--- | :--- |
| **T-AUTHZ-01** | Node A accesses own path | TLS-Live + etcd | Allow (authz pass) → **501** stub | — (**WP4 PASS**; **WP5 PASS** five routes) |
| **T-AUTHZ-02** | Node A accesses Node B path | TLS-Live + etcd | 403 | TM-2C5-09 (**WP4 PASS**; **WP5 PASS**) |
| **T-AUTHZ-03** | Worker accesses `/api/v1alpha1/resources` create | TLS-Live | 403 | TM-2C5-11 (**deny-by-default**; worker nest not on `/resources`) |
| **T-AUTHZ-04** | Worker attempts cluster-level / leadership | TLS-Live | 403 | TM-2C5-11 (**not granted**) |
| **T-AUTHZ-05** | OIDC admin on enrollment approve | Existing | Allow (regression) | — (**OIDC suite PASS**) |
| **T-AUTHZ-06** | OIDC user without admin on approve | Existing | 403 | — (**existing Gate 2C.4**) |
| **T-AUTHZ-07** | OIDC admin Bearer-only on worker route | TLS-Live | 401 (mTLS required) | TM-2C5-24 (**WP5 PASS** missing peer → 401; OIDC routes isolated) |

---

## 5. Integration tests

| ID | Case | Env | Expected |
| :--- | :--- | :--- | :--- |
| **T-INT-01** | End-to-end rustls HTTPS mTLS to Axum worker mount | TLS-Live | Peer identity reaches handler via Extensions (**WP5 PASS** five routes) |
| **T-INT-02** | Verified peer identity propagation across keep-alive requests | TLS-Live | Same identity on connection (**WP2 PASS**; WP5 concurrent isolation) |
| **T-INT-03** | Axum middleware order (auth before handler) | TLS-Live | Handler not invoked on deny (**WP5 PASS** — deny never returns 501) |
| **T-INT-04** | Concurrent authentication requests | TLS-Live + etcd | No cross-principal mixups (**WP5 PASS**) |
| **T-INT-05** | etcd lookup failure | etcd down | 503 fail closed (**WP3**; enrollment suites) |
| **T-INT-06** | Audit sink failure | Unit/Int | Deny / 503 per existing fail-closed audit contract (**WP3/WP4**) |
| **T-INT-07** | Control-plane restart | TLS-Live + etcd | Prior Issued certs still authenticate; no in-memory-only trust (**Gate 2C.4**) |
| **T-INT-08** | Proxy / `X-Forwarded-Client-Cert` present | TLS-Live | Ignored for identity (**WP2/WP5 PASS**) |
| **T-INT-09** | Handshake timeout / connection limit smoke | TLS-Live | Existing 10s / 4096 behavior preserved |
| **T-INT-10** | OptionalVerified: bad cert still fails handshake; good OIDC without cert still works on admin routes | TLS-Live | Shared listener coexistence (**WP5** healthz + OIDC suite PASS) |

**Real etcd required:** T-AUTH-01..05, T-AUTHZ-01..02, T-INT-01/04/05/07.  
**Live TLS required:** all T-TLS-\* acceptance rows except pure Unit profile cases; all T-INT-01..04/08/10.

---

## 6. Audit tests

| ID | Case | Expected |
| :--- | :--- | :--- |
| **T-AUD-01** | Successful node authentication | Audit Allowed with serial/fingerprint/node ids (**WP3 PASS**; **WP6** `source_component=mtls_authn`) |
| **T-AUD-02** | Failed client cert auth | Audit Denied (**WP3 PASS**) |
| **T-AUD-03** | Identity mismatch / cross-node | Audit Denied reason (**WP3**; **WP4**; **WP6** route audits only after authz) |
| **T-AUD-04** | Revocation unavailable | Audit Denied/Unavailable (**WP3 PASS**) |
| **T-AUD-05** | Audit payload scrubbing | No private keys, PEM, JWT, Bearer, bootstrap/poll secrets (**WP6 PASS** `sanitize_audit_text` + suite) |
| **T-AUD-06** | Worker route unimplemented response | Failed audit `worker_route_response:unimplemented` per route (**WP6 PASS**) |
| **T-AUD-07** | Durable audit after restart | **N/A — not implemented**; tracing-only documented (**WP6**) |

---

## 7. Gate 2C.6 deferred tests (do not claim in 2C.5)

| Deferred ID | Topic |
| :--- | :--- |
| **T-2C6-01** | etcd revocation watch latency |
| **T-2C6-02** | Watch compaction + full relist recovery |
| **T-2C6-03** | Certificate renewal protocol |
| **T-2C6-04** | Rotation overlapping validity |
| **T-2C6-05** | Expiration enforcement after notAfter |
| **T-2C6-06** | Re-enrollment after revoke |
| **T-2C6-07** | Admin revoke propagation to live authentications |

Gate 2C.5 may include **point-get** revocation deny tests if PROPOSAL-2C5-REV-01 is approved (`T-REV-01` revoked serial → 401; `T-REV-02` unavailable → 503).

---

## 8. Acceptance verdict criteria (for future implementation gate)

Gate 2C.5 implementation acceptance (separate from this design) should require:

1. All CRITICAL/HIGH threat rows mapped to passing tests.
2. At least one Linux + real etcd evidence package (pattern from Gate 2C.4).
3. No production path that authenticates workers from HTTP headers.
4. No fail-open revocation behavior.
5. Explicit statement that renew/revoke watch lifecycle remains Gate 2C.6.
