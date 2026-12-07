# RUSTORA — Gate 2C.5 Security Threat Model

- **Gate:** Gate 2C.5 — Worker mTLS Authentication and Node Authorization
- **Date:** 2026-12-07
- **Method:** STRIDE + repository-specific abuse cases
- **Companion:** `GATE_2C_5_ARCHITECTURE_REVIEW.md`, `ADR-025`, `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`
- **WP0 assumption:** Five architecture proposals are **APPROVED**; mitigations are **DESIGN_APPROVED / IMPLEMENTATION_PENDING** until WP1–WP7 evidence lands
- **Rule:** Do not mark a threat **MITIGATED** until implementation and regression tests demonstrate the control

---

## 0. Approved decision → threat coverage (status)

| Decision | Primary threats addressed | Mitigation status |
| :--- | :--- | :--- |
| TLS-01 OptionalVerified + peer extensions only | TM-2C5-01, 02, 03, 05, 16, 20 | **DESIGN_APPROVED** / IMPLEMENTATION_PENDING |
| DIR-01 IssuedCertificateRecord directory | TM-2C5-07, 08, 10, 13, 22 | **DESIGN_APPROVED** / IMPLEMENTATION_PENDING |
| REV-01 fail-closed point-get | TM-2C5-15, revoked serial path | **DESIGN_APPROVED** / IMPLEMENTATION_PENDING |
| SCOPE-01 lifecycle → 2C.6 | Separates renew/revoke watch residual | **DESIGN_APPROVED** (boundary) |
| ROUTE-01 auth-gated stubs + self-scope | TM-2C5-09, 11, 18, 19, 24 | **DESIGN_APPROVED** / IMPLEMENTATION_PENDING |

Cross-node (TM-2C5-09), worker→admin (TM-2C5-11), forged headers (TM-2C5-01), foreign CA (TM-2C5-05), fail-open revocation (TM-2C5-15), proxy identity (TM-2C5-16), unknown records (TM-2C5-02/13), etcd failure (TM-2C5-15 + T-INT-05) remain **IMPLEMENTATION_PENDING**.

---

## 1. Assets

| Asset | Sensitivity |
| :--- | :--- |
| Control-plane HTTPS API | High |
| Node client private keys | Critical |
| Bootstrap / poll tokens | Critical |
| etcd issued-certificate & enrollment records | High |
| Audit trail integrity | High |
| OIDC admin sessions | High |
| Revocation status | High |

## 2. Trust boundaries

1. Worker host ↔ rustls `WebPkiClientVerifier`
2. Verified TLS connection ↔ Axum `Extensions` (`PeerClientCertificate`)
3. Authenticator ↔ etcd identity/revocation data
4. Authorization decision ↔ handler
5. Future reverse proxy (must **not** be trusted for identity until Phase architecture explicitly redesigns TLS termination)

## 3. Threat catalog

| Threat ID | STRIDE | Severity | Attack scenario | Impact | Existing mitigation | Required Gate 2C.5 mitigation | Regression test |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **TM-2C5-01** | Spoofing | **CRITICAL** | Attacker sends `X-Node-ID` / custom identity headers without client cert | Impersonate node | Headers unused today (no worker auth) | Authenticate **only** from `PeerClientCertificate`; ignore identity headers | Forged header + valid OIDC/user still denied on worker routes; forged header alone → 401 |
| **TM-2C5-02** | Spoofing | **CRITICAL** | Forged `Authorization` / spoofed principal injection via extensions from untrusted middleware | Admin privilege as worker | Extensions not populated by clients | Only `server.rs` after rustls may insert peer cert; handlers never parse cert from body | Extension injection unit test; negative body-cert test |
| **TM-2C5-03** | Spoofing | **HIGH** | Request without client certificate to worker route | Unauthenticated node ops | N/A | Middleware requires peer cert → 401 | Missing cert → 401 |
| **TM-2C5-04** | Tampering | **HIGH** | Expired leaf presented | Stale node acts as current | rustls/time + Gate 2C.2 validity | `verify_node_certificate_der` + TLS time checks | Expired leaf handshake/profile fail |
| **TM-2C5-05** | Spoofing | **CRITICAL** | Leaf signed by foreign / attacker CA | Fake node identity | Gate 2C.1 CA isolation tests | Trust only Node Issuing Intermediate roots in server verifier | Wrong CA → handshake fail |
| **TM-2C5-06** | Elevation | **HIGH** | Leaf with ServerAuth / missing ClientAuth EKU | Misuse of wrong-purpose cert | Gate 2C.2 EKU checks | Reuse `verify_node_certificate_der` ClientAuth requirement | Wrong EKU → 401 |
| **TM-2C5-07** | Spoofing | **HIGH** | Wrong SPIFFE URI (`/node/<other_uid>`) | UID confusion | Gate 2C.2 SAN exactness | Profile verify + directory UID match | Wrong SPIFFE → 401 |
| **TM-2C5-08** | Spoofing | **HIGH** | Wrong CN / missing `O=system:nodes` | Identity bypass | Gate 2C.2 subject rules | Same | Wrong CN/O → 401 |
| **TM-2C5-09** | Spoofing | **CRITICAL** | Valid CA leaf for Node A used against Node B path/body | Cross-node mutation | `assert_matches_node_name` exists unused | Enforce self-scope on every worker route | Node A → Node B → 403 |
| **TM-2C5-10** | Spoofing | **HIGH** | Two enrollments reuse same node name with different UIDs; attacker uses older cert | Name collision / stale binding | IssuedCertificateRecord binds serial→uid | Auth resolves by **serial**, then compares name+uid; reject mismatch | Serial/name/uid mismatch → deny |
| **TM-2C5-11** | Elevation | **CRITICAL** | Worker principal treated as cluster-admin via shared OIDC path | Full cluster compromise | Separate `PrincipalKind::WorkerNode` | Worker middleware never maps to admin; admin routes deny worker by default | Worker → `/resources` admin create → 403 |
| **TM-2C5-12** | Replay | **MEDIUM** | Capture HTTPS request and replay | Repeat status/heartbeat | TLS + HTTPS mandatory; no bearer node token | mTLS (PoP private key); optional future anti-replay for mutating APIs in 2D | Replay without private key fails TLS; with key is authenticated session (document residual risk) |
| **TM-2C5-13** | Tampering | **HIGH** | Stale etcd registration / deleted enrollment still allows cert | Ghost node | Enrollment Rejected/Revoked states | Directory eligibility checks; Rejected/Revoked/IssuedPendingAudit denied | Rejected enrollment cert → 401 |
| **TM-2C5-14** | Race | **MEDIUM** | Concurrent approve/reject/auth between etcd revisions | TOCTOU allow | etcd revisions | Fail closed on conflict/missing record; no cached Allow without invalidation design | Concurrent reject+auth stress |
| **TM-2C5-15** | DoS / Elevation | **CRITICAL** | Revocation service unavailable → allow | Revoked node continues | None today | **Unavailable ⇒ Deny** (`503`) | Lookup Unavailable → deny |
| **TM-2C5-16** | Spoofing | **CRITICAL** | TLS terminated at proxy; proxy injects client identity headers | Header-based impersonation | No proxy identity trust in Phase 2 | Document: end-to-end TLS to control plane; reject proxy header identity. Future ADR if edge terminate | Header identity ignored test |
| **TM-2C5-17** | Info / Elevation | **HIGH** | `--grpc-bind` exposed non-loopback | Bypass HTTPS worker auth | Loopback default | Preserve; regression that external bind remains disallowed without explicit Phase 3 ADR | Config/bind assertion test |
| **TM-2C5-18** | Elevation | **HIGH** | Route misconfiguration: worker path under OIDC-only or public | Auth bypass | Router structure | Explicit mount + inventory; deny-by-default for new routes | Inventory CI / route table test |
| **TM-2C5-19** | Spoofing | **MEDIUM** | Request body claims different `nodeName` than cert | Confused write | N/A | Compare body/path to principal; never substitute | Body mismatch → 403 |
| **TM-2C5-20** | Tampering | **HIGH** | Invalid / incomplete chain presented | Fake trust | rustls verifier | Handshake failure before Axum | Broken chain → TLS fail |
| **TM-2C5-21** | Denial | **MEDIUM** | Flood concurrent mTLS handshakes | Exhaust listeners | 4096 conn limit, 10s handshake timeout | Keep limits; document; no auth cache that skips revoke | Load/limit regression |
| **TM-2C5-22** | Elevation | **HIGH** | Authenticating `IssuedPendingAudit` cert before audit durability | Covert node with incomplete audit | Gate 2C.4 state | Deny worker auth until `Issued` | PendingAudit → 401 |
| **TM-2C5-23** | Info Disclosure | **LOW** | Audit logs dump cert PEM / keys / poll tokens | Secret leakage | Existing audit discipline | Audit serial, fingerprint, node ids only | Audit payload negative assertions |
| **TM-2C5-24** | Elevation | **MEDIUM** | OIDC user calls worker mTLS route without cert | Accidental privilege | Separate schemes in OpenAPI | Worker routes require mTLS; OIDC alone insufficient | Bearer-only → 401 on worker route |
| **TM-2C5-25** | Spoofing | **MEDIUM** | Invalid SAN DNS/email distractors | Confused identity | Gate 2C.2 SAN rules | Exact SPIFFE URI only | Invalid SAN → 401 |

---

## 4. Residual risks (accepted until later gates)

| Residual | Owner | Notes |
| :--- | :--- | :--- |
| Replay of authenticated mTLS requests with stolen private key | 2C.6 / ops | Rotate/revoke; short-lived certs |
| Revocation watch lag / compaction | Gate 2C.6 | Point-get may be slower but fail-closed |
| Full node lifecycle races with Gate 2D controllers | Gate 2D | Directory evolves |
| Proxy TLS termination | Future ADR | Not supported in Gate 2C.5 |

---

## 5. Security conclusions

1. The dominant Critical class is **identity establishment from non-cryptographic inputs** — Gate 2C.5 must eliminate that class by construction (**DESIGN_APPROVED** via TLS-01 / ROUTE-01).
2. Second Critical class is **fail-open revocation** — forbidden (**DESIGN_APPROVED** via REV-01).
3. Third Critical class is **worker→admin privilege confusion** — separate middleware and RBAC defaults (**DESIGN_APPROVED**).
4. Existing Gate 2C.1–2C.2 crypto profile work is the correct verification engine; do not weaken it.

Threat-model **implementation** acceptance still requires every **CRITICAL/HIGH** row to have passing evidence in `GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` (WP7).
