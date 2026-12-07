# RUSTORA — Gate 2C.5 Final Acceptance Matrix

- **Date:** 2026-12-07
- **Gate verdict:** **`GATE_2C_5_ACCEPTED_WITH_LIMITATIONS`**
- **Companion:** `GATE_2C_5_WP7_FINAL_ACCEPTANCE_REPORT.md`

| ID | Requirement | Evidence | Status |
| :--- | :--- | :--- | :---: |
| **G2C5-01** | WP0 decision lock (ADR-025) | WP0 report | **PASS** |
| **G2C5-02** | OptionalVerified TLS (WP1) | WP1 report + rustls unit/live | **PASS** (Linux re-run open) |
| **G2C5-03** | Peer certificate extraction (WP2) | WP2 suite 8/8 | **PASS** (Linux open) |
| **G2C5-04** | ClientCertAuthenticator + etcd directory/revocation (WP3) | WP3 suite 4/4 real etcd | **PASS** (Linux open) |
| **G2C5-05** | Worker authz + self-scope (WP4) | WP4 suite 7/7 | **PASS** (Linux open) |
| **G2C5-06** | Five OpenAPI worker routes + 501 stubs (WP5) | WP5 suite 5/5 | **PASS** (Linux open) |
| **G2C5-07** | Security audit integration (WP6) | WP6 suite + coverage matrix | **PASS** with tracing-only durability limitation |
| **G2C5-08** | Control-plane binary wires EnrollmentService + ClientCertAuthenticator (WP7) | `security_wiring` + CP main + WP7 suite 2/2 | **PASS** (Windows) |
| **G2C5-09** | Full security chain real rustls + real etcd | WP5 + WP7 wiring tests | **PASS** (Windows) |
| **G2C5-10** | OIDC / admin isolation regression | `control_plane_api_security_events` 8/8 | **PASS** |
| **G2C5-11** | Gate 2C.3/2C.4 enrollment regression | bootstrap 9/9 + approval 6/6 | **PASS** |
| **G2C5-12** | cargo deny advisories | serde_json → 1.0.157; deny ok | **PASS** |
| **G2C5-13** | Linux Ubuntu verification | WSL no rustc; no local pinned rust image pulled | **OPEN LIMITATION** |
| **G2C5-14** | Durable audit storage | Tracing only (ADR-020 Phase 1) | **ACCEPTED LIMITATION** (not production-grade durable) |
| **G2C5-15** | Gate 2C.6 renew/revoke / Gate 2D business | Out of scope | **N/A — not started** |

## Explicit limitations (do not waive)

1. No native Linux WP7 re-run in this session.
2. Audit = emitted + tracing-accepted only (not persisted / recoverable / integrity-verifiable).
3. OIDC REST audit remains best-effort (fail-closed reserved for enrollment/CA/worker paths).
4. TLS handshake failures before HTTP are not audited.
5. No audit retrieval API / signing / hash-chain.
6. Product is **not** production-ready; **no** Kubernetes conformance claim.
