# RUSTORA — Gate 2C Acceptance Matrix

- **Status:** In Progress — **Gate 2C.1 ACCEPTED**; **Gate 2C.2 ACCEPTED**; **Gate 2C.3 Verified (`GATE_2C_3_REPORT.md`) — Awaiting Formal Acceptance**; Gate 2C.4–2C.7 Not Yet Started
- **Owner:** Principal Architect, Security Engineer & QA Engineer
- **Precondition:** Gate 2B closed with native Linux validation evidence (`GATE_2B_LINUX_VALIDATION_REPORT.md`) and user approval of Gate 2C architecture docs.

Gate 2C CANNOT be declared complete until **every row** below has repeatable passing automated test evidence against real `etcd v3.5.17` and a live `rustls` HTTPS/mTLS server (on both Windows workspace and native Ubuntu 24.04 Linux CI).

---

## 1. Functional & Protocol Acceptance Criteria

| ID | Requirement | Required Test / Evidence | Status |
| :--- | :--- | :--- | :---: |
| **G2C-01** | Two-tier `LocalClusterCa` (Root CA + Intermediate Issuing CA) behind `NodeCertificateAuthority` trait | Unit & live mTLS tests (`rustora_security::ca::tests::*`, 6 tests on native Ubuntu 24.04 Linux & 5 on Windows) verifying Root (`pathLen=1`), Intermediate (`pathLen=0`, `ClientAuth`), leaf (`CA=false`, `ClientAuth` EKU only, `CN=system:node:<name>`, `O=system:nodes`, `SAN=spiffe://rustora.local/node/<uid>`), intermediate rotation, and Unix `0600`/symlink guards | **ACCEPTED (Gate 2C.1)** |
| **G2C-01B** | Node Identity (`RFC 1123` + strict `RFC 4122 UUIDv4`), PKCS#10 CSR proof-of-possession, strict subject/URI SAN/extension validation, CSPRNG 128-bit serials, issued certificate verification, cross-node impersonation guard, and fail-closed `AuditedNodeCa` | 8 dedicated unit & live issuance tests (`rustora_security::node_identity::tests::*`) + 6 `ca::tests::*` passing on Windows & native Ubuntu 24.04.1 LTS; 2nd-pass forensic hardening verified (`GATE_2C_2_REPORT.md`) | **ACCEPTED (Gate 2C.2)** |
| **G2C-02** | Bootstrap token minting (256-bit `rbt_<id>.<secret>`), SHA-256 digest-only `etcd` storage, constant-time verification, atomic single-use consumption + enrollment record creation, expiration/revocation/`allowedNodeName`/audit & CA serial uniqueness | 2 `rustora-security::enrollment` tests + 5 `rustora-api::enrollment_store` unit/fault-injection/forensic tests + 9 `tests/gate2c_bootstrap_enrollment.rs` real `etcd v3.5.17` tests passing on Windows & native Ubuntu 24.04.1 LTS (`GATE_2C_3_REPORT.md`, `GATE_2C_3_SECURITY_REVIEW.md`, `GATE_2C_3_RELIABILITY_REVIEW.md`). *HTTP OIDC/RBAC route exposure remains scoped to Gate 2C.5.* | **PASS — CORE & REAL `etcd` (Gate 2C.3); HTTP routes pending Gate 2C.5** |
| **G2C-03** | Manual enrollment approval (default `autoApprove=false`) | Core `EnrollmentState::Pending` default & atomic persistence verified in Gate 2C.3 real `etcd` tests; end-to-end HTTP `/approve` + worker poll + mTLS install pending Gate 2C.5–2C.6 | **PARTIAL (Core Pending state PASS in Gate 2C.3; HTTP `/approve` & worker pending Gate 2C.5–2C.6)** |
| **G2C-04** | Manual enrollment rejection | End-to-end test: OIDC admin calls `/reject` -> enrollment transitions to `Rejected` -> worker stops polling and fails closed | **NOT STARTED (Gate 2C.5–2C.6)** |
| **G2C-05** | Policy-gated automatic approval | Core policy gate (requires BOTH global `allow_global_auto_approve=true` AND per-token `auto_approve=true`, atomic cert+serial commit) verified on real `etcd` in Gate 2C.3 (`real_etcd_concurrent_consumption_has_exactly_one_winner`, `real_etcd_invalid_policy_token_creation_rejected`); HTTP/worker E2E pending Gate 2C.5–2C.6 | **PARTIAL (Core policy & atomic issuance PASS in Gate 2C.3; HTTP/worker E2E pending Gate 2C.5–2C.6)** |
| **G2C-06** | Authenticated mTLS renewal & atomic key/cert rotation | End-to-end test: enrolled worker generates new keypair+CSR, calls `/credentials/renew` over mTLS, receives new `serial_hex`, atomically rotates files, reconnects with new cert | **NOT STARTED (Gate 2C.5–2C.6)** |
| **G2C-07** | Immediate per-serial revocation across restarts & `etcd` compaction | End-to-end test: admin calls `/credentials/revoke` -> `EtcdRevocationCache` immediately rejects revoked cert with `401` (including on existing keep-alive connection and after control-plane restart) | **NOT STARTED (Gate 2C.4–2C.5)** |

---

## 2. Mandatory Security Negative Tests

| ID | Security Scenario | Expected Result | Status |
| :--- | :--- | :--- | :---: |
| **G2C-SEC-01** | Unauthenticated, malformed, unknown, or digest-mismatched bootstrap token (plus anti-oracle check) | `401 Unauthenticated` + `Denied` audit event; zero `token_id` existence/timing oracle | **PASS — CORE & REAL `etcd` (Gate 2C.3); HTTP wiring pending Gate 2C.5** |
| **G2C-SEC-02** | Expired or revoked bootstrap token | `401 Unauthenticated` + `Denied` audit event (verified with real 2s TTL wait & live `etcd` revocation) | **PASS — CORE & REAL `etcd` (Gate 2C.3); HTTP wiring pending Gate 2C.5** |
| **G2C-SEC-03** | Single-use bootstrap token replay (sequential, restart, and concurrent racing workers) | Exactly 1 winner via atomic `etcd` `StateTransaction` (`ModRevisionEquals`); all replays fail (`401`/`409`) + `Denied` audit event; failed txn/disconnect never leaves orphan enrollment | **PASS — CORE & REAL `etcd` (Gate 2C.3); HTTP wiring pending Gate 2C.5** |
| **G2C-SEC-04** | CSR tampering (`CA=true`, `ServerAuth`, forged/missing `CN`, spoofed `O`/RDN/SAN/KeyUsage, duplicate/disallowed PKCS#9 attrs, invalid signature, P-384 curve) | Rejected (`400 InvalidArgument`) + `Denied` audit event; CA never signs | **PARTIAL (Core CSR validation + `AuditedNodeCa` PASS in Gate 2C.2/2C.3; HTTP routes pending Gate 2C.5)** |
| **G2C-SEC-05** | Untrusted / foreign-CA / self-signed client certificate | Rejected at `rustls` TLS handshake before reaching Axum handlers | **PARTIAL (rustls 2-tier mTLS + issuer verification PASS in Gate 2C.1/2C.2; Axum integration pending Gate 2C.4)** |
| **G2C-SEC-06** | Expired worker client certificate (real short-TTL cert) | Rejected (`401 Unauthenticated`) on all worker endpoints including `/renew` | **PARTIAL (X.509 expiry & issuer-window verification PASS in Gate 2C.2; HTTP routes pending Gate 2C.4/2C.5)** |
| **G2C-SEC-07** | Revoked worker certificate | Immediately rejected (`401 Unauthenticated`) + `Denied` audit event | **NOT STARTED (Gate 2C.4–2C.5)** |
| **G2C-SEC-08** | Cross-node impersonation (`worker-1` cert or token restricted to `worker-1` used by `worker-2`) | Rejected (`403 PermissionDenied`) + `Denied` audit event | **PARTIAL (`allowedNodeName` + `NodeIdentity::assert_matches` & CSR/cert impersonation guards PASS in Gate 2C.2/2C.3; HTTP mTLS routes pending Gate 2C.4/2C.5)** |
| **G2C-SEC-09** | Missing client certificate on mTLS worker route (despite shared HTTPS listener) | Rejected (`401 Unauthenticated`) | **NOT STARTED (Gate 2C.4)** |
| **G2C-SEC-10** | Secret non-leakage in logs, error payloads, `etcd` records, and `AuditEvent`s | Automated assertion that raw bootstrap token, poll token, and PEM private keys never appear in `etcd` values, `AuditEvent` JSON, `Debug`/`Display`/`Serialize`, or errors; raw secret buffers zeroized | **PASS — CA, TOKENS, `etcd` & AUDIT (Gate 2C.1–2C.3); HTTP/worker log capture pending Gate 2C.5–2C.6** |
| **G2C-SEC-11** | Loopback-only `--grpc-bind` preservation | Existing Phase 1 startup guard test remains green; zero non-loopback plaintext gRPC allowed | **PASS (Preserved in Gate 2C.3)** |
| **G2C-SEC-12** | Carry-forward CA serial uniqueness invariant | `KeyNotExists(issuedcertificates/<serial>)` AND `KeyNotExists(revocations/<serial>)` in `etcd`; detected collisions never overwrite existing cert or revocation records | **PASS — REAL `etcd` (Gate 2C.3)** |

---

## 3. Quality & Regression Gates

| Gate | Requirement | Status |
| :--- | :--- | :---: |
| Formatting & Lint | `cargo fmt --all -- --check` & `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings, `#![forbid(unsafe_code)]`, `unwrap/expect/panic = deny`) | **PASS (Gate 2C.3 — Windows & Ubuntu 24.04.1)** |
| Supply Chain | `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`) | **PASS (Gate 2C.3 — zero new external crates)** |
| Dependency Isolation | `cargo tree -p rustora-agent` confirms zero `rustora-state`, `etcd-client`, `rustora-events`, or PostgreSQL dependencies | **PASS (Gate 2C.3 — 0 forbidden deps on Windows & Ubuntu 24.04.1)** |
| Regression & Real `etcd` Suite | All Phase 1 tests + all 18 Gate 2B Linux tests + 27 `rustora-security` tests + 11 `rustora-api` tests + **28 real `etcd v3.5.17` integration tests** (**108 unique passed** on Ubuntu 24.04.1; **104 unique passed** on Windows; 0 failed) | **PASS (Gate 2C.3)** |
| Independent Audit | Gate 2C independent code + security review completed before Gate 2D begins | **PENDING (Gate 2C.7)** |
