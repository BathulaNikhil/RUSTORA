# RUSTORA — Gate 2C Implementation Plan (Increments 2C.1 – 2C.7)

- **Status:** Active (Gate 2C Authorized; **Gate 2C.1–2C.3 ACCEPTED**; **Gate 2C.4 = `GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`** — Windows + Ubuntu 24.04.1 + real etcd v3.5.17 verified; **Gate 2C.5 = WP0 accepted; WP1 = `WP1_ACCEPTED_WITH_LIMITATIONS`** (`GATE_2C_5_WP1_TLS_IMPLEMENTATION_REPORT.md`); **WP2+ pending authorization**; **Gate 2C.6–2C.7 not started / not authorized**)
- **Owner:** Principal Architect & Security Engineer
- **Traces to:** `ADR-020`, `ADR-022`, `ADR-023`, `ADR-025`, `GATE_2C_ARCHITECTURE.md`, `GATE_2C_SECURITY_DESIGN.md`, `GATE_2C_ENROLLMENT_PROTOCOL.md`, `GATE_2C_CERTIFICATE_LIFECYCLE.md`, `GATE_2C_ACCEPTANCE_MATRIX.md`, `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`, `GATE_2C_5_WP1_TLS_IMPLEMENTATION_REPORT.md`

---

## 1. Preserved Architectural Guardrails

1. HTTPS + mTLS runs through the existing audited `rustls` (`ring`) server (`crates/rustora-api/src/server.rs`).
2. `--grpc-bind` remains strictly loopback-only (`127.0.0.1` / `::1`) until Phase 3 implements and audits a dedicated Tonic `tls-ring` mTLS listener.
3. Two-tier Cluster CA: **Offline Root CA (`pathLen=1`)** -> **Online Node Issuing Intermediate CA (`pathLen=0`, `ClientAuth`-scoped)**.
4. Root CA private key is NEVER loaded by online control-plane instances; Intermediate CA private key is NEVER stored in `etcd`.
5. Node identity binds RFC 1123 `node_name` (`CN=system:node:<node_name>`) and immutable non-nil UUIDv4 `node_uid` (`SAN URI=spiffe://rustora.local/node/<node_uid>`).
6. Bootstrap tokens are single-use 256-bit CSPRNG secrets (`rbt_<token_id>.<secret>`) stored only as SHA-256 digests in `etcd`, compared in constant time, and consumed atomically in the same `etcd` transaction as enrollment creation.
7. Manual enrollment approval is the default; automatic approval requires BOTH global cluster policy authorization AND explicit per-token `autoApprove: true`.
8. Revocation and identity validation fail closed; HTTP headers are never trusted for client certificate identity.
9. Certificate serial uniqueness is an authoritative cluster-wide invariant: collisions are handled without ever overwriting existing certificate or revocation records.
10. Zero Gate 2D implementation begins until Gate 2C is independently audited and accepted.

---

## 2. Increment Breakdown & Dependencies

| Increment | Scope & Owned Modules | Mandatory Verification Gate | Status |
| :--- | :--- | :--- | :---: |
| **Gate 2C.1** | **Cluster CA Foundation** (`crates/rustora-security/src/ca.rs`, `Cargo.toml`, `rustora-security/Cargo.toml`, `lib.rs`): `NodeCertificateAuthority` trait, two-tier Root + Intermediate `LocalClusterCa`, offline Root CA vs. online Intermediate CA file loading/protection/rotation, strict CSR cryptographic verification & profile stamping, real `tokio-rustls` two-tier mTLS handshake test. | Unit + live mTLS chain tests, Unix `0600` key-permission enforcement, `fmt`, `clippy -D warnings`, `cargo deny check`, Phase 1 + Gate 2B regression green, security & reliability review. | **ACCEPTED** (`GATE_2C_1_REPORT.md`) |
| **Gate 2C.2** | **Node Identity & CSR Validation** (`crates/rustora-security/src/node_identity.rs`, `ca.rs`, `lib.rs`, `Cargo.toml`): Strict RFC 1123 node-name & RFC 4122 `UUIDv4` `NodeIdentity`, PKCS#10 CSR parsing & `ring` proof-of-possession, strict subject/extension/PKCS#9 allowlists, `ring::rand::SystemRandom` 128-bit CSPRNG serials, explicit `BasicConstraints(CA=false)` & `ClientAuth`-only certificate profile verification, cross-node impersonation prevention, and fail-closed `AuditedNodeCa`. | Positive & negative tests for every validation rule, live issuance & verification, 2nd-pass forensic review, Windows & native Ubuntu 24.04.1 LTS regression, `fmt`, `clippy -D warnings`, `cargo deny check`. | **ACCEPTED** (`GATE_2C_2_REPORT.md`) |
| **Gate 2C.3** | **Bootstrap Token & Secure Enrollment** (`crates/rustora-security/src/enrollment.rs`, `crates/rustora-api/src/enrollment_store.rs`, `crates/rustora-state/src/etcd.rs`, `tests/tests/gate2c_bootstrap_enrollment.rs`): 256-bit CSPRNG `rbt_<id>.<secret>` & `ept_<uuid>.<secret>` tokens with `zeroize`, SHA-256 digest-only `etcd` storage, `subtle` constant-time digest comparison & anti-oracle protection, atomic single-use `etcd` `StateTransaction` consuming token + creating `EnrollmentRecord` (+ `IssuedCertificateRecord` on policy-gated auto-approve), expiry/revocation/`allowedNodeName`, fail-closed audit + guarded rollback, carry-forward CA serial collision preservation. | All 15 mandatory security scenarios against real `etcd v3.5.17` (including concurrent race, mid-flight TCP disconnect, restart durability, audit outage, secret non-leakage, serial collision), 2nd-pass forensic review, Windows + native Ubuntu 24.04.1 LTS regression, `fmt`, `clippy -D warnings`, `cargo deny check`. | **ACCEPTED** (`GATE_2C_3_REPORT.md`) |
| **Gate 2C.4** | **Enrollment Approval Workflow** (`enrollment.rs` state machine incl. `IssuedPendingAudit`, `enrollment_store.rs` approve/reject/recover/list/inspect/poll, `enrollment_routes.rs` OIDC/RBAC HTTP, OpenAPI, `tests/gate2c_enrollment_approval.rs`): manual approve/reject default, RBAC before protected ops, identity/CSR revalidation from persisted enrollment, atomic concurrency-safe issuance via accepted `AuditedNodeCa`, duplicate prevention, rejection/expiry enforcement, structured audit, fail-closed etcd/audit handling, poll-token result retrieval, authorized recovery without serial reuse. | Mandatory OIDC/RBAC/approval/concurrency/expiry/disconnect/restart/poll/secret-leakage matrix on Windows + Ubuntu 24.04 + real `etcd v3.5.17`; independent security & reliability reviews; forensic second pass. | **`GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`** (`GATE_2C_4_REPORT.md`, `GATE_2C_4_LINUX_VERIFICATION_REPORT.md`) |
| **Gate 2C.5** | **Worker mTLS Authentication & Node Authorization** (`tls` OptionalVerified, `server.rs` peer-cert extensions, `mtls_authn` / `ClientCertAuthenticator`, etcd `IssuedCertificateRecord` directory + point-get `RevocationLookup`, worker middleware + self-scope, auth-gated OpenAPI stubs for five `mtlsClientCert` routes, security audit, acceptance tests). **Does not** implement renew/revoke handlers or `EtcdRevocationCache`. See `ADR-025`, `GATE_2C_5_IMPLEMENTATION_PLAN.md`. | Live `rustls` HTTPS mTLS + real `etcd` authn/authz/self-scope/fail-closed revocation matrix (`GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md`). | **WP0 ACCEPTED**; **WP1/WP2 = ACCEPTED_WITH_LIMITATIONS**; WP3+ pending authorization |
| **Gate 2C.6** | **Certificate Lifecycle + Worker Credential Client** — Control plane: renew/rotate/revoke HTTP, expiry/re-enrollment workflows, `EtcdRevocationCache` (watch + compaction relist) implementing Gate 2C.5 `RevocationLookup`. Worker agent: local P-256 keypair/CSR, bootstrap submit + bounded poll, atomic staged key/cert activation (`0600` + parent-dir `fsync`), hot mTLS client reload (`crates/rustora-node-agent`, `apps/rustora-agent`). | Live renew/revoke + watch cache + worker rotation/re-enrollment evidence on real `etcd`. | **NOT STARTED / NOT AUTHORIZED** |
| **Gate 2C.7** | **Full Gate 2C Integration, Fault Injection, Security Suite & Independent Audit** (`tests/gate2c_enrollment_mtls_security.rs`, Linux CI update): Complete negative security matrix (`G2C-SEC-01`..`12`), control-plane restart & etcd compaction revocation persistence, native Ubuntu 24.04 validation, independent Gate 2C audit. | 100% of `GATE_2C_ACCEPTANCE_MATRIX.md` green on real `etcd v3.5.17` and native Ubuntu 24.04 Linux; zero unresolved CRITICAL/HIGH audit findings. | **NOT STARTED** |

---

## 3. Intermediate CA Key Protection, Backup & Recovery Design (Gate 2C.1)

1. **Strict Root / Intermediate Separation:**
   - Offline provisioning generates `root-ca.crt` (public trust anchor) and `root-ca.key` (offline-only, `0600`, stored in operator HSM/offline vault — NEVER mounted onto control-plane servers).
   - Offline provisioning signs `node-issuing-ca.crt` (`CA=true, pathLen=0, EKU=ClientAuth`) + `node-issuing-ca.key` (`0600`) for control-plane hosts.
   - `LocalClusterCa` strictly refuses to load a CA whose `pathLen > 0` or `unconstrained` (preventing accidental mounting of the Root CA on an online control plane!) and refuses any intermediate certificate not cryptographically signed by the configured Root CA.
2. **Host File Protection (Linux):**
   - `LocalClusterCa::from_pem_files()` inspects `symlink_metadata` (rejects symlinks and non-regular files), caps file size (`<= 64 KiB`), and on Unix **fails closed if `node-issuing-ca.key` has any group or world permission bits set (`mode & 0o077 != 0`)**.
   - Key bytes are wrapped in `Redacted<String>` and omitted from all `Debug`/`Display`/`Serialize` outputs and `tracing` logs.
   - Intermediate CA private key is NEVER persisted in `etcd`.
3. **Backup, Rotation & Compromise Recovery:**
   - **Planned Intermediate Rotation (Zero Worker Disruption):** Using the offline Root CA (`RootCaBundle::issue_intermediate_ca`), operators mint a new Node Issuing Intermediate CA (`node-issuing-ca-v2.crt/.key`) chaining to the *same* Root CA trust anchor, deploy it to control-plane instances, and restart/reload. Existing worker leaf certificates signed by the previous intermediate continue verifying against the Root CA until natural renewal (`>= 70%` TTL), while all new enrollments and renewals receive chains rooted in `v2`.
   - **Intermediate Compromise Recovery:** Revoke compromised intermediate / rotate Root CA bundle (dual-root trust bundle during transition), mint fresh Intermediate CA, revoke affected worker serials in `etcd`, and re-enroll workers.
   - **Control-Plane Host Loss:** Restore `node-issuing-ca.crt/.key` from encrypted offline secrets backup (or mint a fresh intermediate from offline Root CA); all authoritative revocation and enrollment records persist in `etcd`.
