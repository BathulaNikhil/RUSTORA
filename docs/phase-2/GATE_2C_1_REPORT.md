# RUSTORA — Gate 2C.1 Report: Cluster CA Foundation

- **Increment:** Gate 2C.1 — Cluster CA Foundation
- **Date:** 2026-12-04
- **Status:** **IMPLEMENTED & VERIFIED (Windows + Native Ubuntu 24.04.1 LTS) — Awaiting Explicit Acceptance Before Gate 2C.2**
- **Owned Crate / Modules:** `crates/rustora-security/src/ca.rs`, `crates/rustora-security/src/lib.rs`, `crates/rustora-security/Cargo.toml`, `Cargo.toml`
- **Traces to:** `ADR-020`, `ADR-022`, `ADR-023`, `GATE_2C_ARCHITECTURE.md`, `GATE_2C_SECURITY_DESIGN.md`, `GATE_2C_CERTIFICATE_LIFECYCLE.md`, `GATE_2C_IMPLEMENTATION_PLAN.md`

---

## 1. Implementation Report

### 1.1 Dependency Audit & Zero-New-Crate Approach
Inspecting `Cargo.toml` and `Cargo.lock` confirmed all cryptographic primitives required for Gate 2C.1 were already present in the audited workspace dependency graph:
- Enabled `x509-parser` feature `verify` (uses existing `ring` backend for PKCS#10 CSR and X.509 certificate signature verification).
- Enabled `rcgen` feature `x509-parser` (enables parsing CSRs and loading persisted Intermediate CA PEM certificates via `Issuer::from_ca_cert_pem`).
- Promoted `rcgen` from `[dev-dependencies]` to `[dependencies]` in `crates/rustora-security/Cargo.toml` and exposed existing lockfile crate `time = "0.3.55"` in `[workspace.dependencies]` for exact ASN.1 UTC validity timestamp encoding.
- **Zero new external crates** were added to `Cargo.lock`, and `cargo deny check` passes with zero advisories, bans, license violations, or untrusted sources.

### 1.2 Implemented CA Architecture (`crates/rustora-security/src/ca.rs`)
1. **Strict Two-Tier Trust Hierarchy:**
   - **Offline Cluster Root CA (`RootCaBundle`):** `ECDSA P-256` (`PKCS_ECDSA_P256_SHA256`), `BasicConstraints(CA=true, pathLen=1)`, `KeyUsage(KeyCertSign, CrlSign)`, 10-year default lifetime, private key wrapped in `Redacted<String>`. Exposes offline signing helpers `issue_intermediate_ca` and `issue_server_tls_certificate` (with `ServerAuth` EKU only).
   - **Online Node Issuing Intermediate CA (`IntermediateCaBundle` / `LocalClusterCa`):** `ECDSA P-256`, `BasicConstraints(CA=true, pathLen=0)`, `KeyUsage(KeyCertSign, CrlSign)`, `ExtendedKeyUsage(ClientAuth)`, 1-year default lifetime, signed by the Root CA.
   - **Offline Separation Guard:** `LocalClusterCa` stores ONLY the Root CA public certificate (`root_ca_cert_pem`), the Intermediate CA certificate (`intermediate_cert_pem`), and the Intermediate CA `Issuer`. It **never** loads or accepts a Root CA private key, and `validate_intermediate_ca_x509` rejects any CA lacking `CA=true, pathLen=0`, missing `KeyCertSign`, carrying `ServerAuth`/`Any` EKU, or failing cryptographic signature verification against the Root CA.
2. **Replaceable Signer Trait (`NodeCertificateAuthority`):**
   - Async trait exposing `trust_bundle_pem()`, `issuing_ca_cert_pem()`, `issuing_ca_metadata()`, and `issue_node_certificate(&NodeCertIssueRequest) -> Result<IssuedNodeCertificate>`.
   - Designed so Phase 3+ external PKI / HSM / KMS / Vault backends implement the same trait without touching enrollment or API handlers.
3. **Strict CSR Validation & Authoritative Profile Stamping:**
   - `validate_and_parse_node_csr` enforces a 16 KiB size ceiling, single `CERTIFICATE REQUEST` PEM block, cryptographic proof-of-possession signature verification (`ring`), approved public key algorithm allowlist (`ECDSA P-256` or `Ed25519` only), exact single UTF-8 `CommonName == system:node:<node_name>`, and rejects any CSR requesting `CA=true`, `KeyCertSign`, `CrlSign`, non-`ClientAuth` EKUs, or caller-supplied `SubjectAlternativeName` extensions.
   - `issue_node_certificate` discards all untrusted CSR attributes/extensions and builds a fresh server-authoritative X.509 leaf profile:
     - `CN = system:node:<node_name>`, `O = system:nodes`
     - `SAN URI = spiffe://rustora.local/node/<node_uid>` (non-nil UUIDv4 required)
     - `BasicConstraints(CA=false)`
     - `KeyUsage(DigitalSignature)`
     - `ExtendedKeyUsage(ClientAuth)` ONLY
     - Random positive 128-bit serial (`MSB` forced into `0x01..=0x7f` so DER encoding matches `x509-parser::raw_serial()` byte-for-byte in colon-free lowercase hex `serial_hex`)
     - Leaf validity strictly clamped to never exceed the issuing Intermediate CA's `not_after`.
   - Returns both `leaf_cert_pem` and full two-tier `cert_chain_pem` (`leaf + intermediate`) plus `ca_bundle_pem` (Root CA).
4. **Intermediate CA Key Protection, Backup & Recovery:**
   - `LocalClusterCa::from_pem_files()` checks `symlink_metadata` (rejects symlinks and non-regular files), caps PEM size at 64 KiB, and on Unix **fails closed** if `intermediate_key_path` has any group or world bits set (`mode & 0o077 != 0`).
   - Planned rotation under the same offline Root CA (`inter_v1 -> inter_v2`), compromise recovery, and host-loss recovery procedures are documented in `docs/phase-2/GATE_2C_IMPLEMENTATION_PLAN.md` Section 3 and verified by automated rotation tests.

### 1.3 Changed & Added Files
- `Cargo.toml` — enabled `x509-parser/verify`, `rcgen/x509-parser`, and exposed existing `time = "0.3.55"`.
- `crates/rustora-security/Cargo.toml` — promoted `rcgen` to `[dependencies]`, added `time`.
- `crates/rustora-security/src/ca.rs` (NEW) — full two-tier Cluster CA foundation + 6 unit/integration tests (including live `tokio-rustls` 2-tier mTLS handshake and Unix `0600`/symlink guard test).
- `crates/rustora-security/src/lib.rs` — exported `pub mod ca;` and public CA types/helpers.
- `docs/phase-2/GATE_2C_IMPLEMENTATION_PLAN.md` (NEW) — full Gate 2C.1–2C.7 plan & Intermediate CA key protection/backup/recovery design.
- `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` — updated `G2C-01` and quality/regression rows with verified Gate 2C.1 evidence.
- `docs/phase-2/GATE_2C_1_REPORT.md` (NEW) — this increment report.

---

## 2. Executed Verification & Test Evidence

### 2.1 Windows Workspace Verification (`stable-x86_64-pc-windows-gnu`)
- `cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check` — **PASS**
- `cargo +stable-x86_64-pc-windows-gnu clippy --workspace --all-targets -- -D warnings` — **PASS (0 warnings)**
- `cargo deny check` — **PASS** (`advisories ok, bans ok, licenses ok, sources ok`)
- `cargo +stable-x86_64-pc-windows-gnu test --workspace` — **PASS (70 passed, 0 failed, 10 ignored live-etcd)**
  - `rustora-security`: **16 passed, 0 failed** (all 5 non-Unix-gated `ca::tests::*` + 11 existing Phase 1 security tests)
  - `rustora-node-agent`: **15 passed, 0 failed** (Gate 2B regression intact)
  - `rustora-core`: **15 passed, 0 failed**
  - `rustora-api`: **6 passed, 0 failed**
  - `rustora-events`: **2 passed, 0 failed**
  - `rustora-observability`: **3 passed, 0 failed**
  - `rustora-state`: **4 passed, 0 failed**
  - `rustora-integration-tests`: **9 passed, 0 failed, 10 ignored live-etcd**
- `cargo tree -p rustora-agent | Select-String -Pattern 'etcd-client|rustora-state|rustora-events|sqlx|postgres'` — **PASS (0 matches)**

### 2.2 Native Linux Verification (Ubuntu 24.04.1 LTS on WSL2 `ext4`, kernel `5.15.167.4`)
- `cargo fmt --all -- --check` — **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — **PASS (0 warnings)**
- `cargo test --locked -p rustora-security -- --nocapture` — **PASS (17 passed, 0 failed)**, including all 6 Gate 2C.1 tests:
  1. `ca::tests::issues_two_tier_worker_certificate_with_exact_profile_and_chain ... ok`
  2. `ca::tests::rejects_tampered_forged_cn_ca_extension_and_server_auth_csrs ... ok`
  3. `ca::tests::rejects_missing_cn_spoofed_san_and_redacts_ca_private_keys_in_debug ... ok`
  4. `ca::tests::rejects_root_ca_mounted_as_online_intermediate_and_supports_intermediate_rotation ... ok`
  5. `ca::tests::two_tier_issued_node_cert_completes_real_mtls_handshake_and_rejects_foreign_ca ... ok`
  6. `ca::tests::from_pem_files_rejects_world_readable_intermediate_key_and_symlinks ... ok` *(native Linux POSIX mode + symlink verification!)*
- `cargo test --workspace --locked` — **PASS (74 passed, 0 failed, 10 ignored live-etcd)** (all 18 Linux `rustora-node-agent` Gate 2B tests + all 17 Linux `rustora-security` tests + all Phase 1 unit/integration tests green).

---

## 3. Gate 2C.1 Security Review

| Control | Verification Result |
| :--- | :--- |
| **Offline Root CA Isolation** | **PASS.** `LocalClusterCa` holds zero Root CA private key bytes and rejects any online CA cert whose `pathLen != Some(0)`. |
| **Zero CA Keys in `etcd`** | **PASS.** `rustora-security` has zero `etcd-client` or `rustora-state` dependencies; CA material is host-file/memory only. |
| **Host Key File Protection** | **PASS.** `from_pem_files` rejects symlinks, non-regular files, files `> 64 KiB`, and (on Unix) any key file with `mode & 0o077 != 0` — proven on native Ubuntu 24.04 `ext4`. |
| **Secret Non-Leakage** | **PASS.** Private keys wrapped in `Redacted<String>`; custom `Debug` impls tested to never emit PEM headers or key bytes. |
| **CSR Anti-Tampering & Anti-Escalation** | **PASS.** Verifies CSR self-signature via `ring`, enforces P-256/Ed25519 allowlist, requires exact single UTF-8 `CN=system:node:<name>`, rejects `CA=true`, `KeyCertSign`/`CrlSign`, non-`ClientAuth` EKUs, and caller-supplied SANs, and stamps an independent server-side profile. |
| **Real Two-Tier mTLS Handshake** | **PASS.** `two_tier_issued_node_cert_completes_real_mtls_handshake_and_rejects_foreign_ca` establishes a real `tokio-rustls` TLS 1.3 mTLS session verifying a 2-tier worker chain (`leaf -> intermediate -> root`) against a Root-only verifier, confirms peer cert extraction matches `serial_hex`, and proves a foreign-CA client cert is rejected during the TLS handshake. |
| **Memory & Panic Safety** | **PASS.** Workspace `#![forbid(unsafe_code)]`, `unwrap_used/expect_used/panic = "deny"`, zero `#[allow]` overrides added in `ca.rs`. |

**Security Review Verdict (Gate 2C.1):** **PASS** (no unresolved security findings in Gate 2C.1 scope).

---

## 4. Gate 2C.1 Reliability Review

| Aspect | Verification Result |
| :--- | :--- |
| **Intermediate Rotation Continuity** | **PASS.** Issuing `inter_v2` from the same offline Root CA produces a valid replacement `LocalClusterCa` with distinct serial while preserving Root CA trust continuity for in-flight workers. |
| **Validity Clamping & Expiry Guards** | **PASS.** Online issuance fails closed if the Intermediate CA is expired (`FailedPrecondition`), enforces policy `[min_leaf_ttl_secs, max_leaf_ttl_secs]`, and clamps leaf `not_after` so no leaf ever outlives its issuing intermediate. |
| **Serial Canonicalization** | **PASS.** Positive 128-bit serial with `MSB in 0x01..=0x7f` guarantees `rcgen` serial bytes and `x509-parser::raw_serial()` match byte-for-byte for revocation lookups in Gate 2C.4+. |
| **Phase 1 & Gate 2B Regression** | **PASS.** 74/74 workspace tests green on Ubuntu 24.04 Linux and 70/70 green on Windows; zero behavior change to Phase 1 RBAC/OIDC, loopback `--grpc-bind`, or Gate 2B daemon. |

**Reliability Review Verdict (Gate 2C.1):** **PASS**.

---

## 5. Scope Honesty & Next Step

- **Completed:** Gate 2C.1 (Cluster CA Foundation) only.
- **Not Yet Implemented:** Gate 2C.2 (Bootstrap Tokens), Gate 2C.3 (mTLS Peer Extraction & `ClientCertAuthenticator`), Gate 2C.4 (`EtcdRevocationCache`), Gate 2C.5 (Control-Plane Enrollment/Renewal/Revocation APIs), Gate 2C.6 (Worker Enrollment & Atomic Key/Cert Rotation), Gate 2C.7 (Full Gate 2C Real-`etcd` Security Suite & Independent Audit).
- **Production Readiness Claim:** **NONE** — Gate 2C is not complete until Gate 2C.1–2C.7 all pass and undergo final independent review.
- **Gate 2C.1 Readiness:** Ready for formal Gate 2C.1 acceptance to authorize starting **Gate 2C.2 — Bootstrap Tokens & Replay Prevention**.
