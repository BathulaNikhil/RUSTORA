# RUSTORA — Gate 2C.2 Implementation Report: Node Identity & CSR Validation

- **Increment:** Gate 2C.2 — Node Identity and CSR Validation
- **Date:** 2026-12-04
- **Status:** **IMPLEMENTED, FORENSICALLY REVIEWED & VERIFIED (Windows + Native Ubuntu 24.04.1 LTS) — Awaiting Explicit Acceptance Before Gate 2C.3**
- **Owned Crate / Modules:** `crates/rustora-security/src/node_identity.rs` (NEW), `crates/rustora-security/src/ca.rs` (minimal justified wiring), `crates/rustora-security/src/lib.rs`, `crates/rustora-security/Cargo.toml`, `Cargo.toml`
- **Companion Reviews:** `docs/phase-2/GATE_2C_2_SECURITY_REVIEW.md`, `docs/phase-2/GATE_2C_2_RELIABILITY_REVIEW.md`
- **Traces to:** `ADR-020`, `ADR-022`, `ADR-023`, `GATE_2C_SECURITY_DESIGN.md`, `GATE_2C_CERTIFICATE_LIFECYCLE.md`, `GATE_2C_ACCEPTANCE_MATRIX.md`

---

## 1. Implementation Summary

### 1.1 Zero-New-Crate Dependency Hygiene
- Exposed already-locked `ring = "0.17.14"` (present in `Cargo.lock` via `rustls`/`rcgen`/`x509-parser`) in `[workspace.dependencies]` (`Cargo.toml`) and `crates/rustora-security/Cargo.toml` for direct OS CSPRNG (`ring::rand::SystemRandom`) and SHA-256 SPKI fingerprinting (`ring::digest::SHA256`).
- **Zero new external crates** were added to `Cargo.lock`; `cargo deny check` reports `advisories ok, bans ok, licenses ok, sources ok`.

### 1.2 New Module: `crates/rustora-security/src/node_identity.rs`
1. **Strict RFC 1123 Node Name & RFC 4122/9562 `UUIDv4` Validation (`NodeIdentity`):**
   - `validate_rfc1123_node_name`: enforces 1..=253 ASCII chars, `.`-delimited labels of 1..=63 chars starting/ending with `[a-z0-9]`, rejecting uppercase, leading/trailing dots/hyphens, consecutive dots `..`, whitespace, path separators, underscores, and control chars.
   - `validate_node_uid_v4`: rejects `Uuid::nil()`, `Uuid::max()`, non-v4 versions (`v1`, `v3`, `v5`, `v7`, etc.), and non-RFC4122 variants (NCS/Microsoft/Future), enforcing `Version::Random` + `Variant::RFC4122`.
   - `NodeIdentity`: immutable value object exposing `node_name()`, `node_uid()`, `common_name()` (`system:node:<node_name>`), `organization()` (`system:nodes`), `spiffe_uri()` (`spiffe://rustora.local/node/<node_uid>`), `to_principal()`, strict parsers `parse_common_name` and `parse_spiffe_uri` (requiring exact 36-char canonical lowercase hyphenated UUIDv4 with zero trailing path/query/fragment), and cross-node impersonation guards `assert_matches` and `assert_matches_node_name`.
2. **Strict PKCS#10 CSR Validation & Proof-of-Possession (`ValidatedNodeCsr`, `validate_node_csr`):**
   - Enforces 16 KiB size ceiling and strict single `CERTIFICATE REQUEST` PEM framing rejecting BOTH leading and trailing non-whitespace garbage.
   - Strict DER parsing rejecting any trailing DER bytes.
   - Cryptographic proof-of-possession signature verification via `ring` (`raw_csr.verify_signature()`), plus secondary `rcgen::CertificateSigningRequestParams::from_pem()` verification and raw public-key byte equality check across both parsers (mitigating parser differentials).
   - Approved public-key algorithm allowlist: `ECDSA P-256` (`ApprovedNodeKeyAlgorithm::EcdsaP256`) and `Ed25519` (`ApprovedNodeKeyAlgorithm::Ed25519`) ONLY (rejects P-384, RSA, DSA, and unapproved curves).
   - Strict Subject RDN allowlist: rejects multi-valued RDNs, requires exact single UTF-8 `CN == system:node:<node_name>`, permits at most one optional UTF-8 `O == system:nodes`, and rejects any other RDN attribute (`OU`, `L`, `ST`, `C`, spoofed `O=system:masters`, etc.).
   - Strict PKCS#9 & requested-extensions allowlist: rejects any non-`extensionRequest` PKCS#9 attribute, duplicate `extensionRequest` attributes, malformed `extensionRequest`, `BasicConstraints(CA=true)`, any `KeyUsage` bit besides `DigitalSignature`, any `ExtendedKeyUsage` besides `ClientAuth`, any caller-supplied `SubjectAlternativeName`, and any unrecognized extension.
   - Computes canonical SHA-256 hex digest of DER `SubjectPublicKeyInfo` (`public_key_sha256_hex`) to bind proof-of-possession into post-issuance verification and audit records.
3. **Cryptographically Secure 128-Bit Serial Generation (`generate_cryptographic_serial_128bit`):**
   - Draws 16 random bytes directly from `ring::rand::SystemRandom` (fails closed on RNG error — never panics), setting `bytes[0] = (bytes[0] & 0x7f) | 0x01` for **126 pure CSPRNG bits**, positive DER integer encoding, and byte-for-byte parity between `rcgen` serial bytes and `x509-parser::raw_serial()`.
4. **Authoritative Issued Certificate Verification (`VerifiedNodeCertificate`, `verify_issued_node_certificate`, `verify_node_certificate_der`):**
   - Verifies zero trailing DER bytes, active validity window (`not_before <= at_unix < not_after`), optional cryptographic issuer signature AND issuer validity containment (`leaf.not_before >= issuer.not_before && leaf.not_after <= issuer.not_after`).
   - Enforces approved leaf public key algorithm (`ECDSA P-256` or `Ed25519`), rejects unexpected critical X.509 extensions, requires explicit `BasicConstraints(CA=false)` (with no `pathLen`), `KeyUsage(DigitalSignature)` ONLY, `ExtendedKeyUsage(ClientAuth)` ONLY, exact single `CN=system:node:<rfc1123>`, exact single `O=system:nodes`, zero multi-valued/extra RDNs, exact single `SAN URI=spiffe://rustora.local/node/<uuidv4>` (rejecting any missing, non-URI, or extra SANs), RFC 5280 serial bounds (`8..=20` non-zero bytes), optional cross-node `expected_identity` match, and optional `expected_public_key_sha256` PoP match.
5. **Fail-Closed Audited Certificate Issuance (`AuditedNodeCa`):**
   - Wraps any `Arc<dyn NodeCertificateAuthority>` + `Arc<dyn AuditSink>`.
   - Rejects empty, oversized, or control-character-bearing `request_id` (anti-CRLF/log-injection).
   - Pre-validates `NodeIdentity` and PKCS#10 CSR before invoking the CA so invalid or impersonating requests are recorded as `AuditOutcome::Denied` and NEVER reach the signing key.
   - Post-verifies every issued certificate via `verify_issued_node_certificate` (against issuing CA, `expected_identity`, `spki_sha256`, and serial parity) before returning.
   - Emits structured `AuditEvent`s (`Allowed` / `Denied` / `Failed`) containing non-secret metadata (`node_uid`, `serial`, `issuer_serial`, `spki_sha256`, validity timestamps) — NEVER logging private keys or CSR payloads — and **fails closed** if `AuditSink::record` returns an error.

### 1.3 Documented Technical Justification for Minimal Extensions to Accepted Gate 2C.1 `crates/rustora-security/src/ca.rs`
All Gate 2C.1 public types, traits, function signatures, and all 6 Gate 2C.1 tests were preserved intact without architectural refactoring. Four narrow, explicitly justified enhancements were made in `ca.rs` to satisfy Gate 2C.2 requirements directly inside `LocalClusterCa`:
1. **Direct CSPRNG serials:** Replaced UUID-based `generate_positive_128bit_serial` with `node_identity::generate_cryptographic_serial_128bit()?` (126-bit OS CSPRNG via `ring::rand::SystemRandom`, removing fixed UUID version/variant nibbles).
2. **Unified Gate 2C.2 identity & CSR enforcement:** Wired `NodeIdentity::new` (adds strict RFC 4122 `UUIDv4` check) and `node_identity::validate_node_csr` (adds strict RDN/Org/PKCS#9/extension allowlist + SPKI PoP verification) into `LocalClusterCa::issue_node_certificate` and removed superseded duplicate private helpers.
3. **Explicit `BasicConstraints(CA=false)` & bidirectional validity clamping:** Changed leaf `IsCa::NoCa` -> `IsCa::ExplicitNoCa` so every issued leaf carries explicit DER `BasicConstraints(CA=false)`, and clamped `leaf.not_before >= issuer.not_before` (plus `RootCaBundle::issue_server_tls_certificate` expiry + window clamping) so no issued cert can predate or outlive its issuer.
4. **Post-issuance self-verification & leading-garbage PEM rejection:** `LocalClusterCa::issue_node_certificate` self-verifies the freshly signed certificate via `verify_issued_node_certificate` before returning, and `parse_single_pem_block` delegates to `parse_strict_single_pem_block` (rejecting leading non-whitespace PEM smuggling).

---

## 2. Second-Pass Forensic Review Summary

A second-pass adversarial review of Gate 2C.2 uncovered and immediately remediated **6 security edge cases** before final verification:
1. **Leading PEM garbage smuggling:** `x509_parser::pem::parse_x509_pem` ignores leading text before `-----BEGIN ...-----`. Remediated by requiring `trimmed_start.starts_with("-----BEGIN <LABEL>-----")` in `parse_strict_single_pem_block`.
2. **PKCS#9 attribute smuggling in CSRs:** `raw_csr.requested_extensions()` alone does not reject non-`extensionRequest` attributes (e.g., `challengePassword`) or duplicate/malformed `extensionRequest` attributes. Remediated via explicit `iter_attributes()` allowlist in `validate_csr_extensions`.
3. **Multi-valued RDN ambiguity:** Multi-valued RDNs (`CN=...+O=...` inside one SET) can cause parser differentials. Remediated by enforcing `rdn.iter().count() == 1` in both CSR and leaf certificate Subject parsers.
4. **Unexpected critical X.509 extensions on leaf certificates:** A rogue/misconfigured cert with an unrecognized critical extension could bypass profile checks. Remediated via strict critical-extension OID allowlist in `verify_leaf_constraints_and_usages` (verified by test `forensic_hardening_rejects_p384_leaf_and_unexpected_critical_extension`).
5. **Unapproved leaf public-key algorithm verification (`P-384`/RSA):** Enforced `verify_leaf_public_key_algorithm` directly on parsed X.509 leaf certs (ECDSA P-256 or Ed25519 ONLY, verified by negative P-384 leaf test).
6. **CRLF log injection via `request_id` & server-cert issuer expiry check:** Rejected control characters in `AuditedNodeCa` `request_id` (verified by `audited_node_ca_issues_ed25519_and_rejects_crlf_request_id`) and added Root CA expiry & window clamping to `RootCaBundle::issue_server_tls_certificate`.

---

## 3. Changed & Added Files

- `Cargo.toml` — exposed existing lockfile crate `ring = "0.17.14"` in `[workspace.dependencies]`.
- `crates/rustora-security/Cargo.toml` — added `ring = { workspace = true }`.
- `crates/rustora-security/src/node_identity.rs` (NEW) — full Gate 2C.2 implementation + 8 comprehensive positive/negative/live-issuance/forensic tests.
- `crates/rustora-security/src/ca.rs` — 4 justified Gate 2C.2 wiring enhancements (preserving all Gate 2C.1 APIs and tests).
- `crates/rustora-security/src/lib.rs` — exported `pub mod node_identity;` and public symbols.
- `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` — updated with Gate 2C.2 verified evidence (`G2C-01B` PASS; `G2C-SEC-04/06/08/10` partial status updated).
- `docs/phase-2/GATE_2C_IMPLEMENTATION_PLAN.md` — marked Gate 2C.1 `ACCEPTED` and Gate 2C.2 `VERIFIED — AWAITING ACCEPTANCE`.
- `docs/phase-2/GATE_2C_2_REPORT.md` (NEW) — this report.
- `docs/phase-2/GATE_2C_2_SECURITY_REVIEW.md` (NEW) — Gate 2C.2 security review.
- `docs/phase-2/GATE_2C_2_RELIABILITY_REVIEW.md` (NEW) — Gate 2C.2 reliability review.

---

## 4. Exact Executed Commands & Verification Results

### 4.1 Windows Workspace (`stable-x86_64-pc-windows-gnu`, Rust `1.100.1`)
```powershell
$env:PROTOC = "C:\Users\Nikhil\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\protoc-bin-vendored-win32-3.3.0\bin\protoc.exe"
cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check
cargo +stable-x86_64-pc-windows-gnu clippy --workspace --all-targets -- -D warnings
cargo deny check
cargo +stable-x86_64-pc-windows-gnu test --workspace
cargo +stable-x86_64-pc-windows-gnu tree -p rustora-agent | Select-String -Pattern 'etcd-client|rustora-state|rustora-events|sqlx|postgres'
```
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo deny check`: **PASS** (`advisories ok, bans ok, licenses ok, sources ok`)
- `cargo test --workspace`: **PASS — 78 passed, 0 failed, 10 ignored (live `etcd`)**
  - `rustora-security`: **24 passed, 0 failed** (8 new Gate 2C.2 `node_identity::tests::*` + 5 Gate 2C.1 `ca::tests::*` + 11 Phase 1 security tests)
  - `rustora-node-agent`: **15 passed, 0 failed**
  - `rustora-core`: **15 passed, 0 failed**
  - `rustora-api`: **6 passed, 0 failed**
  - `rustora-events`: **2 passed, 0 failed**
  - `rustora-observability`: **3 passed, 0 failed**
  - `rustora-state`: **4 passed, 0 failed**
  - `rustora-integration-tests`: **9 passed, 0 failed, 10 ignored live-etcd**
- `rustora-agent` forbidden dependency count: **0**

### 4.2 Native Linux (`Ubuntu 24.04.1 LTS`, WSL2 `ext4`, kernel `5.15.167.4`)
```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS=2
cd /root/rustora-linux-work
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked -p rustora-security -- --nocapture
cargo test --workspace --locked
```
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS (0 warnings)**
- `cargo test --locked -p rustora-security -- --nocapture`: **PASS — 25 passed, 0 failed** (8 Gate 2C.2 tests + 6 Gate 2C.1 tests including native Linux `ext4` `from_pem_files_rejects_world_readable_intermediate_key_and_symlinks` & live 2-tier mTLS handshake + 11 Phase 1 security tests)
- `cargo test --workspace --locked`: **PASS — 82 passed, 0 failed, 10 ignored (live `etcd`)** (all 18 Linux Gate 2B tests + all 25 Linux `rustora-security` tests + all Phase 1 unit/integration tests green).

---

## 5. Governance Status

- **Gate 2C.2 Readiness:** Complete and ready for independent review and explicit acceptance before starting **Gate 2C.3**.
- **Scope Honesty:** Gate 2C.3–2C.7 and Gate 2D have NOT been started; no production readiness claim is made for Gate 2C as a whole.
