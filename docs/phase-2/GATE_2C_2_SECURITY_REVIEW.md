# RUSTORA — Gate 2C.2 Security Review: Node Identity & CSR Validation

- **Scope:** Gate 2C.2 (`crates/rustora-security/src/node_identity.rs`, surgical integration in `crates/rustora-security/src/ca.rs`, exports in `crates/rustora-security/src/lib.rs`)
- **Date:** 2026-12-04
- **Verdict:** **PASS (Zero Unresolved CRITICAL/HIGH/MEDIUM/LOW Findings in Gate 2C.2 Scope)**

---

## 1. Threat Model & Control Verification Matrix

| Security Requirement | Threat Mitigated | Enforcement Mechanism | Verification Evidence | Verdict |
| :--- | :--- | :--- | :--- | :---: |
| **Strict `UUIDv4` Node Identity** | Predictable/forged/nil/v1-MAC-leaking/non-RFC4122 UIDs | `validate_node_uid_v4` enforces `!is_nil()`, `!is_max()`, `Version::Random`, `Variant::RFC4122` | `validates_rfc1123_node_names_and_strict_uuidv4_identities` (rejects nil, max, v1, v3, v5, v7, Microsoft variant) | **PASS** |
| **Strict RFC 1123 Node Name** | Path traversal, injection, uppercase/canonicalization spoofing | `validate_rfc1123_node_name` rejects empty, `>253`, label `>63`, uppercase, whitespace, `/`, `..`, `_`, leading/trailing `.`/`-` | `validates_rfc1123_node_names_and_strict_uuidv4_identities` (13 negative vectors) | **PASS** |
| **CSR Proof-of-Possession & Parsing** | Submitting another node's public key, tampered CSRs, PEM/DER smuggling, parser differentials | Single-block PEM (zero leading/trailing garbage), exact DER length, `ring` `verify_signature()`, secondary `rcgen` verification, raw public-key byte equality across parsers, SHA-256 SPKI binding | `validates_p256_and_ed25519_csrs_and_rejects_all_adversarial_csrs`, `ca::tests::rejects_tampered_forged_cn_ca_extension_and_server_auth_csrs` | **PASS** |
| **Approved Cryptography Allowlist** | Weak keys / RSA / unapproved curves (`P-384`, `P-521`) | Allowlist strictly limited to `ECDSA P-256` and `Ed25519` on BOTH CSR validation AND issued-certificate verification | `validates_p256_and_ed25519_csrs_and_rejects_all_adversarial_csrs`, `forensic_hardening_rejects_p384_leaf_and_unexpected_critical_extension` | **PASS** |
| **Strict Subject & Single URI SAN Enforcement** | Privilege escalation (`O=system:masters`, extra RDN, multi-valued RDN, extra DNS/IP/URI SANs, wrong trust domain) | CSR: single-valued RDNs only, exact 1 `CN=system:node:<name>`, optional 1 `O=system:nodes`, zero SANs allowed. Issued cert: exact 1 `CN`, exact 1 `O=system:nodes`, exact 1 `SAN URI=spiffe://rustora.local/node/<lowercase-uuidv4>` | `verify_issued_node_certificate_rejects_extra_sans_wrong_eku_and_ca_flag`, `validates_p256_and_ed25519_csrs_and_rejects_all_adversarial_csrs` | **PASS** |
| **`CA=false` & `ClientAuth`-Only Profile** | Sub-CA creation, server impersonation (`ServerAuth` EKU), key-encipherment abuse, critical extension bypass | CSR rejects `CA=true`, non-`DigitalSignature` KU, non-`ClientAuth` EKU, non-`extensionRequest` PKCS#9 attrs; issued cert encodes `IsCa::ExplicitNoCa` and post-verifies `CA=false`, `DigitalSignature`-only KU, `ClientAuth`-only EKU, and strict critical-extension OID allowlist | `verify_issued_node_certificate_rejects_extra_sans_wrong_eku_and_ca_flag`, `forensic_hardening_rejects_p384_leaf_and_unexpected_critical_extension` | **PASS** |
| **CSPRNG Serial Numbers** | Serial prediction/collision breaking revocation tracking | `generate_cryptographic_serial_128bit` draws 16 bytes directly from `ring::rand::SystemRandom` (126 random bits, positive DER byte `0x01..=0x7f`), fail-closed on RNG failure | `generates_distinct_positive_128bit_csprng_serials` (128 distinct positive 16-byte serials) | **PASS** |
| **Cross-Node Impersonation Prevention** | Worker A requesting/presenting cert for Worker B or rebinding UID | `validate_node_csr` binds CN to `expected_identity`; `NodeIdentity::assert_matches` & `assert_matches_node_name` fail closed with `PermissionDenied`; `verify_issued_node_certificate` verifies expected identity | `verify_issued_node_certificate_rejects_impersonation_expiry_issuer_window_and_foreign_ca`, `audited_node_ca_records_allowed_and_denied_without_leaking_secrets_and_fails_closed` | **PASS** |
| **CA Key Isolation & Secret Non-Leakage** | Private key leakage into logs, `AuditEvent`s, or `etcd` | Offline Root CA & online Intermediate CA separation preserved; `Redacted<String>` wraps keys; `AuditedNodeCa` logs only non-secret identifiers (`node_uid`, `serial`, `issuer_serial`, `spki_sha256`), rejects CRLF `request_id`, and fails closed if audit sink errors | `audited_node_ca_records_allowed_and_denied_without_leaking_secrets_and_fails_closed`, `audited_node_ca_issues_ed25519_and_rejects_crlf_request_id`, `ca::tests::from_pem_files_rejects_world_readable_intermediate_key_and_symlinks` (Linux) | **PASS** |
| **Memory & Panic Safety** | UB, DoS panics on untrusted CSR/DER bytes | `#![forbid(unsafe_code)]`, `unwrap_used/expect_used/panic = deny`, zero `#[allow]` overrides in `node_identity.rs` or `ca.rs` | `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings on Windows & Ubuntu 24.04.1) | **PASS** |

---

## 2. Second-Pass Forensic Findings & Remediations (All Closed)

| ID | Severity | Finding Identified in 2nd-Pass Audit | Remediation Applied & Verified |
| :--- | :---: | :--- | :--- |
| **F-2C2-01** | MEDIUM | `parse_x509_pem` silently ignores leading text before `-----BEGIN ...-----`, enabling PEM smuggling | Enforced `trimmed_start.starts_with("-----BEGIN <LABEL>-----")` in `parse_strict_single_pem_block` |
| **F-2C2-02** | MEDIUM | `requested_extensions()` alone does not reject unexpected PKCS#9 CSR attributes (e.g. `challengePassword`) or duplicate/malformed `extensionRequest` attributes | Added explicit `iter_attributes()` allowlist permitting at most one parsed `OID_PKCS9_EXTENSION_REQUEST` |
| **F-2C2-03** | MEDIUM | Multi-valued RDNs (`CN+O` in a single SET) could create parser differentials across X.509 libraries | Rejected any RDN with `rdn.iter().count() != 1` in both CSR and leaf certificate Subject parsers |
| **F-2C2-04** | MEDIUM | Leaf certificate verifier did not reject unrecognized critical extensions or non-approved leaf public-key curves (`P-384`) when invoked standalone | Added strict critical-extension OID allowlist and `verify_leaf_public_key_algorithm` (`P-256` / `Ed25519` only); verified with negative tests |
| **F-2C2-05** | LOW | `AuditedNodeCa` did not reject control characters (`\r\n`) in `request_id` | Rejected `request_id.chars().any(char::is_control)` fail-closed before audit emission |
| **F-2C2-06** | LOW | `RootCaBundle::issue_server_tls_certificate` did not check Root CA expiry or clamp server cert window to Root CA bounds | Added Root CA expiry check (`FailedPrecondition`) and validity clamping matching intermediate/leaf issuance |

---

## 3. Residual Scope Outside Gate 2C.2 (Tracked for Gate 2C.3–2C.7)

- Bootstrap token single-use `etcd` CAS replay prevention, HTTP/mTLS Axum peer-certificate extraction, watch-synchronized `EtcdRevocationCache`, enrollment REST endpoints, and worker daemon enrollment/rotation are intentionally deferred to Gate 2C.3–2C.7 per the approved incremental plan.
