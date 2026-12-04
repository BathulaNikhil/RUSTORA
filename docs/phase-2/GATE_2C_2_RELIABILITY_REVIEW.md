# RUSTORA — Gate 2C.2 Reliability Review: Node Identity & CSR Validation

- **Scope:** Gate 2C.2 (`crates/rustora-security/src/node_identity.rs`, `crates/rustora-security/src/ca.rs`, `crates/rustora-security/src/lib.rs`)
- **Date:** 2026-12-04
- **Verdict:** **PASS**

---

## 1. Reliability & Fault-Handling Assessment

| Reliability Dimension | Analysis & Evidence | Status |
| :--- | :--- | :---: |
| **Deterministic Fail-Closed Validation** | Every identity, CSR, DER, serial, and issued-certificate validator returns typed `RustoraError` (`InvalidArgument`, `Unauthenticated`, `PermissionDenied`, `FailedPrecondition`, `Internal`) with structured error details. Zero `unwrap`/`expect`/`panic` paths exist anywhere in parsing or signing code. | **PASS** |
| **Post-Issuance Self-Verification** | Both `LocalClusterCa::issue_node_certificate` and `AuditedNodeCa::issue_node_certificate` cryptographically verify the signed X.509 DER against the issuing intermediate CA, expected `NodeIdentity`, expected CSR SPKI SHA-256, and canonical `serial_hex` before releasing the certificate — preventing silent issuance of malformed or mismatched certificates. | **PASS** |
| **Validity Window Containment** | Leaf and server certificates are clamped to BOTH `not_before >= issuer.not_before` AND `not_after <= issuer.not_after`, preventing transient clock-skew / freshly-minted-intermediate chain failures where a leaf predates or outlives its issuing CA. | **PASS** |
| **Audit Sink Failure Behavior** | `AuditedNodeCa` invokes `AuditSink::record` synchronously before returning `Ok(IssuedNodeCertificate)`. If audit persistence fails, issuance fails closed with the sink error rather than silently issuing an unaudited credential. Verified by `audited_node_ca_records_allowed_and_denied_without_leaking_secrets_and_fails_closed`. | **PASS** |
| **Entropy / CSPRNG Failure Handling** | `generate_cryptographic_serial_128bit()` returns `Result<SerialNumber>`, propagating OS CSPRNG failure cleanly as `RustoraError::Internal` instead of panicking or falling back to weak entropy. | **PASS** |
| **Bounded Resource Usage** | Incoming CSRs and leaf certificates are strictly capped at `16 KiB` before PEM/DER decoding; audit `resource.name` is sanitized and capped at `128` characters; `request_id` is capped at `128` printable characters — preventing memory-exhaustion DoS on malformed inputs. | **PASS** |
| **Cross-Platform Parity & Regression Preservation** | All **82/82** non-etcd workspace tests pass natively on **Ubuntu 24.04.1 LTS (`ext4`)** (including all 18 Linux Gate 2B worker daemon tests and all 25 `rustora-security` tests) and **78/78** pass on **Windows (`stable-x86_64-pc-windows-gnu`)**. Existing two-tier `tokio-rustls` mTLS handshake tests, Phase 1 RBAC/OIDC/API tests, and `rustora-agent` dependency isolation (0 forbidden deps) remain 100% green. | **PASS** |

---

## 2. Operational Readiness Note

Gate 2C.2 is a pure in-process cryptographic validation, certificate-profile enforcement, and audited issuance layer with no new network listeners or background tasks. End-to-end network/etcd durability and recovery tests (bootstrap token CAS races, `EtcdRevocationCache` compaction recovery, control-plane restart persistence, and atomic worker disk rotation) will be validated in Gate 2C.3–2C.7.
