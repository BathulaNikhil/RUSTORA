# RUSTORA — Gate 2C Architecture: Secure Node Enrollment & mTLS Identity

- **Status:** Architecture & Design Specification (Pre-Implementation — Awaiting Gate 2C Authorization)
- **Owner:** Principal Architect & Security Engineer
- **Traces to:** `ADR-013`, `ADR-016`, `ADR-019`, `ADR-020`, `ADR-022`, `ADR-023`, `PHASE2_ARCHITECTURE.md`, `PHASE2_API_AND_PROTOCOL_CONTRACTS.md`
- **Scope Boundary:** Covers **Gate 2C only** (Cluster CA, secure bootstrap enrollment, X.509 node identity, mTLS authentication, renewal, revocation, and audit). Does **NOT** start Gate 2D (Node Registration, Heartbeats, `NodeHealthController`) and does **NOT** relax the Phase 1 loopback-only `--grpc-bind` guardrail.

---

## 1. Architectural Objectives

Gate 2C establishes cryptographic, zero-trust machine identity for Linux worker nodes communicating with the RUSTORA control plane over HTTPS + mTLS (`rustls` + `ring`), ensuring:

1. **Zero shared static secrets for ongoing worker traffic:** Bootstrap tokens are strictly single-use, short-lived, hashed at rest, and never reused after enrollment.
2. **Private keys never cross the network:** Every worker generates its own ECDSA P-256 keypair inside its local `0700` state directory and submits only a PKCS#10 Certificate Signing Request (CSR).
3. **Strict crate boundary preservation (`ADR-013`, `ADR-022`):**
   - `rustora-security` owns cryptographic primitives (`NodeCertificateAuthority`, `LocalClusterCa`, bootstrap token hashing/verification, CSR verification, `ClientCertAuthenticator`, `RevocationStore` trait).
   - `rustora-state` remains the sole `etcd` persistence layer; `rustora-api` binds `etcd`-backed bootstrap token CAS, enrollment records, and watch-synced `EtcdRevocationCache`.
   - `rustora-node-agent` owns worker-side keypair/CSR generation, TLS bootstrap enrollment, atomic `0600` credential persistence, mTLS `reqwest` client construction, and renewal scheduling — with **zero** `etcd`, `rustora-state`, `rustora-events`, or PostgreSQL dependencies.
4. **Transport reuse of the audited Phase 1 HTTPS/`rustls` server:** Worker traffic uses the existing hardened `crates/rustora-api/src/server.rs` listener (10s TLS handshake timeout, 4096 concurrent connection cap, bounded shutdown drain), enhanced solely to extract verified `PeerClientCertificate` into Axum request extensions. Internal gRPC (`--grpc-bind`) remains strictly loopback-only (`127.0.0.1` / `::1`) until Phase 3 wires and independently audits a dedicated Tonic `tls-ring` mTLS listener.

---

## 2. Cluster CA Architecture (Root CA & Intermediate CA Strategy)

### 2.1 Pluggable CA Seam (`NodeCertificateAuthority` Trait)

To avoid locking RUSTORA to an in-memory or single-backend CA while keeping Phase 2 self-contained (zero mandatory external Vault/SPIRE bootstrap dependency, per `ADR-023` & `P2-LIM-07`), Gate 2C defines an async `NodeCertificateAuthority` trait in `crates/rustora-security/src/ca.rs`:

```text
+-----------------------------------------------------------------------+
|                    trait NodeCertificateAuthority                     |
|  - trust_bundle_pem() -> Result<String>                               |
|  - issue_node_certificate(csr_pem, identity, ttl) -> Result<IssuedCert>|
|  - ca_chain_pem() -> Result<String>                                   |
+-----------------------------------+-----------------------------------+
                                    |
          +-------------------------+-------------------------+
          |                                                   |
          v                                                   v
+-----------------------------+               +-------------------------------+
| LocalClusterCa (Phase 2)    |               | External PKI / Vault / SPIRE  |
| Pure-Rust rcgen + ring      |               | (Phase 8+ Implementation)     |
| Root CA + Issuing Interm CA |               | HSM / KMS-backed signing      |
+-----------------------------+               +-------------------------------+
```

### 2.2 Two-Tier Root CA & Intermediate Issuing CA Hierarchy

Even in `LocalClusterCa`, RUSTORA models a **two-tier PKI hierarchy** rather than signing leaf worker certificates directly from an offline root:

1. **Cluster Root CA (Offline / Long-Lived Trust Anchor):**
   - Key algorithm: ECDSA P-256 (`PKCS_ECDSA_P256_SHA256`).
   - Subject: `CN=RUSTORA Cluster Root CA`, `O=RUSTORA`.
   - Extensions: `BasicConstraints { ca: true, path_len: Some(1) }`, `KeyUsage { key_cert_sign, crl_sign }`.
   - Validity: 10 years (operator-supplied PEM file in production; ephemeral or file-persisted in dev/test).
   - Role: **Signs ONLY Intermediate Issuing CA certificates**; never signs worker leaf certs directly in production deployments. Its public certificate is distributed as the worker trust bundle (`--ca-cert`).
2. **Cluster Node Issuing Intermediate CA (Online Control-Plane Signer):**
   - Key algorithm: ECDSA P-256 (`PKCS_ECDSA_P256_SHA256`).
   - Subject: `CN=RUSTORA Node Issuing CA`, `O=RUSTORA`.
   - Extensions: `BasicConstraints { ca: true, path_len: Some(0) }` (cannot mint sub-CAs!), `KeyUsage { key_cert_sign, crl_sign }`, `ExtendedKeyUsage { ClientAuth }`.
   - Validity: 1 year (rotatable without re-distributing the Root CA trust anchor to all workers!).
   - Role: Held in control-plane memory / mounted read-only `0600` file (NEVER stored in `etcd`, NEVER exposed over any API). Signs short-lived worker client certificates (`path_len: 0`, `ca: false`, `ClientAuth` EKU only).
3. **Trust Chain Presentation:**
   - Issued worker credentials return the leaf cert + intermediate CA cert chain (`cert_chain_pem`) plus the trust bundle (`ca_bundle_pem`).
   - Control-plane `WebPkiClientVerifier` loads the Root CA (and active/previous Root CAs during root rotation) so any leaf certificate chained through a valid Intermediate CA verifies cleanly while rejecting self-signed or foreign-CA certs.

---

## 3. Node Identity Model

Every enrolled worker node possesses a cryptographically bound, dual-identifier identity (`ADR-023` §3.1):

| Identity Attribute | Format & Validation | Source of Truth | Purpose |
| :--- | :--- | :--- | :--- |
| **`node_name`** | RFC 1123 DNS subdomain (`1..=253` chars, lowercase) | Operator config + `etcd` `Node` key | Human-readable cluster identifier; encoded in X.509 Subject `CN=system:node:<node_name>` |
| **`node_uid`** | Immutable UUIDv4 (non-nil) | Generated once by worker in `LocalStateStore` (`agent-checkpoint.json`), bound at enrollment | Prevents silent identity hijacking if a host is wiped/replaced under the same `node_name`; encoded in X.509 URI SAN `spiffe://rustora.local/node/<node_uid>` |
| **`serial_hex`** | Cryptographically random 128-bit positive X.509 serial (lowercase hex) | Assigned by `NodeCertificateAuthority` at signing | Primary key for immediate per-certificate revocation in `etcd` (`/rustora/v1/nodes.rustora.io/revocations/cluster/<serial-hex>`) |
| **RBAC Principal** | `Principal { subject: "system:node:<node_name>", kind: PrincipalKind::WorkerNode, groups: ["system:nodes"] }` | Constructed exclusively by `ClientCertAuthenticator` from verified TLS peer cert | Enforces strict self-scoping on every worker route (`principal.subject == format!("system:node:{name}")`) |

### Identity Conflict Invariant
- A second host attempting to enroll using an already active, unrevoked `node_name` with a different `node_uid` MUST be rejected (`409 Conflict`) unless the prior node's credential has been explicitly revoked by an authorized administrator.

---

## 4. Transport & Control-Plane Integration (`rustora-api`)

### 4.1 Shared HTTPS Listener with Route-Level Fail-Closed Enforcement

Reusing the audited Phase 1 `rustls` server (`crates/rustora-api/src/server.rs`):
1. `build_server_tls_config()` gains an explicit option (`ClientCertMode::OptionalVerified` vs. `ClientCertMode::Required`) backed by `WebPkiClientVerifier::builder(root_store).allow_unauthenticated().build()` when the shared HTTPS listener serves:
   - OIDC human/admin routes (`/api/v1alpha1/resources/...`, `/api/v1alpha1/enrollments/{id}/approve`, `/api/v1alpha1/nodes/bootstrap-tokens`, `/api/v1alpha1/nodes/{name}/credentials/revoke`),
   - TLS bootstrap enrollment routes (`POST /api/v1alpha1/enrollments`, `GET /api/v1alpha1/enrollments/{id}`),
   - mTLS worker routes (`/api/v1alpha1/nodes/{name}/...`).
2. **CRITICAL TLS-Layer Guarantee:** Even with `.allow_unauthenticated()`, `WebPkiClientVerifier` **still cryptographically rejects at the TLS handshake** any client presenting an invalid, untrusted-CA, or malformed client certificate. It ONLY permits TLS handshakes that present *either* (a) a valid CA-chained client certificate OR (b) zero client certificate (for OIDC/bootstrap callers).
3. In `crates/rustora-api/src/server.rs`, immediately after `acceptor.accept(tcp_stream)` succeeds, the server extracts `tls_stream.get_ref().1.peer_certificates()` (the `rustls`-verified DER chain) and injects `Option<PeerClientCertificate>` into every hyper/Axum request's `Extensions` (zero header spoofing possible — never trusts `X-Forwarded-Client-Cert`!).
4. Every worker route runs `mtls_worker_auth` middleware which:
   - Fails closed (`401 Unauthenticated`) if `PeerClientCertificate` is absent.
   - Delegates DER inspection, validity window check, `CN`/`SAN` parsing, and `EtcdRevocationCache` lookup to `ClientCertAuthenticator`.
   - Enforces self-scoping: target `{name}` path parameter MUST match the certificate's `<node_name>` (`403 PermissionDenied` + `Denied` audit event on mismatch).

### 4.2 gRPC Loopback-Only Guardrail Preserved

- `--grpc-bind` continues to enforce loopback-only binding (`127.0.0.1` / `::1`) and mandatory OIDC authentication in `apps/rustora-control-plane/src/main.rs` until Phase 3 implements and independently audits a Tonic `tls-ring` mTLS listener.

---

## 5. Authoritative `etcd` Data Model Additions (Gate 2C)

All Gate 2C control-plane state lives solely in `etcd` via `rustora_state::Keyspace` (zero PostgreSQL access, zero `EventEngine` reliance as source of truth):

| Record Type | `etcd` Key Pattern | Stored Fields (Never Plaintext Secrets) | Concurrency & Watch Strategy |
| :--- | :--- | :--- | :--- |
| `BootstrapTokenRecord` | `/rustora/v1/nodes.rustora.io/enrollmenttokens/cluster/<token-id>` | `token_id`, `secret_sha256_hex`, `created_by`, `created_at`, `expires_at`, `auto_approve`, `allowed_node_name`, `consumed`, `consumed_at`, `consumed_by_node_uid`, `nonce_used` | Single-use atomic CAS (`ModRevisionEquals`) transitioning `consumed: false -> true` |
| `EnrollmentRecord` | `/rustora/v1/nodes.rustora.io/enrollments/cluster/<enrollment-id>` | `enrollment_id`, `node_name`, `node_uid`, `token_id`, `nonce`, `csr_pem`, `poll_token_sha256_hex`, `state` (`Pending`/`Approved`/`Issued`/`Rejected`/`Revoked`), `issued_serial_hex`, `issued_cert_chain_pem`, `ca_bundle_pem`, `decided_by`, `reason`, timestamps | Atomic CAS on every state transition; rejects duplicate active `node_name` |
| `RevocationRecord` | `/rustora/v1/nodes.rustora.io/revocations/cluster/<serial-hex>` | `serial_hex`, `node_name`, `node_uid`, `revoked_by`, `revoked_at`, `reason` | Watched by all control-plane instances via `EtcdRevocationCache` with full list+watch compaction recovery (`compact_revision` relist) |

---

## 6. Planned Module Layout (Not Yet Implemented)

| Crate | Planned Gate 2C Modules | Responsibility |
| :--- | :--- | :--- |
| `crates/rustora-security` | `src/ca.rs`, `src/enrollment.rs`, `src/mtls_authn.rs` | `NodeCertificateAuthority` trait, `LocalClusterCa` (Root + Intermediate CA), CSR validation, bootstrap token generation & SHA-256 constant-time verification, `PeerClientCertificate`, `ClientCertAuthenticator`, `RevocationLookup` trait |
| `crates/rustora-api` | `src/server.rs` (peer cert extraction), `src/enrollment_routes.rs`, `src/revocation_cache.rs` | Inject `PeerClientCertificate` from `tokio-rustls`; OIDC-protected token/approve/reject/revoke endpoints; TLS bootstrap submit/poll endpoints; mTLS renew endpoint; watch-backed `EtcdRevocationCache` |
| `crates/rustora-node-agent` | `src/identity.rs`, `src/enrollment.rs` | Local P-256 keypair + CSR generation, atomic `0600` key/cert persistence, bootstrap submit + bounded poll loop, mTLS `reqwest::Client` builder, renewal scheduler |
| `tests/` | `tests/gate2c_enrollment_mtls_security.rs` | Real `etcd v3.5.17` + live `rustls` HTTPS/mTLS integration & negative security test suite |
