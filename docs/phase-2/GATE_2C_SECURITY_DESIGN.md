# RUSTORA — Gate 2C Security Design

- **Status:** Security Design Specification (Pre-Implementation — Awaiting Gate 2C Authorization)
- **Owner:** Security Engineer & Principal Architect
- **Traces to:** `ADR-016`, `ADR-020`, `ADR-023`, `PHASE1_SECURITY_AUDIT.md`, `PHASE2_SECURITY_DESIGN.md`

---

## 1. Security Invariants (Non-Negotiable)

1. **No Hardcoded Credentials or Certificates:** Zero embedded CA keys, default bootstrap tokens, or static test certs in production code paths.
2. **No Insecure Fallback Authentication:** Worker endpoints NEVER accept plaintext HTTP, unverified client certificates, HTTP header-forwarded identities (`X-Client-Cert`, `X-Node-Name`), or static bearer secrets in place of mTLS.
3. **Fail Closed on Ambiguity:** If `EtcdRevocationCache` has not completed initial sync or has lost `etcd` connectivity beyond its staleness threshold, worker authentication MUST fail closed (`503 Service Unavailable` / `401 Unauthenticated`) rather than silently trusting potentially revoked certificates.
4. **Private Key Containment:** Worker private keys are generated locally on the worker node and NEVER leave the host. Issuing CA private keys remain exclusively in control-plane memory / `0600` host files and are NEVER written to `etcd`, logs, metrics, or API responses.
5. **Secret Redaction (`rustora_security::Redacted`):** Plaintext bootstrap tokens, enrollment poll tokens, and PEM private keys are wrapped in `Redacted<String>` so `Debug`, `Display`, `Serialize`, `tracing::`, and `AuditEvent` can NEVER emit raw secrets.

---

## 2. Secure Bootstrap Token Design

### 2.1 Token Format & Entropy
- Format: `rbt_<token_id>.<secret_b64url>`
  - `<token_id>`: 16-byte random lowercase hex identifier (128-bit; non-secret lookup key in `etcd`).
  - `<secret_b64url>`: 32-byte CSPRNG secret (`ring::rand::SystemRandom` / `getrandom`, 256 bits of entropy), URL-safe unpadded Base64.
- Plaintext token is returned **once** to the OIDC-authorized operator in the `201 Created` response of `POST /api/v1alpha1/nodes/bootstrap-tokens` and immediately zeroized/discarded from control-plane memory.

### 2.2 Storage & Verification
- Control plane persists ONLY `SHA-256(secret_bytes)` (hex-encoded) under `/rustora/v1/nodes.rustora.io/enrollmenttokens/cluster/<token_id>`.
- Verification uses constant-time byte comparison (`subtle::ConstantTimeEq`) on the 32-byte SHA-256 digest to eliminate timing side channels.
- Token TTL is strictly bounded: `60s <= ttl_secs <= 86400s` (default `900s` = 15 minutes). Expired tokens are rejected with `401 Unauthenticated`.

### 2.3 Single-Use Semantics & Replay Prevention
- Every enrollment request includes:
  - `Authorization: Bearer rbt_<token_id>.<secret>` (bootstrap token),
  - `nodeName` (RFC 1123),
  - `nodeUid` (non-nil UUIDv4),
  - `nonce` (128-bit random hex generated per submission),
  - `csrPem` (PKCS#10 PEM signed by the worker's local P-256 private key).
- Control plane executes an **atomic `etcd` CAS transaction (`ModRevisionEquals`)**:
  - Preconditions checked before CAS: `!record.consumed`, `now < record.expires_at`, constant-time SHA-256 match, and if `record.allowed_node_name` is `Some(expected)`, `expected == req.node_name`.
  - CAS mutation atomically writes `consumed = true`, `consumed_at = now`, `consumed_by_node_uid = req.node_uid`, `nonce_used = req.nonce`, AND atomically creates the `EnrollmentRecord` in the same `etcd` transaction (`TxnOp`)!
  - **Result:** Under concurrent racing replays with the exact same bootstrap token, `etcd` Raft linearizability guarantees **at most one winner**; every subsequent or concurrent replay fails with `401 Unauthenticated` (for already-consumed token) or `409 Conflict` (CAS race) and writes a `Denied` audit event.
  - **Idempotent Crash Recovery Exception (Safe Retry):** If the *exact same* `(token_id, node_uid, nonce, csr_sha256)` retries after a lost HTTP response, the worker does NOT get a free token replay; instead, the worker persists the returned `enrollment_id` + `poll_token` on receipt, OR if the HTTP response was lost before receipt, the operator mints a fresh single-use token (avoiding any ambiguous replay window).

---

## 3. Dual-Mode Enrollment Approval Policy (`ADR-023`)

| Mode | Required Conditions | State Transition | Security Rationale |
| :--- | :--- | :--- | :--- |
| **Manual Approval (Default)** | Default (`token.auto_approve == false`) | `Pending` -> Operator calls `/approve` (`Approved` -> `Issued`) or `/reject` (`Rejected`) | Prevents compromised bootstrap pipelines from silently adding rogue compute nodes to production clusters. |
| **Policy-Gated Auto-Approve** | **BOTH** (1) Control-plane startup config explicitly sets `enrollment.allow_auto_approve = true` (default `false`) **AND** (2) Operator with RBAC `nodes.rustora.io/enrollmenttokens:create_auto_approve` minted the single-use token with `auto_approve: true` (and optional `allowed_node_name` matches) | `Issued` immediately after CSR verification | Enables automated immutable infrastructure / autoscaling fleets while keeping opt-in explicit at both cluster policy and per-token levels. |

---

## 4. CSR Verification Rules (Anti-Tampering)

Before `NodeCertificateAuthority::issue_node_certificate()` signs any CSR, the control plane MUST verify:
1. PEM size `<= 16 KiB` and exactly one `CERTIFICATE REQUEST` PEM block.
2. Valid ASN.1 PKCS#10 structure and **valid cryptographic self-signature** (proving possession of the private key corresponding to the CSR public key).
3. Public key algorithm is approved (**ECDSA P-256** or **Ed25519**; rejects weak RSA `< 2048` / MD5 / SHA-1 signatures).
4. CSR requested `CN`, if present, MUST match `system:node:<node_name>` (mismatch -> `400 InvalidArgument` + `Denied` audit event).
5. **Zero trust in CSR extensions:** Any requested `BasicConstraints(CA=true)`, `KeyUsage(keyCertSign)`, `ExtendedKeyUsage(ServerAuth)`, or extra SANs in the CSR are **rejected or completely ignored** — the CA constructs the issued X.509 certificate extensions exclusively from authoritative server-side parameters:
   - `Subject CN`: `system:node:<node_name>`
   - `Subject O`: `system:nodes`
   - `SAN URI`: `spiffe://rustora.local/node/<node_uid>`
   - `BasicConstraints`: `CA = false`
   - `KeyUsage`: `DigitalSignature`
   - `ExtendedKeyUsage`: `ClientAuth` ONLY

---

## 5. Worker-to-Control-Plane Authentication & Anti-Impersonation

Every worker endpoint under `/api/v1alpha1/nodes/{name}/...` enforces a 5-stage fail-closed verification chain:

1. **TLS Handshake (`rustls` `WebPkiClientVerifier`):** Verifies client cert cryptographic signature, trust chain to Cluster Root CA, and proof-of-possession during TLS handshake. Rejects untrusted CAs at TCP/TLS layer before Axum sees a request.
2. **Peer Certificate Presence:** Middleware extracts `PeerClientCertificate` from Axum request extensions (inserted directly from `tokio_rustls::server::TlsStream`). Missing cert -> `401 Unauthenticated`.
3. **X.509 Claim & Window Validation (`ClientCertAuthenticator`):** Parses DER via `x509-parser`, verifies `not_before <= now <= not_after`, verifies `BasicConstraints` is NOT CA, verifies `ClientAuth` EKU, extracts `CN = system:node:<cert_node_name>`, extracts `SAN URI = spiffe://rustora.local/node/<cert_node_uid>`, and extracts `serial_hex`.
4. **Immediate Revocation Check (`EtcdRevocationCache`):** Checks whether `serial_hex` is revoked in the watch-synced cache (failing closed if cache is uninitialized or disconnected beyond staleness limit). Revoked -> `401 Unauthenticated` + `Denied` audit event.
5. **Strict Self-Scoping Authorization:** Compares route path parameter `{name}` against `<cert_node_name>`. If `cert_node_name != name` -> `403 PermissionDenied` + `Denied` audit event. A compromised worker can NEVER renew credentials, register, heartbeat, or tamper with workloads belonging to another node.

---

## 6. Key Storage & Local Protection (`rustora-node-agent`)

On Linux production worker hosts (`state_dir`, mode `0700`):
- `node-key.pem` (ECDSA P-256 PKCS#8 private key): written via `atomic_write_private_bytes` with mode `0600`, symlink-rejected, parent-dir `fsync`ed.
- `node-cert.pem` (leaf + issuing intermediate CA chain): written atomically (`0600`), symlink-rejected.
- `ca-bundle.pem` (cluster root trust bundle): written atomically (`0600`), symlink-rejected.
- `agent-checkpoint.json`: stores `node_uid`, `enrollment_id`, `cert_serial_hex` — **NEVER stores plaintext private keys, bootstrap tokens, or poll tokens**.
- During rotation/renewal, a new keypair + CSR is written to staging paths (`node-key.next.pem`), and ONLY after the signed certificate is received and cryptographically verified against the new key does the agent atomically promote the new key + cert pair and rebuild its `reqwest` mTLS client.

---

## 7. Enrollment & Credential Audit Events

Every security-relevant action emits a structured `AuditEvent` (`crates/rustora-security/src/audit.rs`) correlated with `x-request-id`, containing **zero raw secrets**:

| Action | Resource | Actor | Outcomes Recorded |
| :--- | :--- | :--- | :--- |
| `create` | `nodes.rustora.io/enrollmenttokens` | OIDC Admin | `Allowed` / `Denied` (includes `token_id`, `auto_approve`, `ttl_secs`; NEVER secret) |
| `create` | `nodes.rustora.io/enrollments` | `bootstrap:<token_id>` | `Allowed` (`Pending` or `Issued`) / `Denied` (replay, expired, bad token, bad CSR, node conflict) |
| `approve` / `reject` | `nodes.rustora.io/enrollments/{id}` | OIDC Admin | `Allowed` / `Denied` (includes `enrollment_id`, `node_name`, `serial_hex` on approve) |
| `renew` | `nodes.rustora.io/nodes/{name}/credentials` | `system:node:<name>` | `Allowed` (old + new `serial_hex`) / `Denied` (revoked, expired, impersonation) |
| `revoke` | `nodes.rustora.io/nodes/{name}/credentials` | OIDC Admin | `Allowed` (`serial_hex`, `reason`) / `Denied` |
| `authenticate` | `nodes.rustora.io/nodes/{name}` | Peer cert / anonymous | `Denied` on missing cert, expired cert, revoked serial, or cross-node impersonation |
