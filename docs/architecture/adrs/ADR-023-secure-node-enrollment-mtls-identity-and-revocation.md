# ADR-023 — Secure Node Enrollment, Cluster CA, mTLS Identity & Credential Revocation

**Status:** Accepted (Phase 2 — Gate 2A)  
**Date:** 2026-12-04  
**Review Date:** With Phase 8 Security Hardening (`UD-08`)  
**Owner:** Security Engineer & Principal Architect  
**Traces to:** ADR-016, ADR-020, `02-SYSTEM-ARCHITECTURE.md` §7 (Trust Boundary 3), `03-TECHNICAL-SPECIFICATIONS.md` §8

---

## 1. Context and Problem

Phase 1 implemented OIDC JWT authentication for human/service callers and `rustls` `WebPkiClientVerifier` for TLS/mTLS transport, but did not yet provide:
1. A secure bootstrap enrollment protocol for unauthenticated Linux worker nodes joining a cluster.
2. Cluster Certificate Authority (CA) CSR signing and deterministic X.509 node identity encoding.
3. Extraction of verified mTLS client certificates into `PrincipalKind::WorkerNode` with anti-impersonation binding.
4. Credential renewal before expiry and immediate revocation of compromised or decommissioned worker nodes.

## 2. Considered Alternatives

1. **Long-lived shared static cluster join secret without client certificates:** Rejected. Violates `06-ARCHITECTURE-DECISIONS.md` (mTLS for internal/node communication) and cannot isolate or revoke individual nodes.
2. **Require external Vault/SPIRE before Phase 2 workers can enroll:** Rejected. Creates an unnecessary external bootstrap dependency for Phase 2 while still needing a pluggable CA interface (`CertificateProvider` / `CertificateAuthority`).
3. **Built-in pure-Rust Cluster CA (`rcgen` + `x509-parser`) behind a pluggable `NodeCertificateAuthority` trait + single-use replay-protected bootstrap tokens + dual-mode approval (manual default, explicit policy-gated auto-approve) + `etcd`-backed revocation registry (Selected):** Zero external bootstrap blockers, zero `unsafe` code, full cryptographic mTLS enforcement, and clean extensibility to Vault/SPIRE in Phase 8.

## 3. Decision and Rationale

### 3.1 Node Identity Encoding (X.509 Certificate)
Every issued worker client certificate MUST carry:
- **Subject Common Name (`CN`):** `system:node:<node-name>` (where `<node-name>` is a validated RFC 1123 DNS subdomain).
- **Subject Alternative Name (`URI`):** `spiffe://rustora.local/node/<node-uid>` (where `<node-uid>` is an immutable UUIDv4 generated once per enrolled node identity).
- **Extended Key Usage:** `ClientAuth` only (never `ServerAuth`, never `is_ca`).
- **Validity Window:** Short-lived by default (configurable; e.g., 24h default in production, configurable in tests for expiry verification) with configurable clock-skew backdate margin (default 60s).

### 3.2 Bootstrap Token & Replay Protection
- Operators with OIDC RBAC permission (`nodes.rustora.io/enrollmenttokens` `Create`) mint a single-use, time-bounded bootstrap token (`rbt_<token-id>.<256-bit-random-secret>`).
- The control plane returns the plaintext secret **once** in the creation response and persists ONLY `SHA-256(secret)` (constant-time compared), `expires_at`, `auto_approve` (defaults to `false`), optional `allowed_node_name`, and `consumed: false` in `etcd`.
- Worker submits `POST /api/v1alpha1/enrollments` over **TLS** (verifying control-plane server certificate against the cluster CA bundle; never plaintext in production!) with `nodeName`, `nodeUid`, PEM CSR (private key NEVER leaves the worker!), and a 128-bit random `nonce`.
- Control plane atomically transitions the bootstrap token in `etcd` via CAS (`ModRevisionEquals`) from `consumed=false` -> `consumed=true` storing `consumed_by_node_uid` and `nonce_used`. Any replay of the same token or nonce fails immediately with `401 Unauthenticated` / `409 Conflict` and emits a `Denied` audit event.

### 3.3 Dual-Mode Enrollment Approval (Approved 2026-12-04)
- **Manual Approval (Default):** `auto_approve = false`. Enrollment enters `Pending` state. Worker polls `GET /api/v1alpha1/enrollments/{id}` (authenticated by a scoped enrollment polling token bound to that enrollment ID). An authorized OIDC admin calls `POST /api/v1alpha1/enrollments/{id}/approve` (triggering CSR verification and CA signing) or `/reject`.
- **Policy-Gated Auto-Approve:** Only when BOTH the control-plane cluster policy explicitly allows auto-approval AND the specific single-use bootstrap token was minted with `auto_approve: true` (and optional `allowed_node_name` matches), the control plane immediately signs the verified CSR upon submission and transitions to `Issued`.
- **CSR Validation:** Before signing, the control plane verifies the CSR cryptographic self-signature, ensures the requested `CN` equals `system:node:<node-name>` (or ignores/overrides untrusted CSR extensions), rejects CA basic constraints, and checks no active conflicting `node_name` exists with a different unrevoked `node_uid`.

### 3.4 Transport mTLS Authentication & Anti-Impersonation
- `crates/rustora-api/src/server.rs` uses `WebPkiClientVerifier` with `allow_unauthenticated()` on the shared HTTPS listener ONLY for routes that perform their own explicit authentication (OIDC human routes, TLS bootstrap enrollment, public probes), while **every worker route strictly requires a verified peer X.509 client certificate** extracted into request extensions (`PeerClientCertificate`).
- `ClientCertAuthenticator` parses the verified DER leaf certificate via `x509-parser`, validates `not_before`/`not_after`, validates `CN=system:node:<name>` and `SAN URI`, checks the `etcd`-backed revocation registry for `serial_hex`, and constructs `Principal { subject: "system:node:<name>", kind: PrincipalKind::WorkerNode, groups: ["system:nodes"], ... }`.
- Every worker route (`/api/v1alpha1/nodes/{name}/...`) enforces **strict self-scoping**: `principal.subject == format!("system:node:{name}")`. A compromised `worker-1` certificate can NEVER register, heartbeat, read workloads, or report status for `worker-2`.

### 3.5 Renewal & Immediate Revocation
- **Renewal:** Authenticated worker calls `POST /api/v1alpha1/nodes/{name}/credentials/renew` with a new CSR over its active mTLS connection. Control plane verifies non-revoked identity, signs the new cert, records the new serial on the `Node`, and returns the new cert chain.
- **Revocation:** Authorized OIDC admin calls `POST /api/v1alpha1/nodes/{name}/credentials/revoke`. Control plane writes `/rustora/v1/nodes.rustora.io/revocations/cluster/<serial-hex>` in `etcd` and updates `Node.status.phase = Revoked`. All control-plane instances watch `/rustora/v1/nodes.rustora.io/revocations/` (with compaction relist recovery) and immediately reject any subsequent request presenting that serial with `401 Unauthenticated` + `Denied` audit event.

## 4. Consequences

### Positive
- End-to-end cryptographic mTLS worker authentication with zero hardcoded keys and zero insecure fallback.
- Immediate per-node revocation without restarting control-plane servers or rotating the entire cluster CA.
- Clean `NodeCertificateAuthority` trait seam for future Vault PKI / SPIRE integration (Phase 8).

### Negative
- Using `allow_unauthenticated()` on the shared HTTPS TLS listener requires rigorous route-level enforcement (verified by automated security tests on every protected route) so missing client certs can NEVER access worker endpoints.

## 5. Security and Operational Implications

- Plaintext bootstrap token secrets are wrapped in `Redacted<String>` and never logged.
- Control-plane CA private key is never exposed over any API and never persisted into `etcd`.
- Every enrollment, approval, rejection, renewal, revocation, and authentication denial emits a structured `AuditEvent`.

## 6. Validation Evidence

- Gate 2C security tests: manual & auto-approve enrollment, single-use replay rejection, expired cert rejection, wrong-CA cert rejection, revoked serial immediate rejection, cross-node impersonation rejection, secret non-leakage in logs.

---

## Amendment A — Gate 2C.5 Decision Lock (2026-12-07) [Append-Only]

**Status:** Accepted refinement of **implementation sequencing** only. Historical §§1–6 above are **not rewritten**.

Gate 2C.5 WP0 locked five decisions in **`ADR-025`** (`ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md`):

1. Shared HTTPS `OptionalVerified` (`allow_unauthenticated` WebPki verifier) with route-level worker enforcement (`PROPOSAL-2C5-TLS-01`).
2. Temporary certificate→node directory via existing `IssuedCertificateRecord` + enrollment eligibility until Gate 2D (`PROPOSAL-2C5-DIR-01`).
3. Fail-closed etcd **point-get** `RevocationLookup` until Gate 2C.6 `EtcdRevocationCache` (`PROPOSAL-2C5-REV-01`).
4. Renew / rotate / revoke lifecycle handlers and watch cache owned by **Gate 2C.6**, not Gate 2C.5 (`PROPOSAL-2C5-SCOPE-01`). §3.5 remains the end-state architecture.
5. Auth-gated stubs for the five OpenAPI `mtlsClientCert` worker operations; Gate 2D owns business logic (`PROPOSAL-2C5-ROUTE-01`).

**Keyspace note:** Implemented revocation/issued-cert keys use `security.rustora.io` (`/rustora/v1/security.rustora.io/{issuedcertificates|revocations|enrollments}/cluster/<name>` via `EnrollmentStoreService`). §3.5’s `nodes.rustora.io/revocations` path describes the architectural registry concept; Gate 2C.5/2C.6 implementations must follow the **existing** `security.rustora.io` keys unless a future ADR migrates them.
