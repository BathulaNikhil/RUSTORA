# ADR-020 — Phase 1 Security Enforcement (OIDC JWT, RBAC, TLS/mTLS & Audit)

**Status:** Accepted (Phase 1)  
**Date:** 2026-12-04  
**Review Date:** With Phase 0 Threat Model (`P0-B5`) & Phase 8 Security Hardening  
**Owner:** Security Engineer & Principal Architect  
**Traces to:** ADR-016, `02-SYSTEM-ARCHITECTURE.md` §7, `03-TECHNICAL-SPECIFICATIONS.md` §8

---

## 1. Context and Problem

Phase 1 requires real authentication, deny-by-default RBAC authorization, TLS/mTLS transport foundations, certificate lifecycle interfaces, and structured audit event generation integrated into the control-plane API server. Placeholder or bypass authentication is explicitly forbidden.

## 2. Considered Alternatives

1. **Static API key authentication:** Rejected. Violates approved OIDC + RBAC + mTLS identity direction (`06-ARCHITECTURE-DECISIONS.md`).
2. **OpenSSL FFI (`native-tls` / `openssl-sys`) for TLS:** Rejected. Introduces C memory-safety risk and cross-platform native build complexity.
3. **Pure-Rust `jsonwebtoken` (`rust_crypto`) + `rustls` (`ring`) + declarative RBAC engine (Selected):** Memory-safe, `#![forbid(unsafe_code)]`-compatible, portable across Linux/macOS/Windows, and supports real OIDC JWKS verification and mTLS client authentication.

## 3. Decision and Rationale

### Authentication (`crates/rustora-security/src/authn.rs`)
- `Authenticator` async trait extracts and cryptographically verifies credentials (`Bearer <JWT>`) into a `Principal`.
- `OidcJwtAuthenticator` verifies JWT cryptographic signatures (`RS256`, `ES256`, `EdDSA`) against a `JwkSet` (supporting `kid` lookup, explicit `issuer`, explicit `audience`, `exp` & `nbf` enforcement, rejecting `alg: none`).
- `OidcDiscoveryConfig` defines issuer URL, JWKS URI, audience, and claim mapping (`sub`, `groups`, `tenant_id`, `organization_id`, `project_id`) with HTTP JWKS refresh support (`reqwest` + `rustls`).
- Operational liveness/readiness probes (`/healthz`, `/readyz`) remain accessible for orchestrator/load-balancer health checks, while all resource API routes (`/api/v1alpha1/resources/...`, `/api/v1alpha1/namespaces/...`) strictly require valid authentication and authorization.

### Authorization (`crates/rustora-security/src/rbac.rs`)
- `RbacAuthorizer` implements `Authorizer` using immutable policy snapshots (`PolicyRule`, `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`).
- Evaluates subject (`User`, `ServiceAccount`, `Group`) against `(api_group, resource, namespace, verb)`.
- **Strictly deny-by-default:** Any request without an explicit matching rule resolves to `AuthzDecision::Deny`.

### TLS, mTLS & Certificate Lifecycle (`crates/rustora-security/src/tls.rs`)
- `build_server_tls_config(&TlsConfig)` loads PEM certificate chains and private keys (`rustls-pemfile`) into `rustls::ServerConfig`. When `client_ca_path` is provided, enforces mTLS client certificate verification via `WebPkiClientVerifier`.
- `CertificateProvider` trait + `FileCertificateProvider` + `CertificateMetadata` (parsed via `x509-parser`: subject, issuer, serial, `not_before`, `not_after`, expiry check) establish the automated certificate rotation interface.

### Audit Trail (`crates/rustora-security/src/audit.rs`)
- `TracingAuditSink` emits structured JSON audit events via `tracing::info!(target: "rustora_audit", ...)` for every allowed, denied, or unauthenticated API call.
- `MultiAuditSink` enables fan-out to future durable audit backends without altering API middleware.

## 4. Consequences

### Positive
- Real cryptographic JWT verification and mTLS work out of the box with zero hardcoded credentials.
- Deny-by-default RBAC and structured audit trails are enforced on every resource API call.

### Negative
- Token revocation lists and external OIDC provider federation certification remain open Phase 0/8 deliverables (`UD-08`).

## 5. Security and Operational Implications

- Zero `unsafe` code; zero hardcoded keys (tests generate ephemeral RSA/Ed25519 keys and X.509 certificates dynamically via `rcgen`).

## 6. Validation Evidence

- Security unit and API integration tests prove valid JWT acceptance, expired/tampered/wrong-issuer/wrong-audience rejection, RBAC allow/deny scoping across namespaces and cluster scope, real `rustls` TLS/mTLS handshakes, X.509 expiry inspection, and audit event generation.

---

## Amendment A — Gate 2C.5 Worker mTLS Path (2026-12-07) [Append-Only]

**Status:** Accepted sequencing note. §§1–6 above are **not rewritten**.

Phase 1 Bearer OIDC + RBAC + TLS foundations remain authoritative for human/service callers. Gate 2C.5 adds a parallel **worker mTLS** authentication path (`ClientCertAuthenticator`, `PrincipalKind::WorkerNode`) under **`ADR-025`**, without replacing OIDC routes or permitting workers to inherit administrator privileges. Shared-listener OptionalVerified client auth and peer-extension identity rules are specified in ADR-025 / ADR-023 Amendment A.
