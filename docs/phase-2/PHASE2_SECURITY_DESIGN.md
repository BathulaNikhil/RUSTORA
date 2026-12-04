# RUSTORA — Phase 2 Security Design

- **Status:** Approved Gate 2A Security Specification (`2026-12-04`)
- **Owner:** Security Engineer & Principal Architect
- **Traces to:** `ADR-016`, `ADR-020`, `ADR-023`, `PHASE1_SECURITY_AUDIT.md`, `02-SYSTEM-ARCHITECTURE.md` §7

---

## 1. Threat Model for Phase 2 Trust Boundaries

Phase 2 activates **Trust Boundary 3 (Control Plane <-> Worker Agent)** and **Trust Boundary 4 (Worker Agent <-> Container Runtime)**.

| Threat | Attack Vector | Phase 2 Control | Verification Test |
| :--- | :--- | :--- | :--- |
| **T-01: Rogue node join** | Attacker calls `/enrollments` without valid bootstrap credential | Single-use 256-bit random bootstrap token, stored only as SHA-256 hash in `etcd`, constant-time verified, time-bounded | `rejects_unauthorized_and_malformed_enrollment` |
| **T-02: Bootstrap token replay** | Captured token replayed by a second host | Atomic `etcd` CAS (`consumed: false -> true`) + 128-bit enrollment nonce check; second use fails with `401`/`409` | `rejects_replayed_bootstrap_token_and_nonce` |
| **T-03: Unauthorized auto-join** | Attacker tricks control plane into signing CSR without approval | Manual approval is default (`autoApprove=false`); auto-approve requires BOTH server policy flag AND explicit token `autoApprove=true` | `manual_enrollment_stays_pending_until_admin_approves` |
| **T-04: CSR tampering / CA injection** | Malicious CSR requests `is_ca=true`, `ServerAuth`, or another node's `CN` | Control plane verifies CSR signature, rejects CA extensions, ignores untrusted extensions, and stamps authoritative `CN=system:node:<name>` + `SAN URI` + `ClientAuth` EKU | `csr_validation_rejects_forged_cn_and_ca_constraints` |
| **T-05: Node impersonation** | Compromised `worker-1` sends heartbeat/status for `worker-2` | Every `/api/v1alpha1/nodes/{name}/...` handler enforces `principal.kind == WorkerNode && principal.subject == format!("system:node:{name}")` | `worker_cannot_impersonate_another_node` |
| **T-06: Stolen / revoked node cert** | Decommissioned or compromised node keeps presenting an unexpired cert | Admin calls `/credentials/revoke` -> `etcd` revocation record -> watch-synced `EtcdRevocationCache` rejects serial immediately with `401` + `Denied` audit event | `revoked_node_certificate_immediately_rejected` |
| **T-07: Expired / wrong-CA cert** | Node presents expired cert or self-signed cert from untrusted CA | `rustls` `WebPkiClientVerifier` rejects untrusted CA at TLS handshake; `ClientCertAuthenticator` validates X.509 `not_before`/`not_after` | `rejects_expired_and_untrusted_client_certificates` |
| **T-08: Secret leakage in logs/disk** | Bootstrap token or private key logged or world-readable on disk | `Redacted<String>` wraps tokens & private keys; agent writes keys atomically with `0600` perms in `0700` state dir; zero tokens/keys in `tracing::` or `AuditEvent` | `secrets_never_appear_in_logs_or_audit_events` |
| **T-09: Resource exhaustion / DoS** | Slowloris TLS, unbounded container reconciliation, huge payloads, spoofed capacity | 10s TLS handshake timeout + 4096 conn cap (Phase 1); 2 MiB body cap; bounded worker `Semaphore` + `mpsc` channels; server validates `allocatable <= capacity` | `rejects_oversized_and_spoofed_node_resource_reports` |
| **T-10: Privileged container escape** | Unvalidated workload spec requests privileged host escalation | Phase 2 `ContainerSpec` defaults to non-privileged execution and rejects invalid/empty image refs, path-traversal names, and unsupported host escalation fields | `rejects_invalid_container_specs` |

---

## 2. Cryptographic Standards

- **Asymmetric keys:** ECDSA P-256 (`PKCS_ECDSA_P256_SHA256`) or Ed25519 via `rcgen` (`ring` backend) — zero OpenSSL, zero `unsafe`.
- **Token hashing:** SHA-256 digest of random 256-bit secret with constant-time equality comparison (no plaintext bootstrap token persisted in `etcd` or logs).
- **TLS:** `rustls` TLS 1.2 / 1.3 only (`ring` crypto provider); certificate chain verification mandatory on both sides (zero `dangerous()` verification bypasses).
- **Audit trail:** Every enrollment token creation, enrollment submission, approval, rejection, renewal, revocation, registration, heartbeat denial, and impersonation attempt produces a structured `AuditEvent` correlated by `x-request-id`.
