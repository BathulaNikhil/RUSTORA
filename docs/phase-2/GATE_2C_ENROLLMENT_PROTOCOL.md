# RUSTORA — Gate 2C Enrollment Protocol Specification

- **Status:** Protocol Specification (Pre-Implementation — Awaiting Gate 2C Authorization)
- **Owner:** Control Plane Engineer, Security Engineer & Principal Architect
- **Traces to:** `ADR-023`, `api/openapi/v1alpha1/platform.openapi.yaml`, `api/proto/rustora/v1alpha1/node.proto`

---

## 1. End-to-End Enrollment Sequence

### 1.1 Manual Approval Flow (Default: `autoApprove = false`)

```text
OIDC Admin                     Control Plane (HTTPS/rustls)             Worker Agent (Linux)
    |                                     |                                      |
    |-- POST /api/v1alpha1/nodes/         |                                      |
    |   bootstrap-tokens                  |                                      |
    |   (OIDC JWT, autoApprove=false) --->|                                      |
    |                                     |-- etcd PUT token (SHA-256 hash)      |
    |<-- 201 { tokenId, token (once!) } --|                                      |
    |                                     |                                      |
    |  (Out-of-band secure provisioning of rbt_<id>.<secret> + ca-bundle.pem)    |
    |--------------------------------------------------------------------------->|
    |                                     |                                      |-- Open LocalStateStore
    |                                     |                                      |   (load/init node_uid)
    |                                     |                                      |-- Generate P-256 keypair
    |                                     |                                      |   + PKCS#10 CSR locally
    |                                     |                                      |   (0600 node-key.pem)
    |                                     |<-- POST /api/v1alpha1/enrollments ---|
    |                                     |    TLS (verifies CA), Bearer rbt_... |
    |                                     |    { nodeName, nodeUid, nonce, csr } |
    |                                     |-- Verify token (const-time SHA-256)  |
    |                                     |-- Verify CSR signature & claims      |
    |                                     |-- Atomic etcd CAS txn:               |
    |                                     |   token.consumed: false -> true      |
    |                                     |   + create Enrollment(Pending)       |
    |                                     |-- Emit AuditEvent(enroll, Pending)   |
    |                                     |--- 202 { enrollmentId, state:Pending,|
    |                                     |          pollToken (once!) } ------->|
    |                                     |                                      |
    |                                     |<-- GET /api/v1alpha1/enrollments/{id}|
    |                                     |    Authorization: Bearer ept_...     |
    |                                     |--- 200 { state: Pending } ---------->|
    |                                     |                                      | (bounded exponential backoff)
    |-- POST /api/v1alpha1/enrollments/   |                                      |
    |   {id}/approve (OIDC JWT) --------->|                                      |
    |                                     |-- Re-verify CSR & node_name conflict |
    |                                     |-- LocalClusterCa.issue_node_cert()   |
    |                                     |-- Atomic etcd CAS: Pending -> Issued |
    |                                     |-- Emit AuditEvent(approve, serial)   |
    |<-- 200 { state: Issued, serial } ---|                                      |
    |                                     |                                      |
    |                                     |<-- GET /api/v1alpha1/enrollments/{id}|
    |                                     |--- 200 { state: Issued,              |
    |                                     |          certChainPem, caBundlePem }>|
    |                                     |                                      |-- Verify cert matches local
    |                                     |                                      |   private key + CN + SAN
    |                                     |                                      |-- Atomic write node-cert.pem
    |                                     |                                      |   + update checkpoint serial
    |                                     |                                      |-- Switch to mTLS Client
```

### 1.2 Policy-Gated Auto-Approval Flow (`autoApprove = true`)

Identical through `POST /api/v1alpha1/enrollments`, except:
- Precondition: **both** `control_plane.allow_auto_approve == true` **and** `token.auto_approve == true`.
- Within the same submission request (after atomic single-use CAS succeeds and CSR validation passes), the control plane signs the certificate via `NodeCertificateAuthority`, persists `Enrollment(Issued)` in `etcd`, emits `AuditEvent(enroll, Issued, auto_approved=true)`, and returns `201 Created` directly with `{ enrollmentId, state: "Issued", certChainPem, caBundlePem, serialHex, expiresAt }`.

---

## 2. Endpoint Contract Matrix

| Method & Path | Auth Mechanism | Request Body | Success Response | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `POST /api/v1alpha1/nodes/bootstrap-tokens` | OIDC JWT + RBAC (`nodes.rustora.io/enrollmenttokens:create`) | `{ ttlSecs, autoApprove, allowedNodeName? }` | `201 Created` `{ tokenId, token, expiresAt, autoApprove, allowedNodeName? }` | `400`, `401`, `403` |
| `POST /api/v1alpha1/enrollments` | HTTPS (TLS) + Bearer Bootstrap Token (`rbt_...`) | `{ nodeName, nodeUid, nonce, csrPem }` | `202 Accepted` (`Pending` + `pollToken`) or `201 Created` (`Issued` + `certChainPem`) | `400`, `401`, `409` |
| `GET /api/v1alpha1/enrollments/{id}` | HTTPS (TLS) + Scoped Poll Token (`ept_...`) OR OIDC Admin | None | `200 OK` `{ enrollmentId, nodeName, nodeUid, state, certChainPem?, caBundlePem?, serialHex?, expiresAt?, reason? }` | `401`, `403`, `404` |
| `POST /api/v1alpha1/enrollments/{id}/approve` | OIDC JWT + RBAC (`nodes.rustora.io/enrollments:approve`) | `{ reason? }` | `200 OK` `{ enrollmentId, state: "Issued", serialHex, expiresAt }` | `401`, `403`, `404`, `409` |
| `POST /api/v1alpha1/enrollments/{id}/reject` | OIDC JWT + RBAC (`nodes.rustora.io/enrollments:reject`) | `{ reason }` | `200 OK` `{ enrollmentId, state: "Rejected", reason }` | `401`, `403`, `404`, `409` |
| `POST /api/v1alpha1/nodes/{name}/credentials/renew` | **HTTPS + mTLS** (`CN=system:node:{name}`, non-revoked) | `{ nodeUid, csrPem }` | `200 OK` `{ certChainPem, caBundlePem, serialHex, expiresAt }` | `400`, `401`, `403`, `409` |
| `POST /api/v1alpha1/nodes/{name}/credentials/revoke` | OIDC JWT + RBAC (`nodes.rustora.io/revocations:create`) | `{ serialHex?, reason }` | `200 OK` `{ nodeName, revokedSerialHex, revokedAt }` | `401`, `403`, `404` |

---

## 3. Enrollment State Machine

```text
                    +---- (policy + token autoApprove=true) ----+
                    |                                           v
 [POST /enrollments] ---> Pending ---(Admin /approve)------> Issued ---(Admin /revoke)---> Revoked
                             |                                  ^                             |
                             +------(Admin /reject)---> Rejected|                             |
                                                                +-- (mTLS /renew: new serial)-+
                                                                    (cannot renew once Revoked)
```

- **Terminal states:** `Rejected` and `Revoked` cannot transition back to `Issued`; a rejected or revoked node MUST obtain a fresh single-use bootstrap token and re-enroll under operator authorization.
- **Poll Token Scoping:** `ept_<enrollment_id>.<256-bit-secret>` is stored ONLY as SHA-256 hash on the `EnrollmentRecord`, valid exclusively for `GET /api/v1alpha1/enrollments/{id}` while the enrollment exists, and expires once the enrollment is rejected or 15 minutes after issuance.

---

## 4. Worker Bootstrap Polling & Recovery Semantics

1. **Startup State Detection (`rustora-node-agent/src/identity.rs`):**
   - If valid, non-expired `node-key.pem` + `node-cert.pem` + `ca-bundle.pem` already exist on disk and match `checkpoint.node_name` + `checkpoint.node_uid`, the worker skips bootstrap and constructs its mTLS client directly.
   - If `checkpoint.enrollment_id` is `Some(...)` and no certificate is installed yet, the worker logs clearly and resumes polling if a valid poll credential is available, or fails closed requiring operator intervention / fresh bootstrap token.
   - If no credentials exist and no bootstrap token is configured (`--bootstrap-token-file` or `RUSTORA_BOOTSTRAP_TOKEN`), the daemon fails startup validation cleanly (never falls back to unauthenticated mode).
2. **Bounded Polling:** While in `Pending`, the worker polls `GET /api/v1alpha1/enrollments/{id}` with bounded exponential backoff (`2s -> 4s -> 8s -> 15s` cap, jittered), exiting immediately upon `Issued`, `Rejected` (fail closed), or daemon shutdown signal (`SIGINT`/`SIGTERM`).
3. **Zero Token Persistence on Disk:** When supplied via `--bootstrap-token-file`, the worker reads it into `Redacted<String>` in memory and never copies it into `agent-checkpoint.json` or logs.
