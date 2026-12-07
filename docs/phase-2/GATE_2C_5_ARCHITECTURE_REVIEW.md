# RUSTORA — Gate 2C.5 Architecture Review

- **Gate:** Gate 2C.5 — Worker mTLS Authentication and Node Authorization
- **Document type:** Architecture & security design review (**WP0 decision lock complete; WP1+ code not authorized by WP0 alone**)
- **Date:** 2026-12-07
- **Precondition:** `GATE_2C.4_ACCEPTED_WITH_LIMITATIONS` (Windows + Ubuntu 24.04.1 + real `etcd v3.5.17`)
- **WP0 status:** Five proposals **APPROVED** and recorded in `ADR-025` + `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`
- **Traces to:** `ADR-013`, `ADR-016`, `ADR-019`, `ADR-020`, `ADR-022`, `ADR-023`, `ADR-025`, `GATE_2C_ARCHITECTURE.md`, `GATE_2C_SECURITY_DESIGN.md`, `GATE_2C_CERTIFICATE_LIFECYCLE.md`, `GATE_2C_ENROLLMENT_PROTOCOL.md`
- **Companion docs:** `GATE_2C_5_SECURITY_THREAT_MODEL.md`, `GATE_2C_5_AUTHORIZATION_MATRIX.md`, `GATE_2C_5_ENDPOINT_INVENTORY.md`, `GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md`, `GATE_2C_5_IMPLEMENTATION_PLAN.md`, `GATE_2C_5_SCOPE_AND_DEPENDENCY_REGISTER.md`
- **Final design verdict:** **`GATE_2C.5_DESIGN_APPROVED_WITH_LIMITATIONS`**

---

## 1. What was inspected

| Area | Real artifacts inspected |
| :--- | :--- |
| TLS server | `crates/rustora-api/src/server.rs` (handshake, limits, **no peer-cert extraction today**) |
| TLS builders | `crates/rustora-security/src/tls.rs` (`build_server_tls_config`, `WebPkiClientVerifier`, binary client-auth mode) |
| Identity / cert profile | `crates/rustora-security/src/node_identity.rs` (`NodeIdentity`, `verify_node_certificate_der`, `VerifiedNodeCertificate`, `to_principal`, self-scope asserts) |
| Authn/Authz | `crates/rustora-security/src/{authn,authz,identity,rbac,audit}.rs`; `crates/rustora-api/src/rest.rs` `enforce_authn_authz` (OIDC Bearer only) |
| Enrollment state | `crates/rustora-security/src/enrollment.rs`, `crates/rustora-api/src/enrollment_store.rs`, `enrollment_routes.rs` |
| OpenAPI contracts | `api/openapi/v1alpha1/platform.openapi.yaml` (`mtlsClientCert`, nodes/* routes) |
| ADRs / Gate docs | `ADR-020`, `ADR-022`, `ADR-023`; Gate 2C.1–2C.4 reports; `GATE_2C_IMPLEMENTATION_PLAN.md`; acceptance matrix |
| Live mTLS evidence | Gate 2C.1/2C.2 unit tests (`two_tier_issued_node_cert_completes_real_mtls_handshake_and_rejects_foreign_ca`) — **not** yet wired through Axum extensions |

---

## 2. Documentation discrepancies (must not be silently “fixed”)

| ID | Discrepancy | Impact | Resolution proposal (requires approval) |
| :--- | :--- | :--- | :--- |
| **DOC-2C5-01** | `GATE_2C_IMPLEMENTATION_PLAN.md` previously bundled **renewal, revoke HTTP, and `EtcdRevocationCache`** into Gate 2C.5. | Scope collision / double ownership | **RESOLVED in WP0:** plan + `ADR-025` / SCOPE-01 — **2C.5 = mTLS identity + authz**; **2C.6 = renew/rotate/revoke + watch cache + worker credential client**. |
| **DOC-2C5-02** | `GATE_2C_ARCHITECTURE.md` states Gate 2C does **not** start Gate 2D (register/heartbeat/`NodeHealthController`), yet OpenAPI marks `PUT register` / `POST heartbeat` / `workloads*` as `mtlsClientCert`. | Ambiguous which handlers 2C.5 must ship | **2C.5 delivers auth middleware + identity resolution** and mounts it on worker OpenAPI paths that exist for testing; **full register/heartbeat/workload semantics remain Gate 2D / later**. Thin authenticated handlers may return structured “not implemented for Gate 2D” **only if approved**; preferred: test via dedicated integration harness + middleware applied to OpenAPI paths with fail-closed auth before business logic. |
| **DOC-2C5-06** | OpenAPI `GET /nodes/{name}` and `POST .../credentials/revoke` inherit global `bearerAuth`; only some node ops set `mtlsClientCert`. `mtlsClientCert` description still says “Cluster CA” vs Node Issuing Intermediate. | Mis-implementing revoke as worker mTLS or trusting wrong CA wording | Inventory follows YAML literally; revoke = OIDC admin in 2C.6; fix description as honesty follow-up. |
| **DOC-2C5-03** | Acceptance matrix still attributes some mTLS Axum items to “pending Gate 2C.4” (`G2C-SEC-05/09`) after 2C.4 closed without peer-cert extraction. | Matrix drift | After 2C.5 design acceptance, retarget those rows to Gate 2C.5 (documentation-only update during implementation). |
| **DOC-2C5-04** | Enrollment OpenAPI still mentions bootstrap `nonce` / older state names vs implemented Gate 2C.3/2C.4 records (`IssuedPendingAudit`, poll token). | Contract drift (pre-existing) | Track under OpenAPI honesty work; do not expand 2C.5 to rewrite enrollment unless required for auth. |
| **DOC-2C5-05** | `build_server_tls_config` today is **Required client cert XOR no client auth**. Architecture requires **`OptionalVerified`**. | Blocking for shared listener until WP1 | **APPROVED (TLS-01 / ADR-025)** — implement in WP1 only; do not weaken handshake verification. |

No ADR text was modified. Proposals below require Principal Architect / Security Engineer approval before coding.

---

## 3. Existing architecture findings

### 3.1 Strengths to preserve
1. Gate 2C.1–2C.2 already define and test the **exact leaf profile** and `verify_node_certificate_der` suitable for TLS peer validation — **reuse; do not fork a second parser**.
2. `NodeIdentity::to_principal()` already builds `PrincipalKind::WorkerNode` with `groups=["system:nodes"]`.
3. `NodeIdentity::assert_matches` / `assert_matches_node_name` already encode cross-node denial.
4. Phase 1 `serve_http` already provides TLS handshake timeout (10s), connection cap (4096), and drain semantics — extend, do not replace.
5. OIDC `Authenticator` + RBAC `Authorizer` + fail-closed audit patterns exist; worker path must **compose**, not bypass them.

### 3.2 Gaps blocking Gate 2C.5 goals (current code)
1. **`server.rs` does not read `peer_certificates()`** after `acceptor.accept` and does not inject request extensions — handlers cannot see TLS identity.
2. **No `PeerClientCertificate` / `ClientCertAuthenticator` / `mtls_authn` module** exists yet (planned in architecture; not implemented).
3. **`enforce_authn_authz` only accepts Bearer tokens** — a worker presenting only an mTLS cert cannot authenticate via current REST helper.
4. **No `/api/v1alpha1/nodes/...` routes** are registered in `build_router` despite OpenAPI.
5. **Revocation store / cache absent** — 2C.5 must define fail-closed `RevocationLookup` seam; 2C.6 implements `EtcdRevocationCache`.
6. Shared listener currently cannot serve OIDC + optional client certs simultaneously without `OptionalVerified`.

---

## 4. Proposed authentication design (Gate 2C.5)

### 4.1 Trust boundary (authoritative)

```text
                    +----------------------------------+
                    | Untrusted network / worker host  |
                    +----------------+-----------------+
                                     | TLS 1.2/1.3
                                     v
                    +----------------------------------+
                    | rustls WebPkiClientVerifier      |  <-- cryptographic trust
                    | (chain, PoP, reject bad certs)   |
                    +----------------+-----------------+
                                     | verified DER chain OR none
                                     v
                    +----------------------------------+
                    | server.rs injects                |
                    | Option<PeerClientCertificate>    |  <-- NEVER from HTTP headers
                    | into hyper/Axum Extensions       |
                    +----------------+-----------------+
                                     |
              +----------------------+----------------------+
              | OIDC / bootstrap     | Worker routes        |
              | (cert optional)      | (cert REQUIRED)      |
              v                      v
     Bearer Authenticator     ClientCertAuthenticator
              |                      |
              +----------+-----------+
                         v
                   Authorizer (RBAC)
                   + self-scope check
                         v
                      Handler
```

**Invariant:** Headers such as `X-Node-ID`, `X-Forwarded-Client-Cert`, `X-Client-Cert`, body `nodeName`/`nodeUid` **never establish** authentication. Body/path node names are compared **after** authentication for self-scoping only.

### 4.2 TLS mode — `ClientCertMode` (**PROPOSAL-2C5-TLS-01 — APPROVED**)

Extend `build_server_tls_config` (or a thin wrapper used by control-plane) with:

| Mode | rustls behavior | Used by |
| :--- | :--- | :--- |
| `Disabled` | `with_no_client_auth` | Dev-only plaintext HTTP already separate |
| `Required` | current `WebPkiClientVerifier` (must present cert) | Optional dedicated listeners (not required for 2C.5) |
| `OptionalVerified` | `WebPkiClientVerifier::builder(roots).allow_unauthenticated().build()` | **Shared HTTPS listener (recommended)** |

Semantics already required by `ADR-023` / `GATE_2C_ARCHITECTURE.md` §4.1:
- Presenting an **invalid / wrong-CA / malformed** client cert → **TLS handshake failure** (never reaches Axum).
- Presenting **no** client cert → handshake may succeed; worker middleware still returns **401**.
- Presenting a **valid** chain → DER available via `peer_certificates()`.

### 4.3 Peer certificate extraction

In `serve_http` TLS branch, after successful `acceptor.accept`:

1. Obtain `Option<Vec<CertificateDer>>` from `tls_stream.get_ref().1.peer_certificates()`.
2. Wrap as `PeerClientCertificate { leaf_der, chain_der }` (owned bytes).
3. For every HTTP request on that connection, clone into `req.extensions_mut()`.

Do **not** re-verify chain in every handler; rustls already verified. Application layer still runs Gate 2C profile checks via `verify_node_certificate_der` (EKU, CN, SPIFFE, validity window, CA=false) because rustls verifier alone does not enforce RUSTORA subject/SAN policy.

### 4.4 `ClientCertAuthenticator` (proposed module: `crates/rustora-security/src/mtls_authn.rs`)

**Do not** overload `Authenticator` Bearer trait for certificates. Keep a dedicated type used by worker middleware.

```text
ClientCertAuthenticator
  inputs:
    - PeerClientCertificate (from Extensions only)
    - issuing_ca_der / trust material already used by rustls (for leaf profile checks)
    - RevocationLookup (trait; 2C.5 seam, 2C.6 implementation)
    - NodeIdentityDirectory (etcd-backed lookup; see §4.5)
    - now_unix
  outputs:
    - AuthenticatedNodeSession {
        principal: Principal,          // from NodeIdentity::to_principal()
        identity: NodeIdentity,
        serial_hex: String,
        public_key_sha256_hex: String,
        not_before_unix / not_after_unix
      }
  errors (fail closed):
    - Unauthenticated (missing peer cert, profile fail, expired, revoked, unknown serial)
    - PermissionDenied (identity vs directory mismatch)
    - Unavailable (revocation lookup not ready / etcd down — NEVER Allow)
```

Pipeline:
1. Require `PeerClientCertificate` present.
2. `verify_node_certificate_der(leaf, Some(issuing_ca), None, None, now)` — **reuse Gate 2C.2**.
3. `RevocationLookup::status(serial)` — if `Revoked` or `Unknown/Unavailable` → deny (`401`/`503` per matrix).
4. Resolve directory record by `serial_hex` **and** verify `node_name`/`node_uid` match certificate identity.
5. Verify enrollment/node lifecycle eligibility (see §4.5).
6. Emit audit Allowed/Denied; audit sink failure → fail closed.

### 4.5 Certificate → node resolution (pre–Gate 2D)

Until Gate 2D persists full `Node` objects, Gate 2C.5 must resolve against **existing Gate 2C etcd records**:

| Lookup key | Store | Eligible states |
| :--- | :--- | :--- |
| `issuedcertificates/<serial_hex>` | Gate 2C.3/2C.4 | Record exists; binds `node_name`, `node_uid`, `enrollment_id` |
| `enrollments/<enrollment_id>` | Gate 2C.3/2C.4 | Prefer `Issued`; reject `Rejected`/`Revoked`; **reject `IssuedPendingAudit` for worker auth** until audit recovery (certs must not be used if un-audited issuance) |

**PROPOSAL-2C5-DIR-01 — APPROVED:** Treat `IssuedCertificateRecord` as authoritative for serial→identity. Cross-check enrollment state. Do not invent a second identity registry. etcd keys: `/rustora/v1/security.rustora.io/issuedcertificates/cluster/<serial_hex>` and `/rustora/v1/security.rustora.io/enrollments/cluster/<enrollment_id>`.

When Gate 2D lands, extend directory to require `Node.status.phase ∈ {Ready, NotReady, ...}` without changing TLS identity extraction.

### 4.6 Worker middleware & dual auth composition

Introduce `enforce_worker_mtls_authz(...)` parallel to `enforce_authn_authz`:

1. Extract `PeerClientCertificate` from extensions (ignore Authorization Bearer for **authentication** of worker routes; optional: explicitly reject Bearer-as-worker to prevent confused deputy).
2. Run `ClientCertAuthenticator`.
3. Enforce `identity.assert_matches_node_name(path_name)`.
4. Optionally evaluate RBAC `AccessRequest` with worker principal (default allow only self-scoped node resources via dedicated policy rules — see authorization matrix).
5. Pass `AuthenticatedNodeSession` to handler via extensions.

**Confused-deputy prevention:** Worker routes must not call OIDC `Authenticator` and then “upgrade” to admin. Admin routes must not accept worker principals unless RBAC explicitly grants (default deny).

### 4.7 gRPC

Preserve loopback-only `--grpc-bind`. Gate 2C.5 adds **no** external gRPC mTLS.

---

## 5. Endpoint protection design (summary)

See `GATE_2C_5_ENDPOINT_INVENTORY.md` for the full table.

Gate 2C.5 **owns authentication enforcement** for the five ROUTE-01 OpenAPI operations:
`PUT .../register`, `POST .../heartbeat`, `GET .../workloads`, `GET .../workloads/watch`,
and `PUT .../workloads/{namespace}/{workloadName}/status`.

Gate 2C.5 **does not** mount or implement `POST .../credentials/renew` (Gate 2C.6) or full node registration/heartbeat controllers (2D).
`POST .../credentials/revoke` and `GET .../nodes/{name}` inherit OpenAPI `bearerAuth` (OIDC), not worker mTLS.

Shared listener classification:
1. Public probes: `/healthz`, `/readyz`, `/metrics`, `/api/v1alpha1/meta`
2. OIDC admin/user: resources, leadership, enrollment admin, node get, credential revoke (OIDC)
3. Bootstrap/poll: enrollment submit/poll tokens (existing 2C.3/2C.4; still Bearer)
4. Worker mTLS: only operations that set `mtlsClientCert` in OpenAPI
5. Internal: loopback gRPC only

---

## 6. Revocation integration boundary (Gate 2C.5 ↔ 2C.6)

```text
Gate 2C.5                         Gate 2C.6
-----------                       -----------
trait RevocationLookup            EtcdRevocationCache
  status(serial)->                - initial list sync before Ready
    NotRevoked | Revoked |        - watch + compaction relist
    Unavailable                   - staleness timeout
                                  - admin revoke writer
ClientCertAuthenticator
  Unavailable => DENY
```

**Fail-closed contract (non-negotiable):** missing cache, not-ready sync, etcd disconnect beyond threshold, or lookup error ⇒ authentication **Denied** (`503` preferred when infrastructure unavailable; `401` when cert is known-revoked). Never “allow if unsure.”

Until 2C.6 ships, production control-plane **must not** advertise worker mTLS readiness unless a safe `RevocationLookup` is configured (e.g. fail-closed stub that returns `Unavailable`, or a temporary “deny-all worker traffic” gate). Preferred for 2C.5 acceptance tests: in-memory lookup populated from etcd `revocations/` keys via explicit get (no watch yet) **or** stub that returns `NotRevoked` only in controlled test harness with documented limitation.

**PROPOSAL-2C5-REV-01 — APPROVED:** Gate 2C.5 implements `RevocationLookup` via authoritative etcd point-get (`/rustora/v1/security.rustora.io/revocations/cluster/<serial_hex>`). No permissive cache. Unavailable/timeout/ambiguous ⇒ deny. Production watch cache (`EtcdRevocationCache`) remains Gate 2C.6.

---

## 7. Architecture diagrams

### A. Worker mTLS authentication sequence

```mermaid
sequenceDiagram
  participant W as Worker
  participant TLS as rustls Listener
  participant S as server.rs
  participant MW as Worker Middleware
  participant A as ClientCertAuthenticator
  participant R as RevocationLookup
  participant E as etcd IssuedCert/Enrollment
  participant H as Handler

  W->>TLS: ClientHello + Certificate
  TLS->>TLS: WebPki verify chain / reject bad cert
  TLS->>S: TlsStream
  S->>S: Extensions <- PeerClientCertificate?
  W->>MW: HTTPS request /nodes/{name}/...
  MW->>MW: Require PeerClientCertificate
  MW->>A: authenticate(peer)
  A->>A: verify_node_certificate_der (Gate 2C.2)
  A->>R: status(serial)
  alt Revoked or Unavailable
    R-->>A: Deny
    A-->>MW: 401/503 + audit Denied
  else NotRevoked
    A->>E: lookup serial + enrollment state
    E-->>A: identity binding
    A-->>MW: AuthenticatedNodeSession
    MW->>MW: assert path name == cert node_name
    MW->>H: authorized
  end
```

### B. Certificate validation & identity resolution

```mermaid
flowchart TD
  P[Peer leaf DER] --> V[verify_node_certificate_der]
  V -->|fail| D1[401 Unauthenticated + audit]
  V -->|ok VerifiedNodeCertificate| R[RevocationLookup]
  R -->|Revoked/Unavailable| D1
  R -->|NotRevoked| L[Load IssuedCertificateRecord by serial]
  L -->|missing| D1
  L -->|name/uid mismatch| D2[403/401 + audit]
  L -->|ok| EN[Load EnrollmentRecord]
  EN -->|Rejected/Revoked/IssuedPendingAudit| D1
  EN -->|Issued| PR[NodeIdentity::to_principal]
  PR --> OK[AuthenticatedNodeSession]
```

### C. Worker endpoint authorization

```mermaid
flowchart TD
  S[AuthenticatedNodeSession] --> SC{path name == identity.node_name?}
  SC -->|no| X[403 PermissionDenied]
  SC -->|yes| RBAC{Authorizer allow worker rule?}
  RBAC -->|deny| X
  RBAC -->|allow| H[Handler]
  H --> AUD[Audit Allowed]
```

### D. Trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted
    WH[Worker Host]
    AT[Identity Headers]
  end
  subgraph TLSBoundary[TLS Trust Boundary]
    RV[WebPkiClientVerifier]
  end
  subgraph ControlPlane[Control Plane Trusted]
    EXT[PeerClientCertificate Extension]
    CCA[ClientCertAuthenticator]
    ETCD[(etcd)]
    AUD[(AuditSink)]
  end
  WH --> RV
  HDR -.->|ignored for authn| CCA
  RV --> EXT --> CCA --> ETCD
  CCA --> AUD
```

### E. Revocation boundary 2C.5 / 2C.6

```mermaid
flowchart LR
  subgraph G25[Gate 2C.5]
    CCA[ClientCertAuthenticator]
    RL[RevocationLookup trait]
    GET[Optional Etcd point-get adapter]
  end
  subgraph G26[Gate 2C.6]
    CACHE[EtcdRevocationCache watch]
    REN[Renew API]
    REV[Revoke API]
  end
  CCA --> RL
  RL --> GET
  CACHE -.implements.-> RL
  REV --> CACHE
  REN --> CCA
```

---

## 8. Findings classification

| ID | Severity | Description | Evidence | Impact | Proposed resolution | ADR change? | Safe to implement after approval? |
| :--- | :---: | :--- | :--- | :--- | :--- | :---: | :---: |
| **F-2C5-01** | **CRITICAL** | No peer-cert extraction into Axum extensions | `server.rs` | Worker identity cannot be established without trusting headers | Implement extraction per §4.3 | No | Yes |
| **F-2C5-02** | **CRITICAL** | Shared TLS config cannot do OptionalVerified | `tls.rs` | Cannot colocate OIDC + mTLS on one listener as designed | **APPROVED TLS-01** — implement WP1 | ADR-025 | Yes after WP1 auth |
| **F-2C5-03** | **HIGH** | REST auth helper is Bearer-only | `rest.rs` `enforce_authn_authz` | Worker routes unenforceable | Add worker mTLS enforce helper (WP4) | No | Yes after WP auth |
| **F-2C5-04** | **HIGH** | No revocation seam; 2C.6 not started | repo search | Risk of auth without revoke check | **APPROVED REV-01** point-get trait (WP3) | ADR-025 | Yes with 2C.6 watch deferred |
| **F-2C5-05** | **HIGH** | Scope conflict: plan vs mission on renew/revoke | implementation plan | Implementation thrash | **RESOLVED WP0** DOC-2C5-01 / SCOPE-01 | ADR-025 | Yes |
| **F-2C5-06** | **MEDIUM** | OpenAPI `mtlsClientCert` routes unimplemented in Axum | `build_router` vs `platform.openapi.yaml` | Acceptance needs live routes | Auth middleware + approved thin/test wiring; business logic deferred | No | Yes |
| **F-2C5-07** | **MEDIUM** | `IssuedPendingAudit` must not authenticate workers | Gate 2C.4 state machine | Un-audited certs must not gain access | Deny auth for that state | No | Yes |
| **F-2C5-08** | **LOW** | Matrix rows still say “pending 2C.4” for mTLS Axum | acceptance matrix | Process confusion | Retarget on 2C.5 impl | No | Yes |
| **F-2C5-09** | **INFO** | Existing `verify_node_certificate_der` is sufficient profile engine | `node_identity.rs` | Avoid duplicate crypto | Reuse only | No | Yes |
| **F-2C5-10** | **INFO** | OpenAPI has no `/nodes/{name}/status` or `/resources` worker paths; revoke inherits Bearer | `platform.openapi.yaml` | Prevents inventing endpoints | Follow YAML literally | No | Yes |
| **F-2C5-11** | **LOW** | `mtlsClientCert` description says Cluster CA | OpenAPI components | Contract honesty | Align wording to Node Issuing Intermediate | No | Yes |

No finding requires a new numbered ADR if OptionalVerified and revocation trait are treated as fulfilling already-accepted `ADR-023` text. If OptionalVerified is rejected, design becomes **BLOCKED** (cannot meet shared-listener architecture).

---

## 9. Approved decisions (WP0 lock)

| Proposal | Status | ADR |
| :--- | :--- | :--- |
| **PROPOSAL-2C5-TLS-01** | **APPROVED** — OptionalVerified shared HTTPS listener | `ADR-025` §3.1 |
| **PROPOSAL-2C5-DIR-01** | **APPROVED** — `IssuedCertificateRecord` + enrollment eligibility directory | `ADR-025` §3.2 |
| **PROPOSAL-2C5-REV-01** | **APPROVED** — etcd point-get `RevocationLookup`; fail closed | `ADR-025` §3.3 |
| **PROPOSAL-2C5-SCOPE-01** | **APPROVED** — renew/revoke/cache → Gate 2C.6 | `ADR-025` §3.4 |
| **PROPOSAL-2C5-ROUTE-01** | **APPROVED** — five auth-gated OpenAPI worker stubs | `ADR-025` §3.5 |

No critical trust-boundary questions remain unresolved for design. Coding requires per-WP authorization starting at WP1.

---

## 10. Recommended implementation sequence (after WP1+ authorization)

1. **WP1** — `ClientCertMode::OptionalVerified` + control-plane TLS wiring.
2. **WP2** — `PeerClientCertificate` extraction in `server.rs`.
3. **WP3** — `ClientCertAuthenticator` + directory + point-get revocation.
4. **WP4** — Worker middleware + RBAC self-scope.
5. **WP5** — Mount five OpenAPI stubs (auth before stub).
6. **WP6** — Security audit integration.
7. **WP7** — Windows/Linux real etcd + rustls acceptance; **do not start Gate 2C.6** until separately authorized.

---

## 11. Security invariants (frozen)

1. Worker identity comes only from a verified TLS peer certificate.
2. HTTP headers never establish node identity.
3. Request-body fields never establish node identity.
4. Query parameters never establish node identity.
5. A worker cannot impersonate another worker.
6. A worker cannot inherit administrator privileges.
7. Certificate directory lookup must be unambiguous.
8. Missing or unavailable revocation status fails closed.
9. Authentication failures must not expose secrets.
10. Audit records must not contain private keys or bootstrap/poll token secrets.
11. Existing gRPC loopback-only restriction remains.
12. Renewal and revocation lifecycle implementation remain in Gate 2C.6.
13. Gate 2D owns worker registration, heartbeat and workload business logic.
14. Authentication-gated stubs cannot bypass authentication or authorization.

---

## 12. Final design verdict

**`GATE_2C.5_DESIGN_APPROVED_WITH_LIMITATIONS`**

All five architecture proposals are **user-approved** and recorded in `ADR-025`. Remaining limitations (not design blockers):

- Revocation **watch/compaction** is Gate 2C.6; Gate 2C.5 uses fail-closed etcd point-get.
- Register/heartbeat/workload **business logic** remains Gate 2D; Gate 2C.5 ships auth-gated stubs only.
- Application implementation (WP1+) requires **explicit work-package authorization** after WP0.

**WP0 does not authorize WP1 source changes.** Wait for explicit WP1 authorization before coding.
