# RUSTORA — Gate 2C.5 Implementation Plan

- **Gate:** Gate 2C.5 — Worker mTLS Authentication and Node Authorization
- **Date:** 2026-12-07
- **Status:** **Gate 2C.5 = `GATE_2C_5_ACCEPTED_WITH_LIMITATIONS`** (WP7: `GATE_2C_5_WP7_FINAL_ACCEPTANCE_REPORT.md` / `GATE_2C_5_FINAL_ACCEPTANCE_MATRIX.md`); **WP0 ACCEPTED**; **WP1–WP7 = `*_ACCEPTED_WITH_LIMITATIONS`**
- **Design verdict:** `GATE_2C.5_DESIGN_APPROVED_WITH_LIMITATIONS`
- **Traces to:** `ADR-020`, `ADR-022`, `ADR-023`, `ADR-025`, WP0–WP7 reports, `docs/security/RUSTORA_SECURITY_AUDIT_COVERAGE_MATRIX.md`
- **Companions:** Architecture review, threat model, authorization matrix, endpoint inventory, test acceptance matrix, scope/dependency register

---

## 1. Scope lock (APPROVED — WP0)

### In scope (Gate 2C.5)
1. `ClientCertMode::OptionalVerified` on the shared HTTPS listener (`PROPOSAL-2C5-TLS-01`).
2. Verified peer certificate extraction into Axum `Extensions` (`PeerClientCertificate`).
3. `ClientCertAuthenticator` reusing `verify_node_certificate_der`.
4. Certificate → node resolution via `IssuedCertificateRecord` + enrollment eligibility (`PROPOSAL-2C5-DIR-01`).
5. `RevocationLookup` trait + authoritative etcd **point-get** adapter; fail closed (`PROPOSAL-2C5-REV-01`).
6. Worker authz middleware + strict self-scoping; workers cannot inherit admin privileges.
7. Auth-gated mounts for the five OpenAPI `mtlsClientCert` operations (`PROPOSAL-2C5-ROUTE-01`).
8. Security audit events for worker authn/authz (no secrets in audit payloads).
9. Acceptance tests per `GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md`.

### Out of scope
| Item | Owner |
| :--- | :--- |
| Certificate renew / rotate HTTP handlers | Gate 2C.6 |
| Admin revoke lifecycle + `EtcdRevocationCache` watch/compaction | Gate 2C.6 |
| Worker-agent local key/CSR/rotation client | Gate 2C.6 |
| Full node register/heartbeat/workload controllers | Gate 2D |
| External gRPC mTLS | Phase 3 |

DOC-2C5-01 resolved in WP0 by updating `GATE_2C_IMPLEMENTATION_PLAN.md` and `ADR-025`.

---

## 2. Frozen work packages

| WP | Title | Authorization |
| :--- | :--- | :--- |
| **WP0** | Architecture decision lock (docs/ADRs only) | **ACCEPTED** |
| **WP1** | OptionalVerified TLS configuration | **`WP1_ACCEPTED_WITH_LIMITATIONS`** |
| **WP2** | Verified peer-certificate extraction & trusted extension propagation | **`WP2_ACCEPTED_WITH_LIMITATIONS`** |
| **WP3** | `ClientCertAuthenticator` + etcd certificate directory lookup + point-get revocation | **`WP3_ACCEPTED_WITH_LIMITATIONS`** |
| **WP4** | Worker authorization middleware & strict self-scoping | **`WP4_ACCEPTED_WITH_LIMITATIONS`** |
| **WP5** | Authentication-gated OpenAPI worker route mounts (five stubs) | **`WP5_ACCEPTED_WITH_LIMITATIONS`** |
| **WP6** | Security audit integration | **`WP6_ACCEPTED_WITH_LIMITATIONS`** |
| **WP7** | Windows/Linux verification & formal Gate 2C.5 acceptance | **`WP7_ACCEPTED_WITH_LIMITATIONS`** → **`GATE_2C_5_ACCEPTED_WITH_LIMITATIONS`** |

Gate 2C.6 remains separate and **not authorized**.

### WP0 checklist
- [x] Approve PROPOSAL-2C5-TLS-01, DIR-01, REV-01, SCOPE-01, ROUTE-01
- [x] Record decisions in `ADR-025` + ADR-023 Amendment A
- [x] Update six Gate 2C.5 design docs
- [x] Update `GATE_2C_IMPLEMENTATION_PLAN.md` ownership rows
- [x] Retarget acceptance-matrix ownership notes for mTLS Axum items
- [x] Publish `GATE_2C_5_SCOPE_AND_DEPENDENCY_REGISTER.md`
- [x] Publish `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`

### WP1 checklist
- [x] `ClientCertMode::{Required, OptionalVerified}` + `TlsConfig.client_cert_mode`
- [x] `WebPkiClientVerifier::allow_unauthenticated()` for OptionalVerified
- [x] Control-plane shared HTTPS uses OptionalVerified when client CA configured
- [x] Preserve Required default when `client_ca_path` set and mode unset
- [x] Real rustls handshake tests (missing / valid / foreign CA / expiry / not-yet-valid / wrong EKU / invalid signature)
- [x] Document WP2 `peer_certificates()` extraction point
- [x] Publish `GATE_2C_5_WP1_TLS_IMPLEMENTATION_REPORT.md`
- [ ] Linux WP1 re-run (blocked: WSL lacks Rust toolchain) — tracked limitation

### WP2 checklist
- [x] `PeerClientCertificate` in `rustora-security` (no serde; safe Debug)
- [x] Extract `peer_certificates()` after handshake in `serve_http`
- [x] Inject trusted Axum extensions per request; clear-before-insert
- [x] Real TLS→HTTP tests A–G (+ shutdown); header/connection isolation
- [x] Publish `GATE_2C_5_WP2_PEER_CERTIFICATE_IMPLEMENTATION_REPORT.md`
- [ ] Linux WP2 re-run (WSL lacks Rust toolchain)

### WP3 checklist
- [x] `ClientCertAuthenticator` consuming trusted `PeerClientCertificate` only
- [x] Reuse `verify_node_certificate_der` (no permissive alternate parser)
- [x] Directory via existing `IssuedCertificateRecord` + enrollment etcd keys
- [x] `RevocationLookup` point-get fail-closed (`NotRevoked` / `Revoked` / unavailable)
- [x] Enrollment eligibility = `Issued` only (`IssuedPendingAudit` denied)
- [x] `AuthenticatedNodeSession` + sanitized errors + authn audit fail-closed
- [x] Real etcd + real rustls integration tests (`gate2c5_wp3_client_cert_authenticator`)
- [x] Publish `GATE_2C_5_WP3_CLIENT_CERT_AUTHENTICATOR_REPORT.md`
- [ ] Linux WP3 re-run (WSL lacks Rust toolchain)

### WP4 checklist
- [x] Opt-in worker mTLS middleware + `WorkerSession` extractor
- [x] UID-canonical self-scope + path/query assertion checks
- [x] Deny-by-default `WorkerSelfOperation` allow-list
- [x] Privilege-escalation / forged-session protections
- [x] Authz audit fail-closed (WP6 route sweep remaining)
- [x] Real Axum HTTP cross-node + spoof tests
- [x] Publish `GATE_2C_5_WP4_WORKER_AUTHORIZATION_REPORT.md`
- [ ] Linux WP4 re-run (WSL lacks Rust toolchain)

### WP5 checklist
- [x] Mount exactly five OpenAPI `mtlsClientCert` routes under `worker_protected_router`
- [x] WP3 `ClientCertAuthenticator` + WP4 self-scope before handlers
- [x] Explicit HTTP 501 Unimplemented after authz (Gate 2D deferred)
- [x] Unauth/unauthz never reach 501; cross-node denied
- [x] OIDC/admin routes unwapped (opt-in merge only)
- [x] Real rustls + real etcd WP5 suite (`gate2c5_wp5_worker_route_mounts`)
- [x] Rerun WP2–WP4 + Gate 2C.3/2C.4 etcd ignored suites where prerequisites met
- [x] Publish `GATE_2C_5_WP5_WORKER_API_ROUTE_MOUNTS_REPORT.md`
- [ ] Linux WP5 re-run (blocked: WSL lacks Rust toolchain) — tracked limitation
- [ ] Control-plane binary `ClientCertAuthenticator` wiring (fail-closed today; WP7 / CP composition)

### WP6 checklist
- [x] Inventory existing audit architecture and coverage gaps
- [x] Consolidate `AuditEvent` schema (`schemaVersion`, `sourceComponent`, sanitize/prepare)
- [x] Central redaction + unit tests (PEM/JWT/Bearer/bootstrap/poll/password/CRLF)
- [x] Worker route-level unimplemented audits (fail-closed) for five mounts
- [x] Tag emitters (`mtls_authn`, `worker_authz`, `enrollment_store`, `audited_node_ca`, `rest_oidc`)
- [x] Document durability honestly (tracing ≠ durable commit)
- [x] Publish coverage matrix + WP6 report
- [x] Regression: WP3–WP5 + Gate 2C.3/2C.4 enrollment suites
- [ ] Linux WP6 re-run (WSL lacks Rust toolchain)
- [ ] Durable audit backend ADR (unresolved — do not invent)

### WP7 checklist
- [x] Wire `EnrollmentService` + `ClientCertAuthenticator` into control-plane binary (`security_wiring`)
- [x] Fail-closed startup when OptionalVerified client CA lacks Node Issuing CA files
- [x] Real etcd + rustls composition test (`gate2c5_wp7_control_plane_wiring`)
- [x] Remediate `serde_json` RUSTSEC-2026-0649/0650 → 1.0.157; `cargo deny` green
- [x] Re-run WP3–WP6 + Gate 2C.3/2C.4 + OIDC regressions on Windows
- [x] Document tracing-only audit acceptance statement
- [x] Publish final acceptance report + matrix
- [ ] Linux Ubuntu re-run (WSL no rustc; no local pinned rust image — open limitation)
- [x] **STOP** — do not start Gate 2C.6 / Gate 2D

---

## 3. Crate / ownership map (implementation WPs)

| Change | Primary owner role | Crate |
| :--- | :--- | :--- |
| TLS mode | Security + Control Plane | `rustora-security` (`tls.rs`) |
| Peer extraction | Control Plane | `rustora-api` (`server.rs`) |
| `ClientCertAuthenticator`, `RevocationLookup` | Security Engineer | `rustora-security` (proposed `mtls_authn.rs`) |
| Directory / revocation point-get wiring | Control Plane + Security | `rustora-api` (`enrollment_store` key helpers) + security trait |
| Worker middleware / stubs | Control Plane Engineer | `rustora-api` |
| RBAC worker rules | Security Engineer | `rustora-security` |
| Tests / etcd harness | QA + Security | `tests/` |
| Docs / matrix | Principal Architect + Security | `docs/phase-2/` |

**Dependency isolation:** `rustora-node-agent` / `apps/rustora-agent` must not gain `rustora-state` / etcd / PostgreSQL edges (`ADR-022`). No circular deps among `rustora-security`, `rustora-api`, `rustora-state`.

---

## 4. Typed contracts (normative for WP1+)

```text
PeerClientCertificate { leaf_der: Vec<u8>, intermediates: Vec<Vec<u8>> }

AuthenticatedNodeSession {
  principal: Principal,           // PrincipalKind::WorkerNode
  identity: NodeIdentity,
  serial_hex: String,
  public_key_sha256_hex: String,
  not_before_unix / not_after_unix: i64,
}

trait RevocationLookup {
  async fn status(&self, serial_hex: &str) -> Result<RevocationStatus, RevocationLookupError>;
}
enum RevocationStatus { NotRevoked, Revoked { /* non-secret metadata */ } }
enum RevocationLookupError { Unavailable }
```

Errors map to HTTP via existing API error types (`Unauthenticated`, `PermissionDenied`, `Unavailable`).

### rustls / Axum integration contract (TLS-01)
1. `build_server_tls_config` (or control-plane wrapper) builds `WebPkiClientVerifier` with Node Issuing Intermediate trust anchors and `allow_unauthenticated()`.
2. Bad presented certs → handshake failure (never reach Axum).
3. `server.rs` after accept: read `peer_certificates()`; if present, insert `PeerClientCertificate` into each request’s extensions.
4. Worker middleware reads **only** that extension; ignores identity headers/body/query for authentication.

### Directory lookup (DIR-01)
1. `issuedcertificates/cluster/<serial_hex>` → `IssuedCertificateRecord`
2. Cross-check name/uid vs verified cert
3. `enrollments/cluster/<enrollment_id>` → eligible iff `Issued`
4. `revocations/cluster/<serial_hex>` via `RevocationLookup` point-get

---

## 5. Performance & reliability constraints

| Topic | Expectation |
| :--- | :--- |
| Concurrent workers | Existing 4096 connection cap; race-safe authenticator |
| Cert validation | rustls once per handshake; profile check per request OK initially |
| Identity / revocation lookup | etcd gets; no Allow-cache without future ADR |
| etcd unavailable | Fail closed `503` |
| Restart | Stateless vs etcd; no remembered Allow |
| Handshake timeout | Keep 10s |
| Revocation vs perf | Correctness wins |

---

## 6. Definition of done (future Gate 2C.5 acceptance — not WP0)

1. WP1–WP7 complete with Critical/High threats evidenced by real rustls + real etcd tests.
2. No header/body/query identity establishment.
3. Worker cannot obtain admin privileges.
4. Docs/matrix consistent with `ADR-025`.
5. Gate 2C.6 not started by Gate 2C.5 completion alone.

---

## 7. Stop condition for WP0

WP0 ends after documentation/ADR lock. **Do not begin WP1** until explicitly authorized.
