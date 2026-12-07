# RUSTORA — Gate 2C.5 WP6 Security Audit Integration Report

- **Gate / WP:** Gate 2C.5 — WP6 Complete Security Audit Integration
- **Date:** 2026-12-07
- **Authority:** `WP0_ACCEPTED`, `WP1`–`WP5` `*_ACCEPTED_WITH_LIMITATIONS`, `ADR-016`, `ADR-020`, `ADR-023`, `ADR-025`
- **WP6 verdict:** **`WP6_ACCEPTED_WITH_LIMITATIONS`**
- **Coverage matrix:** `docs/security/RUSTORA_SECURITY_AUDIT_COVERAGE_MATRIX.md`

---

## 1. Existing audit architecture

| Piece | Role |
| :--- | :--- |
| `AuditEvent` / `AuditSink` | Canonical schema + delivery trait (`rustora-security::audit`) |
| `TracingAuditSink` | Production sink → `tracing` target `rustora_audit` |
| `CompositeAuditSink` | Fail-closed fan-out for future durable adapters |
| Emitters | REST OIDC, gRPC, `EnrollmentService`, `AuditedNodeCa`, `ClientCertAuthenticator`, `worker_authz`, `worker_routes` |
| `EventEngine` | **Domain events only** — not audit storage |
| etcd | Orchestration / enrollment / cert directory — **not** audit log |
| PostgreSQL | No audit adapter |

Control-plane binary wires `TracingAuditSink` only (`ADR-020` Phase 1).

---

## 2. Audit event model (WP6 consolidation)

Fields (schema version **1**):

| Field | Semantics |
| :--- | :--- |
| `schemaVersion` | Explicit consumer contract (`AUDIT_EVENT_SCHEMA_VERSION = 1`) |
| `auditId` | Unique `Uuid::new_v4()` |
| `timestamp` | `jiff::Timestamp` (UTC) |
| `stage` | `RequestReceived` / `ResponseComplete` |
| `requestId` | Correlation id (sanitized; non-empty after prepare) |
| `principal` | Trusted server-side actor (or anonymous/unauthenticated) |
| `action` / `resource` | Authz vocabulary |
| `outcome` | `Allowed` / `Denied` / `Failed` |
| `reason` | Bounded sanitized free text |
| `sourceComponent` | Emitter label (`mtls_authn`, `worker_authz`, `worker_routes`, `enrollment_store`, `audited_node_ca`, `rest_oidc`) |

`AuditEvent::prepare_for_record` + `sanitize_audit_text` run before sink delivery.

---

## 3. Coverage matrix

See `docs/security/RUSTORA_SECURITY_AUDIT_COVERAGE_MATRIX.md` (TLS limitations, worker authn/authz/routes, enrollment, OIDC/RBAC, redaction, persistence gaps).

---

## 4–8. Integration by domain

### Authentication

- Worker: WP3 `ClientCertAuthenticator` fail-closed audits (`source_component=mtls_authn`).
- OIDC: `enforce_authn_authz` / gRPC emit Denied/Allowed with `rest_oidc` (best-effort sink).

### Authorization

- Worker: WP4 middleware fail-closed (`worker_authz`).
- RBAC: existing REST/gRPC decisions unchanged; audited via OIDC helper.

### Worker routes

- Five OpenAPI stubs emit **route-level** `Failed` + `worker_route_response:unimplemented … http=501` after authz (`worker_routes`).
- Fail closed if route audit cannot be recorded (no 501 without audit).
- Unauth/cross-node never produce route unimplemented audits.

### Enrollment / certificates

- Gate 2C.3/2C.4 `emit_audit` tagged `enrollment_store`; CA issuance `audited_node_ca`.
- Fail-closed + `IssuedPendingAudit` recovery preserved.

### OIDC / RBAC

- Semantics preserved; `source_component` added; raw tokens not audited.

---

## 9. Redaction and data minimization

Central `sanitize_audit_text`:

- Control characters / CRLF → space; length caps.
- PEM/key markers → `[REDACTED_PEM_OR_KEY]`.
- `Bearer …`, JWT-like triples, `rbt_` / `poll_` prefixes, `password=` / `api_key=` values.
- `Redacted<T>` retained for secret-bearing domain types.
- Tests cover PEM, JWT, Bearer, bootstrap/poll, password, api_key, CRLF, oversized fields.

---

## 10. Correlation strategy

- HTTP `x-request-id` (generated or propagated) → `AuditEvent.request_id`.
- Same id links WP3 authn + WP4 authz + WP6 route audits for one request.
- Untrusted identity headers never used for correlation or actor.
- TLS handshake failures **before** HTTP have **no** request_id audit (documented).

---

## 11. Failure semantics

| Path | On `AuditSink::record` error |
| :--- | :--- |
| Enrollment / consume / approve | Fail closed (rollback / pending-audit as before) |
| `AuditedNodeCa` | Fail closed |
| Worker mTLS authn / authz | Fail closed |
| Worker route 501 audit | Fail closed (no unimplemented response without audit) |
| OIDC REST `record_rest_audit` | **Best-effort** — log error, continue (Phase 1 ADR-020) |
| gRPC resource helper | Best-effort (`let _ =`) |
| `CompositeAuditSink` | Fail closed on first child error |

No unbounded audit queue. No fire-and-forget mandatory writes.

---

## 12. Persistence and durability guarantees (honest)

| Guarantee | Status |
| :--- | :--- |
| Event emitted | Yes |
| Accepted by in-memory/tracing component | Yes (`TracingAuditSink` `Ok`) |
| Persisted to durable store | **No** |
| Durably committed | **No** |
| Recoverable after restart | **No** (except enrollment *state* in etcd, which is not the audit log) |
| Integrity verifiable | **No** |

**Do not** label the system tamper-proof or production-grade durable audit.

---

## 13. Integrity protections

Immutability / hash-chain / signing of audit records: **not implemented** (would need ADR + KMS).  
`audit_id` uniqueness: UUID v4. Duplicate delivery: not applicable without durable store.

---

## 14. Retention and retrieval limitations

- No approved audit query/list API.
- `recover-issuance` is enrollment operational recovery, not audit retrieval.
- Workers have no audit read/admin permissions.
- Log retention is an operations concern outside the control-plane process.

---

## 15. Security findings and fixes

| Finding | Severity | Remediation |
| :--- | :--- | :--- |
| No schema version / source component | Medium | Added `schemaVersion`, `sourceComponent` |
| Free-form reason could carry secrets / CRLF | High | Central sanitize + tests |
| Authorized worker 501 without route audit | Medium | WP6 route-level fail-closed audit |
| Claiming EventEngine durability | High (honesty) | Explicitly documented as non-audit |
| Durable audit absent | High (architecture gap) | Documented; **no unapproved backend invented** |
| TLS handshake not audited | Medium (observability) | Documented limitation |

No Critical/High **bypass** (silent mandatory drop on fail-closed paths) or secret leakage found in WP6 tests.

---

## 16. Exact changed files

| File | Change |
| :--- | :--- |
| `crates/rustora-security/src/audit.rs` | Schema v1, sanitize, prepare, failure docs, tests |
| `crates/rustora-security/src/lib.rs` | Exports |
| `crates/rustora-security/src/mtls_authn.rs` | `source_component` |
| `crates/rustora-security/src/node_identity.rs` | `source_component` on CA audit |
| `crates/rustora-api/src/worker_routes.rs` | Route-level unimplemented audit (fail-closed) |
| `crates/rustora-api/src/worker_authz.rs` | `source_component` |
| `crates/rustora-api/src/enrollment_store.rs` | `source_component` |
| `crates/rustora-api/src/rest.rs` | `oidc_audit_event` + best-effort docs |
| `tests/tests/gate2c5_wp6_security_audit.rs` | **New** schema/redaction tests |
| `tests/tests/gate2c5_wp5_worker_route_mounts.rs` | Assert route audits on 501 |
| `docs/security/RUSTORA_SECURITY_AUDIT_COVERAGE_MATRIX.md` | **New** |
| `docs/phase-2/GATE_2C_5_WP6_SECURITY_AUDIT_INTEGRATION_REPORT.md` | This report |
| `docs/phase-2/GATE_2C_5_IMPLEMENTATION_PLAN.md` | WP6 status |
| `docs/phase-2/GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | T-AUD evidence |
| `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` | WP6 notes |

---

## 17. Test commands and evidence

**Platform:** Windows (`win32 10.0.26300`)  
**Toolchain:** `rustc`/`cargo` **1.100.1** `+stable-x86_64-pc-windows-gnu`  
**etcd:** **3.5.17** (`rustora-etcd-g2c4` @ `http://127.0.0.1:2379`, healthy)  
**Docker:** 29.10.1  
**Locked:** `--locked`

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| clippy security/api/core/state `-D warnings` | 0 | PASS |
| `cargo deny check` | 1 | Pre-existing `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650` |
| `cargo test --workspace --locked` | 0 | **137 passed**; **0 failed**; **32 ignored** |
| `cargo test -p rustora-security --lib` | 0 | **53 passed** |
| `cargo test -p rustora-api --lib` | 0 | **13 passed** |
| `--test gate2c5_wp6_security_audit` | 0 | **4 passed** |
| WP3/WP4/WP5 `--include-ignored` | 0 | **16 passed** |
| Gate 2C.3/2C.4 enrollment `--include-ignored` | 0 | **15 passed** |

---

## 18. Windows / Linux status

| Platform | Status |
| :--- | :--- |
| Windows (gnu) | **Verified** |
| Ubuntu / WSL | **Not verified** — no `rustc`/`cargo` in WSL |

---

## 19. Unresolved architecture decisions

1. **Durable audit backend** (file / SIEM / append-only store) — `ADR-020` anticipates fan-out via `CompositeAuditSink`; storage authority, schema keys, retention, and integrity **not approved**. **Proposal required before implementation.**
2. **TLS handshake audit hook** — optional separate integration; not inventable as Axum HTTP audits.
3. **Fail-closed OIDC REST audit** — elevating Phase 1 best-effort to fail-closed needs explicit product ADR (availability vs audit completeness).
4. **Audit retrieval API** — not authorized; do not invent.
5. **Cryptographic audit signing / hash-chain** — blocked without threat model + KMS ADR.

---

## 20. WP7 acceptance prerequisites

1. Linux + real etcd re-run of WP1–WP6 evidence packages.
2. Decision on durable audit ADR (or explicit acceptance of tracing-only limitation for Gate 2C.5).
3. Control-plane binary wiring of `EnrollmentService` + `ClientCertAuthenticator` (WP5 limitation).
4. Formal Gate 2C.5 acceptance matrix closure — **not** Gate 2C.6 / 2D.

**Do not mark WP7, Gate 2C.6, or Gate 2D complete.**

---

## Final WP6 verdict

**`WP6_ACCEPTED_WITH_LIMITATIONS`**

Security audit integration consolidates schema versioning, source components, centralized redaction, worker route response audits, and an explicit coverage matrix with honest durability statements. Fail-closed paths for enrollment/CA/worker authn/authz/route audits are preserved and evidenced. Limitations: no durable audit storage, no TLS handshake audits, OIDC REST best-effort sink, no Linux re-run, pre-existing deny advisories.
