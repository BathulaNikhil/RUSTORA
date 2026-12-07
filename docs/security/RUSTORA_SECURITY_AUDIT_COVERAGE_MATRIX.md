# RUSTORA — Security Audit Coverage Matrix

- **Gate / WP:** Gate 2C.5 WP6
- **Date:** 2026-12-07
- **Authority:** `ADR-016`, `ADR-020`, `ADR-023`, `ADR-025`
- **Companion:** `docs/phase-2/GATE_2C_5_WP6_SECURITY_AUDIT_INTEGRATION_REPORT.md`

## Guarantee legend

| Label | Meaning |
| :--- | :--- |
| **Emitted** | `AuditEvent` constructed and passed to `AuditSink::record` |
| **Accepted (tracing)** | `TracingAuditSink` returned `Ok` (subscriber pipeline) |
| **Persisted** | Written to durable storage — **not implemented** |
| **Durably committed** | Survives process crash with commit acknowledgment — **not implemented** |
| **Recoverable** | Reloadable after control-plane restart from audit store — **not implemented** |
| **Integrity-verifiable** | Hash-chain / signature verification — **not implemented** |

Production control-plane sink today: **`TracingAuditSink` only** (`apps/rustora-control-plane`).  
`EventEngine` is **not** an audit backend. etcd holds orchestration state, not audit logs.

---

## A. TLS and connection security

| Event | Covered? | Emitter | Notes |
| :--- | :---: | :--- | :--- |
| Client cert accepted at HTTP layer (peer extension present) | Partial | WP2 transport → WP3 authn | No TLS-layer audit; authn Allowed after directory checks |
| Client cert rejected at handshake | No HTTP audit | rustls | Handshake fails before Axum; **not observable** as `AuditEvent` without separate TLS hook |
| Missing cert on worker route | Yes | `worker_authz` / `mtls_authn` | `401` + Denied audit |
| Invalid leaf / foreign CA at TLS | Handshake fail | rustls | No Axum audit (documented limitation) |
| TLS config load failure | Process fail | CP startup | Not an `AuditEvent` |

---

## B. Worker authentication (`mtls_authn`)

| Event | Outcome | Fail-closed on sink error |
| :--- | :--- | :---: |
| Auth success | Allowed `worker_mtls_authenticated` | Yes |
| Missing peer | Denied | Yes |
| Invalid identity / profile | Denied | Yes |
| Unknown serial | Denied | Yes |
| Directory / enrollment mismatch | Denied | Yes |
| Ineligible enrollment (`IssuedPendingAudit`, etc.) | Denied | Yes |
| Revoked | Denied | Yes |
| Revocation unavailable | Denied / Failed path | Yes |
| Audit sink failure | Auth denied | Yes |

Source component: `mtls_authn`. Actor from trusted session or unauthenticated principal (not fabricated worker).

---

## C. Worker authorization (`worker_authz`)

| Event | Outcome | Fail-closed |
| :--- | :--- | :---: |
| Authz allow (self-scope) | Allowed | Yes |
| Missing authenticator / peer | Denied | Yes |
| Wrong principal kind / escalation | Denied | Yes |
| Cross-node / scope mismatch | Denied | Yes |
| Spoof headers | Ignored; scope from session | Yes |

Source component: `worker_authz`. Resource: `platform.rustora.io/workersessions`.

---

## D. Worker API routes (five OpenAPI stubs)

| Route | Authn/Authz audit | Route response audit |
| :--- | :--- | :--- |
| `PUT …/register` | Middleware | Failed `worker_route_response:unimplemented op=register http=501` |
| `POST …/heartbeat` | Middleware | `… op=heartbeat …` |
| `GET …/workloads` | Middleware | `… op=list_workloads …` |
| `GET …/workloads/watch` | Middleware | `… op=watch_workloads …` |
| `PUT …/workloads/…/status` | Middleware | `… op=update_workload_status …` |

Source component: `worker_routes`. Resource: `platform.rustora.io/workerroutes`.  
Unauthorized requests never reach route audit (no false 501 success audit).  
Route audit sink failure → request fails closed (no 501 without audit).

---

## E. Enrollment and certificate administration

| Operation | Emitter | Fail-closed |
| :--- | :--- | :---: |
| Bootstrap create / revoke / consume | `enrollment_store` | Yes |
| Enrollment create / approve / reject / poll | `enrollment_store` | Yes |
| Certificate issuance | `audited_node_ca` (+ enrollment) | Yes |
| `IssuedPendingAudit` recovery | `enrollment_store` | Yes |
| Serial collision / invalid transitions | `enrollment_store` | Yes |

Revocation **HTTP handlers** / watch cache: Gate 2C.6 (point-get deny audited in WP3).

---

## F. OIDC and RBAC

| Operation | Emitter | Fail-closed |
| :--- | :--- | :---: |
| Authn success / failure | `rest_oidc` / gRPC helpers | **Best-effort** (log on sink error) |
| Authz allow / deny | `rest_oidc` / gRPC | **Best-effort** |
| Admin enrollment routes | REST + `enrollment_store` | Enrollment layer fail-closed |

Raw JWTs / Bearer values never placed in `AuditEvent` fields (credentials parsed then discarded; reasons sanitized).

---

## G. Redaction

Central: `sanitize_audit_text` / `AuditEvent::prepare_for_record` — control-char strip, length bounds, PEM/key, Bearer, JWT-like, `rbt_`/`poll_` prefixes, password/api_key labels. Plus `Redacted<T>` for secret-bearing types.

---

## H. Persistence / retrieval

| Capability | Status |
| :--- | :--- |
| Durable audit backend | **Absent** — requires future ADR |
| Audit retrieval API | **Absent** (recover-issuance is enrollment ops, not audit query) |
| Worker access to audit storage | **Denied by design** (no worker grants) |
