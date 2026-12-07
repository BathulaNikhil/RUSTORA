# RUSTORA — Gate 2C.5 WP4 Worker Authorization Report

- **Gate / WP:** Gate 2C.5 — WP4 Worker Authorization and Node Self-Scoping Middleware
- **Date:** 2026-12-07
- **Authority:** `WP0_ACCEPTED`, `WP1`–`WP3` `*_ACCEPTED_WITH_LIMITATIONS`, `ADR-025`
- **WP4 verdict:** **`WP4_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Architecture and ADRs inspected

| Artifact | Notes |
| :--- | :--- |
| `ADR-025`, ADR-020/023 Amendment A | Worker mTLS + self-scope; ROUTE-01 stubs owned by WP5 |
| `GATE_2C_5_AUTHORIZATION_MATRIX.md` | Worker allow-list; path/body assertions; deny admin inheritance |
| `GATE_2C_5_ARCHITECTURE_REVIEW.md` | `enforce_worker_mtls_authz` parallel to Bearer `enforce_authn_authz` |
| `GATE_2C_5_ENDPOINT_INVENTORY.md` | Five `mtlsClientCert` operations (authz only in WP4) |
| WP1–WP3 reports | OptionalVerified, `PeerClientCertificate`, `ClientCertAuthenticator` |
| `rest.rs` OIDC helper | Unchanged; worker path is separate and opt-in |

---

## 2. Existing principal model reused

- `PrincipalKind::WorkerNode` via `NodeIdentity::to_principal()` (`system:nodes` group only).
- `AuthenticatedNodeSession` (WP3) is the sole trusted worker identity after middleware.
- No OIDC claim mapping on worker routes; Bearer is not used for worker authentication.
- Workers are never mapped to `HumanOidc` / cluster-admin principals.

---

## 3. Worker authorization model

Deny-by-default explicit allow-list (`WorkerSelfOperation`):

| Operation | Method / path class | Action |
| :--- | :--- | :--- |
| Register | `PUT .../nodes/{name}/register` | Update |
| Heartbeat | `POST .../nodes/{name}/heartbeat` | Create |
| ListWorkloads | `GET .../nodes/{name}/workloads` | List |
| WatchWorkloads | `GET .../nodes/{name}/workloads/watch` | Watch |
| UpdateWorkloadStatus | `PUT .../nodes/{name}/workloads/.../status` | Update |

No grants for enrollment admin, bootstrap tokens, certificate admin revoke/issue, RBAC admin, `/resources`, leadership, or cross-node APIs.

---

## 4. Node UID self-scoping

- Canonical ownership identity: **`node_uid`** (`NodeIdentity::assert_matches_node_uid`).
- Path `{name}` must match authenticated `node_name` (routing attribute).
- Optional query/body assertions (`nodeUid` / `nodeName`) are validated only — never authoritative; mismatch → `403`.
- `WorkerOwnedScope` is derived only from `AuthenticatedNodeSession`.
- Missing resource ownership UID metadata → deny (`assert_resource_owned_by_session`).
- **WP5 / Gate 2D** must persist node-UID ownership on resources; WP4 does not invent schema fields.

---

## 5. Middleware and extractor design

| Piece | Location |
| :--- | :--- |
| Scope helpers / allow-list | `rustora-security/src/worker_authz.rs` |
| `enforce_worker_mtls_authz` | `rustora-api/src/worker_authz.rs` |
| `worker_mtls_authz_middleware` | Opt-in Axum middleware |
| `worker_protected_router` | Helper for WP5 nests |
| `WorkerSession` extractor | Requires extension session |

Flow:

1. Remove any injected `AuthenticatedNodeSession` (anti-forgery).
2. Authenticate via WP3 `ClientCertAuthenticator` from `PeerClientCertificate`.
3. Require `WorkerNode` + reject admin-style group escalation.
4. Enforce path/query self-scope.
5. Audit allow/deny (fail closed).
6. Insert trusted session for handlers.

**Not** applied globally to `build_router` — OIDC admin routes unchanged.

---

## 6. Resource ownership semantics

Until Gate 2D resources carry `node_uid` ownership:

- Path/name self-scope is enforced for worker nests.
- `assert_resource_owned_by_session(session, Some(uid))` is the helper WP5/2D must call when ownership metadata exists.
- Missing ownership metadata fails closed (no cluster-wide fallback).

---

## 7. Administrator privilege separation

- Worker middleware never calls OIDC `Authenticator`.
- `reject_worker_privilege_escalation` rejects forbidden groups (`admin`, `cluster-admin`, `system:masters`).
- Admin enrollment/resources/leadership continue to use Bearer `enforce_authn_authz` only.
- Matrix rule preserved: OIDC admin on worker mTLS paths is deny-by-default (worker nest requires mTLS session).

---

## 8. Identity spoofing protections

Ignored for authority: `X-Node-ID`, `X-Client-Cert`, `X-Forwarded-Client-Cert`, `Forwarded`.

Query `nodeUid`/`nodeName` treated as assertions only. Forged extension sessions cleared before authn. Tested in Axum HTTP suite.

---

## 9. Audit behavior

Authz decisions emit `AuditEvent` with reason codes:

- `worker_authz_allowed:<op> node_uid=...`
- `worker_authz_denied:authenticator_not_configured|missing_path_node_scope|scope_mismatch`

Uses trusted session principal. No PEMs, tokens, or private keys. Audit sink failure fails closed.

**Remaining WP6:** full route-level audit correlation for mounted OpenAPI worker endpoints; request/response scrubbing sweep.

---

## 10. Security findings and remediation

| Finding | Severity | Status |
| :--- | :--- | :--- |
| Bearer-only REST helper cannot authorize workers | High (pre-WP4) | Remediated via parallel worker middleware |
| Cross-node path access | High | Denied (403) |
| Forged session extension | High | Cleared + re-authenticated |
| Header/query spoof | High | Ignored / assertion-only |
| Admin group on worker principal | High | Rejected |

No open Critical/High authorization bypasses in WP4 scope.

---

## 11. Exact files changed

| File | Change |
| :--- | :--- |
| `crates/rustora-security/src/worker_authz.rs` | **New** self-scope helpers + unit tests |
| `crates/rustora-security/src/lib.rs` | Export worker authz |
| `crates/rustora-security/src/node_identity.rs` | `assert_matches_node_uid` |
| `crates/rustora-security/src/mtls_authn.rs` | Harness `for_tests` / `set_principal_for_tests` |
| `crates/rustora-api/src/worker_authz.rs` | **New** middleware, enforce helper, extractor |
| `crates/rustora-api/src/rest.rs` | `ApiState.client_cert_authenticator` |
| `crates/rustora-api/src/lib.rs` | Module + exports |
| `tests/tests/gate2c5_wp4_worker_authorization.rs` | **New** Axum HTTP suite |
| `docs/phase-2/GATE_2C_5_WP4_WORKER_AUTHORIZATION_REPORT.md` | This report |
| `docs/phase-2/GATE_2C_5_IMPLEMENTATION_PLAN.md` | WP4 status |
| `docs/phase-2/GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | WP4 evidence |
| `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` | WP4 status notes |

---

## 12. Test commands and results

**Platform:** Windows (`win32 10.0.26300`)  
**Toolchain:** `rustc`/`cargo` **1.100.1** via `+stable-x86_64-pc-windows-gnu`  
**etcd:** **3.5.17** (WP3 regression)  
**Locked:** `--locked`

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `clippy -p rustora-security -p rustora-api -p rustora-core -p rustora-state --all-targets --locked -- -D warnings` | 0 | PASS |
| `cargo deny check` | 1 | advisories FAILED (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650` pre-existing) |
| `cargo test -p rustora-security --lib --locked` | 0 | **48 passed** (includes 5 `worker_authz`) |
| `cargo test -p rustora-api --lib --locked` | 0 | **13 passed** |
| `cargo test … --test gate2c5_wp4_worker_authorization --locked` | 0 | **7 passed** |
| `cargo test … --test gate2c5_wp2_peer_certificate --locked` | 0 | **8 passed** |
| `cargo test … --test gate2c5_wp3_client_cert_authenticator -- --include-ignored` | 0 | **4 passed** |
| `cargo test … --test control_plane_api_security_events --locked` | 0 | **4 passed**; **4 ignored** |
| `cargo test --workspace --locked` | 0 | **128 passed**; **0 failed**; **27 ignored** |

### WP4 HTTP coverage

| Test | Maps to | Result |
| :--- | :--- | :---: |
| `wp4_valid_worker_authorizes_own_scope` | A | PASS |
| `wp4_missing_peer_unauthenticated` | B | PASS |
| `wp4_cross_node_path_denied` | C | PASS |
| `wp4_concurrent_workers_isolate_sessions` | C/G | PASS |
| `wp4_spoof_headers_and_query_uid_cannot_change_scope` | D | PASS |
| `wp4_helper_denies_admin_privilege_and_cross_ownership` | E | PASS |
| `wp4_forged_session_extension_cleared_by_middleware` | B/F | PASS |
| Unit `worker_authz::*` | B/C/E/F | PASS |

---

## 13. Windows / Linux status

| Platform | Status |
| :--- | :--- |
| Windows (gnu) | **Verified** |
| Ubuntu / WSL | **Not verified** — no `rustc`/`cargo` in WSL |

---

## 14. Known limitations

1. Linux WP4 re-run blocked (WSL Rust tooling absent).
2. Pre-existing `cargo deny` advisories (not introduced by WP4).
3. OpenAPI worker routes **not mounted** (WP5).
4. Resource UID ownership fields for Gate 2D objects not added (documented helper only).
5. Full WP6 route audit program deferred.
6. `AuthenticatedNodeSession::for_tests` is harness-only (`#[doc(hidden)]`), not serde-constructible.

---

## 15. WP5 integration requirements

WP5 must:

1. Mount the five OpenAPI `mtlsClientCert` routes under `worker_protected_router` / middleware.
2. Use `WorkerSession` extractor; never trust path/body identity as authority.
3. Call `authorize_session_for_operation` / ownership helpers when handling stubs.
4. Return authn/authz failures before any Gate 2D “not implemented” stub body.
5. Keep admin Bearer routes on the existing OIDC path.
6. Not start Gate 2C.6 renew/revoke business handlers.

**Do not mark WP5 accepted.**

---

## Final WP4 verdict

**`WP4_ACCEPTED_WITH_LIMITATIONS`**

Real Axum middleware composition, WP3 session propagation, cross-node denial, spoof isolation, forged-session clearing, and OIDC/TLS regressions are evidenced on Windows. Limitations: no Linux re-run; no WP5 mounts; pre-existing deny advisories.
