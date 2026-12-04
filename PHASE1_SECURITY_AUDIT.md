# RUSTORA — Phase 1 Security Audit

- **Audit Date:** 2026-12-04
- **Auditor Role:** Independent Principal Rust Architect & Security Reviewer
- **Scope:** Authentication (`authn.rs`), RBAC Authorization (`rbac.rs`, `authz.rs`), Audit Logging (`audit.rs`), Secret Redaction (`secret.rs`), TLS/mTLS (`tls.rs`, `server.rs`), REST & gRPC Enforcement (`rest.rs`, `grpc.rs`, `apps/rustora-control-plane/src/main.rs`), and Dependency Supply Chain (`deny.toml`, `Cargo.lock`).

---

## 1. Critical Security Checks Matrix

| Critical Security Check | Pre-Audit Result | Post-Fix Result | Evidence |
| :--- | :--- | :--- | :--- |
| Authorization enforced on every protected REST and gRPC route | **FAIL** (`ControlPlaneMetaGrpcService::get_leadership_status` bypassed authn/authz) | **PASS** | `crates/rustora-api/src/rest.rs`, `crates/rustora-api/src/grpc.rs`; verified by `grpc_get_leadership_status_enforces_authn_rbac_and_audit` & `rest_crud_security_rbac_audit_events_and_metrics_end_to_end`. |
| Unconfigured security cannot accidentally allow requests | **PASS** (REST) / **FAIL** (gRPC leadership & `--grpc-bind` startup) | **PASS** | `ApiState` defaults `authenticator: None` & `DenyAllAuthorizer`; `ControlPlaneMetaGrpcService` defaults `authenticator: None` & `DenyAllAuthorizer`; `--grpc-bind` without `--oidc-issuer` rejected at startup. |
| RBAC namespace isolation & privilege-escalation resistance | **FAIL** (`RoleBinding` fell through to same-named `ClusterRole`) | **PASS** | `RoleRefKind` discriminator enforced in `crates/rustora-security/src/rbac.rs`; verified by `role_binding_never_escalates_to_same_named_cluster_role` & `enforces_namespace_isolation_and_verb_boundaries`. |
| OIDC JWT / JWKS cryptographic & transport security | **FAIL** (`http://` `jwks_uri`, missing JWK `use`/`alg` checks, empty JWKS wipe) | **PASS** | `https://` enforced on `jwks_uri`, `PublicKeyUse::Signature` & `KeyAlgorithm` verified, empty JWKS rejected in `crates/rustora-security/src/authn.rs`. |
| Credentials, tokens, and secrets never appear in logs | **PASS** | **PASS** | `Redacted<String>` wraps bearer tokens (`[REDACTED]` in `Debug`/`Display`/`Serialize`); `AuditEvent` never stores tokens/bodies; `TraceLayer::new_for_http()` omits `Authorization` headers; verified by `redacted_never_leaks_via_debug_display_or_json`. |
| Optional gRPC listener not exposed without appropriate security | **FAIL** (permitted `0.0.0.0` plaintext & no OIDC) | **PASS** | Hard startup & `--validate-config` guards in `apps/rustora-control-plane/src/main.rs` restrict `--grpc-bind` to loopback (`127.0.0.1`/`::1`) and require `--oidc-issuer` until Phase 3 gRPC TLS/mTLS. |
| Dependency security & licensing | **PASS** | **PASS** | Live `cargo deny check`: `advisories ok, bans ok, licenses ok, sources ok` (exit 0). |

---

## 2. Detailed Security Findings

### [CRITICAL] SEC-001 (AUD-002): RBAC Privilege Escalation via `RoleBinding` -> `ClusterRole` Silent Fallthrough
- **Location:** `crates/rustora-security/src/rbac.rs` (`RoleBinding`, `RbacAuthorizer::authorize`)
- **Vulnerability:** Previously, `RoleBinding` held only `role_name: String` with no role-kind discriminator. `RbacAuthorizer::authorize` first checked namespaced `guard.roles.get(&(ns, role_name))` and, if no rule matched, **silently fell through** to `guard.cluster_roles.get(&role_name)`. If a cluster defined `ClusterRole/admin` (`*/*`) and namespace `team-a` defined a restricted `Role/admin` (read-only), any subject bound via `RoleBinding` to `"admin"` in `team-a` silently inherited `ClusterRole/admin` wildcard permissions (e.g., `Delete` on `secrets`) within `team-a`.
- **Remediation (Applied & Verified):**
  - Added `pub enum RoleRefKind { Role, ClusterRole }` (`#[serde(rename_all = "snake_case")]`, `#[derive(Default)]` defaulting to `Role`) and `#[serde(default)] pub role_kind: RoleRefKind` on `RoleBinding`.
  - Updated `RbacAuthorizer::authorize` to match strictly on `binding.role_kind` with zero cross-kind fallthrough.
  - Added regression test `rbac::tests::role_binding_never_escalates_to_same_named_cluster_role` — **PASSED**.

### [HIGH] SEC-002 (AUD-003): Unauthenticated gRPC `GetLeadershipStatus` & Unprotected Plaintext gRPC Exposure
- **Location:** `crates/rustora-api/src/grpc.rs` (`ControlPlaneMetaGrpcService::get_leadership_status`), `apps/rustora-control-plane/src/main.rs` (`--grpc-bind`)
- **Vulnerability:**
  1. `ControlPlaneMetaGrpcService::get_leadership_status` had no authentication, RBAC, or audit checks, exposing internal lease IDs, fencing revisions, and leader instance IDs without credentials (inconsistent with REST `GET /api/v1alpha1/leadership`).
  2. `--grpc-bind` accepted arbitrary non-loopback addresses (e.g., `0.0.0.0:9090`) over plaintext HTTP/2 without TLS AND allowed starting gRPC when `--oidc-issuer` was unset.
- **Remediation (Applied & Verified):**
  - Added `authenticator`, `authorizer`, and `audit_sink` to `ControlPlaneMetaGrpcService` (failing closed with `UNAUTHENTICATED` when unconfigured) and enforced OIDC + RBAC (`coordination.rustora.io` / `leaders` / `Action::Get`) + Audit on `get_leadership_status`.
  - Added startup and `--validate-config` guards in `apps/rustora-control-plane/src/main.rs` rejecting non-loopback `--grpc-bind` addresses (until Phase 3 gRPC TLS/mTLS is wired) and rejecting `--grpc-bind` whenever `--oidc-issuer` is omitted.
  - Verified by `grpc_get_leadership_status_enforces_authn_rbac_and_audit` (PASSED) and live CLI binary tests (`--grpc-bind 0.0.0.0:9090` -> exit 1; `--grpc-bind 127.0.0.1:9090` without OIDC -> exit 1; loopback + OIDC -> exit 0).

### [HIGH] SEC-003 (AUD-006): Plaintext `http://` OIDC `jwks_uri`, Missing JWK `use`/`alg` Cross-Checks, and Empty JWKS DoS
- **Location:** `crates/rustora-security/src/authn.rs` (`OidcConfig::validate`, `OidcJwtAuthenticator::refresh_jwks`, `verify_jwt`)
- **Vulnerability:**
  1. `OidcConfig::validate()` did not require `https://` on `jwks_uri`, allowing an operator misconfiguration or MITM attacker on the network path to inject attacker-controlled signing keys.
  2. `verify_jwt()` did not reject JWKs marked `use: "enc"` (`PublicKeyUse::Encryption`) and did not verify `jwk.common.key_algorithm` matched `header.alg` when declared.
  3. `refresh_jwks()` replaced the active JWKS even if the remote endpoint returned an empty keyset (`keys: []`), turning a transient IdP serialization glitch into a total authentication outage.
- **Remediation (Applied & Verified):**
  - Enforced `trimmed.starts_with("https://")` on `oidc.jwks_uri`.
  - Rejected non-`Signature` `public_key_use` and mismatched `jwk.common.key_algorithm` vs `header.alg` (`jwk_algorithm_matches`).
  - Rejected empty keysets in `refresh_jwks()`, preserving the last known-good JWKS.
  - Verified by `authn::tests::rejects_plaintext_http_jwks_uri` and `authn::tests::rejects_encryption_use_and_algorithm_mismatched_jwk` — **PASSED**.

### [HIGH] SEC-004 (AUD-008): Permissive CORS (`CorsLayer::permissive()`) & Pre-Auth Validation Order
- **Location:** `crates/rustora-api/src/rest.rs` (`build_router`, `create_resource_impl`, `update_resource_impl`), `crates/rustora-api/src/grpc.rs` (`update_resource`)
- **Vulnerability:**
  1. `CorsLayer::permissive()` emitted wildcard cross-origin permissions on a privileged control-plane API.
  2. `create_resource_impl`, `update_resource_impl`, and gRPC `update_resource` ran payload validation BEFORE `enforce_authn_authz` / `enforce_grpc_security`, enabling unauthenticated callers to probe schema validation rules without triggering `401` or denied audit records.
- **Remediation (Applied & Verified):**
  - Removed `CorsLayer::permissive()` so cross-origin requests are denied by default.
  - Moved authentication/authorization/audit checks ahead of payload validation across REST `POST`/`PUT` and gRPC `UpdateResource`.
  - Verified by `unauthenticated_malformed_write_returns_401_before_validation` and CORS absence check in `active_sse_watch_stream_shuts_down_cleanly_without_hanging` — **PASSED**.

### [MEDIUM] SEC-005 (AUD-009): Unbounded / Unvalidated Raw Payload Bytes in gRPC Resource Writes
- **Location:** `crates/rustora-api/src/grpc.rs` (`create_resource`, `update_resource`)
- **Risk:** Unlike REST (which enforced 2 MiB `RequestBodyLimitLayer` and JSON object structure), gRPC accepted arbitrary byte slices in `payload_json`.
- **Remediation (Applied & Verified):** Added `validate_grpc_json_payload` enforcing non-empty payload, <= 2 MiB size cap, valid UTF-8 JSON, and top-level JSON object syntax.

### [MEDIUM] SEC-006 (AUD-010): Ignored Audit Sink Errors
- **Location:** `crates/rustora-api/src/rest.rs`, `crates/rustora-api/src/grpc.rs`
- **Risk:** `let _ = audit_sink.record(...)` silently swallowed audit emission errors.
- **Remediation (Applied):** Added `record_rest_audit` and `record_audit_checked` logging `tracing::error!` with `audit_id` and `request_id` on sink failure.
- **Phase 3 Follow-Up:** Add optional strict fail-closed compliance mode that rejects mutating requests if a durable external audit sink fails.

### [MEDIUM] SEC-007 (AUD-011): Unauthenticated Operational Endpoints on Primary Listener
- **Location:** `crates/rustora-api/src/rest.rs` (`/healthz`, `/readyz`, `/metrics`, `/api/v1alpha1/meta`)
- **Assessment:** Intentionally unauthenticated for probe/scraper compatibility, and `/metrics` contains only low-cardinality operational counters/histograms with zero secrets or PII. However, sharing the primary listener means external exposure of the API port would also expose Prometheus metrics and readiness topology.
- **Phase 3 Follow-Up:** Serve `/metrics` and health probes on a separate internal-only bind address or enforce ingress/network-policy isolation in deployment manifests.

### [MEDIUM] SEC-008 (AUD-013): Non-Loopback Plaintext HTTP Binding
- **Location:** `apps/rustora-control-plane/src/main.rs`
- **Remediation (Applied):** Emits explicit `tracing::warn!` at startup when `--http-bind` is non-loopback and `--tls-enabled` is false.
- **Phase 3 Follow-Up:** Require an explicit `--allow-insecure-http` opt-in for non-loopback plaintext bindings.

### [LOW] SEC-009 (AUD-014, AUD-015, AUD-016): Deferred Phase 3 PKI & IAM Automation
- Periodic background JWKS refresh task (currently loaded on startup; `refresh_jwks` is implemented and tested).
- Background certificate hot-reload (`FileCertificateProvider` + `inspect_pem_leaf_certificate` exist; `SIGHUP`/watcher reload loop is Phase 3).
- Tonic gRPC TLS/mTLS server listener (currently mitigated by loopback-only guard).
- Durable append-only file/SIEM `AuditSink` backend.

---

## 3. Route-by-Route Authorization Audit

### REST (`crates/rustora-api/src/rest.rs`)

| Route | Methods | Authn | Authz (RBAC) | Audit | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `/healthz` | `GET` | Public | Public | No | Liveness probe only |
| `/readyz` | `GET` | Public | Public | No | Readiness probe (`etcd` health) |
| `/metrics` | `GET` | Public | Public | No | Bounded-cardinality Prometheus metrics (`SEC-007`) |
| `/api/v1alpha1/meta` | `GET` | Public | Public | No | Static version & `unverified-foundation` metadata |
| `/api/v1alpha1/leadership` | `GET` | **OIDC** | `coordination.rustora.io/leaders` `Get` | **Yes** | Fail-closed when unconfigured |
| `/api/v1alpha1/namespaces/{ns}/resources/{res}` | `POST`, `GET` | **OIDC** | `Create` / `List` (ns-scoped) | **Yes** | Authn runs before body validation |
| `/api/v1alpha1/namespaces/{ns}/resources/{res}/{name}` | `GET`, `PUT`, `DELETE` | **OIDC** | `Get` / `Update` / `Delete` (ns-scoped) | **Yes** | Authn runs before body validation |
| `/api/v1alpha1/namespaces/{ns}/watch/{res}` | `GET` (SSE) | **OIDC** | `Watch` (ns-scoped) | **Yes** | Terminates cleanly on shutdown |
| `/api/v1alpha1/resources/{res}` | `POST`, `GET` | **OIDC** | `Create` / `List` (cluster-scoped) | **Yes** | Authn runs before body validation |
| `/api/v1alpha1/resources/{res}/{name}` | `GET`, `PUT`, `DELETE` | **OIDC** | `Get` / `Update` / `Delete` (cluster-scoped) | **Yes** | Authn runs before body validation |
| `/api/v1alpha1/watch/{res}` | `GET` (SSE) | **OIDC** | `Watch` (cluster-scoped) | **Yes** | Terminates cleanly on shutdown |

### gRPC (`crates/rustora-api/src/grpc.rs`)

| Service & RPC | Authn | Authz (RBAC) | Audit | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `ControlPlaneMetaService/GetPlatformInfo` | Public | Public | No | Matches REST `/api/v1alpha1/meta` |
| `ControlPlaneMetaService/CheckHealth` | Public | Public | No | Matches REST `/readyz` |
| `ControlPlaneMetaService/GetLeadershipStatus` | **OIDC** | `coordination.rustora.io/leaders` `Get` | **Yes** | Fixed in **SEC-002**; fail-closed |
| `ControlPlaneResourceService/CreateResource` | **OIDC** | `Create` | **Yes** | Validates 2 MiB JSON object |
| `ControlPlaneResourceService/GetResource` | **OIDC** | `Get` | **Yes** | Namespace-isolated |
| `ControlPlaneResourceService/ListResources` | **OIDC** | `List` | **Yes** | Namespace-isolated |
| `ControlPlaneResourceService/UpdateResource` | **OIDC** | `Update` | **Yes** | Authn before validation + CAS |
| `ControlPlaneResourceService/DeleteResource` | **OIDC** | `Delete` | **Yes** | Optional CAS |

---

## 4. Supply Chain & Memory Safety Posture

- `#![forbid(unsafe_code)]` enforced at workspace level (`Cargo.toml`).
- `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"` enforced by Clippy across all production crates.
- `cargo deny check` passed with zero advisories, zero banned crates, zero license violations, and zero untrusted sources (`advisories ok, bans ok, licenses ok, sources ok`).
- Zero credentials or tokens logged (`Redacted<String>` verified by unit test; grep across `tracing::` macros confirmed no `authorization`, `token`, `secret`, or `payload` logging).
