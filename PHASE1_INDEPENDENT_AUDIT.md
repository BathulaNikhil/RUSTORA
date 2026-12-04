# RUSTORA — Phase 1 Independent Code Audit

- **Audit Date:** 2026-12-04
- **Auditor Role:** Independent Principal Rust Architect & Production Reliability Reviewer
- **Scope:** Full line-by-line review of the actual Phase 1 implementation across `crates/rustora-core`, `crates/rustora-observability`, `crates/rustora-security`, `crates/rustora-events`, `crates/rustora-state`, `crates/rustora-api`, `apps/rustora-control-plane`, `api/openapi/v1alpha1/platform.openapi.yaml`, `api/proto/rustora/v1alpha1/control_plane.proto`, `tests/`, and `deny.toml`.
- **Companion Reports:**
  - `PHASE1_SECURITY_AUDIT.md` — Deep security review (OIDC/JWKS, RBAC, TLS/mTLS, gRPC/REST authn/authz, CORS, audit, secret hygiene, supply chain).
  - `PHASE1_RELIABILITY_AUDIT.md` — Deep reliability review (etcd CAS/Txn/Watch compaction, leader election fencing & split-brain prevention, event engine durability & shutdown, SSE/HTTP/gRPC graceful shutdown, concurrency & memory bounds).
  - `PHASE2_READINESS_REPORT.md` — Consolidated gate verification, unresolved risks, and final Phase 2 readiness verdict (`READY_WITH_LIMITATIONS`).

---

## 1. Executive Summary

An independent review of the Phase 1 codebase — rather than relying on the Phase 1 completion report — uncovered **11 confirmed CRITICAL/HIGH defects** (2 `CRITICAL`, 9 `HIGH`), **5 MEDIUM findings**, **4 LOW findings**, and **3 INFORMATIONAL observations**.

**All 11 confirmed CRITICAL and HIGH findings, plus the OpenAPI/REST contract drift (MEDIUM), were fixed in code during this audit and verified against real `etcd v3.5.17`, strict `clippy`, `cargo deny`, and CLI negative-path checks without altering any approved ADR.**

### Finding Severity Summary

| Severity | Identified | Fixed & Verified During Audit | Remaining Open |
| :--- | :---: | :---: | :---: |
| **CRITICAL** | 2 | 2 | **0** |
| **HIGH** | 9 | 9 | **0** |
| **MEDIUM** | 5 | 2 | 3 (Phase 3 / architectural scope) |
| **LOW** | 4 | 0 | 4 (Phase 3 operational hardening) |
| **INFORMATIONAL** | 3 | 0 | 3 (tracked governance / deps) |

---

## 2. Master Finding Register

| ID | Severity | Area | Summary | Status | Evidence / Regression Test |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AUD-001** | **CRITICAL** | Leader Election (`crates/rustora-state/src/election.rs`) | `maintain_leadership` blocked on `keep_alive()` and `ka_stream.message()` without a local monotonic lease deadline, creating a split-brain window during silent TCP partitions to `etcd`. | **FIXED** | Added conservative local `lease_deadline` (`conservative_lease_duration`), `sleep_until(lease_deadline)` select branch, `timeout_at(lease_deadline, ...)` around keep-alive RPCs, and `LeaderElectionHandle::require_leader()`. Verified via `multi_instance_leader_election_failover_and_split_brain_prevention`. |
| **AUD-002** | **CRITICAL** | RBAC (`crates/rustora-security/src/rbac.rs`) | `RoleBinding` lacked a `role_kind` discriminator and silently fell through from a namespaced `Role` to a `ClusterRole` sharing the same name, enabling namespace-to-cluster privilege escalation on name collisions. | **FIXED** | Added `RoleRefKind { Role, ClusterRole }` (`#[serde(default)]` = `Role`) on `RoleBinding` and removed cross-kind fallthrough. Verified via `rbac::tests::role_binding_never_escalates_to_same_named_cluster_role`. |
| **AUD-003** | **HIGH** | gRPC Security (`crates/rustora-api/src/grpc.rs`, `apps/rustora-control-plane/src/main.rs`) | `ControlPlaneMetaGrpcService::get_leadership_status` had zero authn/RBAC/audit, and `--grpc-bind` permitted non-loopback plaintext binding and starting without `--oidc-issuer`. | **FIXED** | Enforced OIDC + RBAC (`coordination.rustora.io/leaders` `Get`) + Audit on `get_leadership_status` (failing closed with `UNAUTHENTICATED`). Added startup & `--validate-config` guards rejecting non-loopback `--grpc-bind` and `--grpc-bind` without `--oidc-issuer`. Verified via `grpc_get_leadership_status_enforces_authn_rbac_and_audit` and CLI negative checks. |
| **AUD-004** | **HIGH** | Graceful Shutdown (`crates/rustora-api/src/server.rs`, `crates/rustora-api/src/rest.rs`, `apps/rustora-control-plane/src/main.rs`) | Plain HTTP `axum::serve(...).with_graceful_shutdown(...)` hung indefinitely while any SSE `/watch/` client stayed open, blocking `EventEngine::shutdown()` and leader lease revocation on `SIGTERM`/`Ctrl+C`. | **FIXED** | Added `ApiState::with_shutdown(watch::Receiver<bool>)` terminating all open SSE watch streams immediately on shutdown signal AND added bounded 10s drain timeout to plain-HTTP `serve_http`. Verified via `active_sse_watch_stream_shuts_down_cleanly_without_hanging` (<2s drain while SSE client remains open). |
| **AUD-005** | **HIGH** | Event Engine (`crates/rustora-events/src/engine.rs`) | `publish()` returned `Ok(())` and incremented `events_published_total` even after `shutdown()` drained consumers or when a consumer channel closed, silently losing events. | **FIXED** | Added `shutting_down: AtomicBool`; `publish()` rejects post-shutdown events with `ErrorCode::Unavailable` before incrementing metrics; unexpectedly closed channels route to `DeadLetterSink`, increment `dead_letter`, and return `Err`. Verified via `engine::tests::publish_fails_explicitly_after_shutdown_never_silently_drops`. |
| **AUD-006** | **HIGH** | OIDC / JWKS (`crates/rustora-security/src/authn.rs`) | `OidcConfig::validate()` allowed plaintext `http://` `jwks_uri` (MITM key injection); `verify_jwt()` did not check JWK `public_key_use` (`enc` vs `sig`) or `key_algorithm` vs `header.alg`; `refresh_jwks()` allowed empty keysets to overwrite valid keys. | **FIXED** | Enforced `https://` on `jwks_uri`, rejected non-signature `PublicKeyUse` and mismatched `KeyAlgorithm`, and rejected empty JWKS payloads in `refresh_jwks()`. Verified via `rejects_plaintext_http_jwks_uri` and `rejects_encryption_use_and_algorithm_mismatched_jwk`. |
| **AUD-007** | **HIGH** | etcd Watch & Retries (`crates/rustora-state/src/etcd.rs`) | `EtcdStateStore::watch()` leaked spawned Tokio tasks and server-side etcd watches when `WatchStream` was dropped while idle; compaction errors lacked structured `compact_revision` detail and real compaction tests; unconditioned `delete` and `transact` blindly retried non-idempotent mutations. | **FIXED** | Added `tx.closed()` branch in `tokio::select!` canceling etcd watch immediately; added `.with_detail("compact_revision", ...)`; added single-attempt `execute_once` for unconditioned `delete`/`transact`. Verified via `real_etcd_watch_compaction_triggers_relist_recovery_and_dropped_watch_cancels` on real `etcd v3.5.17`. |
| **AUD-008** | **HIGH** | REST API Security (`crates/rustora-api/src/rest.rs`) | `CorsLayer::permissive()` allowed arbitrary cross-origin browser requests; `create_resource_impl` and `update_resource_impl` validated request payloads before `enforce_authn_authz`, allowing unauthenticated schema probing without audit events. | **FIXED** | Removed `CorsLayer::permissive()` (deny cross-origin by default); moved `enforce_authn_authz` before payload validation in REST `create`/`update` and gRPC `update_resource`. Verified via `unauthenticated_malformed_write_returns_401_before_validation` and CORS header assertion. |
| **AUD-021** | **HIGH** | Container Shutdown (`apps/rustora-control-plane/src/main.rs`) | Control-plane binary only listened for `SIGINT` (`ctrl_c`), not Unix `SIGTERM`, causing immediate termination in Linux containers/Kubernetes pods without draining HTTP/SSE/gRPC, flushing events, or revoking leader leases. | **FIXED** | Added cross-platform `await_shutdown_signal()` handling both `ctrl_c` and `#[cfg(unix)] SignalKind::terminate()` (`SIGTERM`). |
| **AUD-022** | **HIGH** | Leader Election Timing (`crates/rustora-state/src/election.rs`) | Initial local `lease_deadline` was anchored after `lease_grant` + election `txn`, allowing high etcd RTT to overshoot the actual server-side lease expiry. | **FIXED** | Anchored `lease_granted_at` BEFORE `lease_grant`, used server-returned `resp.ttl()`, and aborted leadership declaration if `Instant::now() >= initial_deadline` before publishing `is_leader = true`. Verified against real `etcd v3.5.17`. |
| **AUD-023** | **HIGH** | TLS DoS Resilience (`crates/rustora-api/src/server.rs`) | TLS `acceptor.accept(tcp_stream)` had no handshake timeout (slowloris DoS) and no bound on concurrent TLS connections. | **FIXED** | Added `TLS_HANDSHAKE_TIMEOUT` (10s) around `acceptor.accept(...)` and `Semaphore` cap (`MAX_CONCURRENT_TLS_CONNECTIONS = 4096`) in `serve_http`. |
| **AUD-009** | **MEDIUM** | API Contract Parity (`api/openapi/v1alpha1/platform.openapi.yaml`, `crates/rustora-api/src/grpc.rs`) | OpenAPI lacked cluster-scoped routes (`/api/v1alpha1/resources/{resource}`, `/{name}`, `/watch/{resource}`) and optional `status` on `ResourceEnvelopeInput`; gRPC `create_resource`/`update_resource` did not validate UTF-8 JSON object syntax or max payload size. | **FIXED** | Added all cluster-scoped routes and `status` property to `platform.openapi.yaml`; added 2 MiB size limit and JSON object validation (`validate_grpc_json_payload`) in `grpc.rs`. |
| **AUD-010** | **MEDIUM** | Audit Error Handling (`crates/rustora-api/src/rest.rs`, `crates/rustora-api/src/grpc.rs`) | `let _ = audit_sink.record(...)` silently ignored audit sink errors. | **FIXED (partial — logging)** | Added `record_rest_audit` and `record_audit_checked` emitting `tracing::error!` with `audit_id` and `request_id` on failure. Strict fail-closed audit sink mode (rejecting writes if external audit sink is unreachable) remains a Phase 3 compliance feature. |
| **AUD-011** | **MEDIUM** | Operational Endpoint Isolation (`crates/rustora-api/src/rest.rs`) | `/metrics`, `/healthz`, `/readyz`, and `/api/v1alpha1/meta` are served unauthenticated on the same listener as control-plane APIs. | **OPEN (Phase 3)** | Acceptable for internal VPC / loopback Phase 2 development; requires separate internal admin listener or network-policy isolation before external multi-tenant exposure. |
| **AUD-012** | **MEDIUM** | Event Engine Crash Durability (`ADR-021`, `crates/rustora-events/src/engine.rs`) | `EventEngine` is explicitly in-process; events in memory are lost on `SIGKILL` or host power loss. | **OPEN (By Design — `ADR-021`)** | Documented honestly in `ADR-021`. Phase 2 controllers/scheduler MUST reconcile from authoritative `etcd` state + watch/relist and never rely on `EventEngine` for crash-durable state transitions. |
| **AUD-013** | **MEDIUM** | Non-Loopback Plaintext HTTP Warning (`apps/rustora-control-plane/src/main.rs`) | `--http-bind 0.0.0.0:8080` without `--tls-enabled` was permitted silently without warning. | **FIXED (warning)** | Added explicit `tracing::warn!` at startup when HTTP binds non-loopback without TLS. Hard `--allow-insecure-http` flag recommended for Phase 3 production hardening. |
| **AUD-014** | **LOW** | Background JWKS & Certificate Rotation (`crates/rustora-security/src/authn.rs`, `tls.rs`) | `OidcJwtAuthenticator::refresh_jwks` and `FileCertificateProvider` exist, but periodic background refresh / `SIGHUP` hot-reload tasks are not yet spawned in `rustora-control-plane`. | **OPEN (Phase 3)** | Phase 3 PKI & IAM automation milestone. |
| **AUD-015** | **LOW** | gRPC TLS/mTLS Listener (`apps/rustora-control-plane/src/main.rs`) | Tonic server does not yet attach `ServerTlsConfig` for TLS/mTLS on `--grpc-bind`. | **OPEN (Phase 3; Mitigated)** | Mitigated in Phase 1 by hard startup guard forbidding non-loopback `--grpc-bind` and requiring `--oidc-issuer`. |
| **AUD-016** | **LOW** | Audit Sink File/External Backend (`crates/rustora-security/src/audit.rs`) | Only `TracingAuditSink` and `CompositeAuditSink` are wired in `rustora-control-plane`; durable append-only file/SIEM sink is Phase 3. | **OPEN (Phase 3)** | Structured JSON logs on stdout satisfy Phase 1/2 foundation when collected by node log forwarder. |
| **AUD-017** | **LOW** | OTLP Trace Exporter Wiring (`crates/rustora-observability/src/logging.rs`) | `opentelemetry-otlp` is pinned in workspace dependencies, but `init_tracing` currently configures stdout JSON/pretty logging only. | **OPEN (Phase 3)** | Acceptable for Phase 2; wire OTLP span exporter in observability hardening. |
| **AUD-018** | **INFORMATIONAL** | Open Phase 0 Governance Decision `UD-10` (`docs/phase-0-closure-checklist.md`) | Final repository license selection (`UD-10`) remains open for stakeholder confirmation. | **TRACKED** | Non-blocking for internal Phase 2 engineering; required before external release. |
| **AUD-019** | **INFORMATIONAL** | `ring` Crypto Provider Deprecation Notice (`rustls 0.23.48`) | Workspace uses `rustls` with `ring` rather than `aws-lc-rs` for pure-Rust/Windows-GNU portability without CMake/NASM. | **TRACKED** | Zero current vulnerabilities (`cargo deny check` clean); monitor `rustls` 0.24 migration plan. |
| **AUD-020** | **INFORMATIONAL** | Transitive Duplicate Versions in `Cargo.lock` | `cargo deny check` emits warnings (not errors) for transitive duplicate crate versions (e.g., `windows-sys`, `http` 0.2 vs 1.x via `etcd-client`/ecosystem). | **TRACKED** | Expected with `etcd-client 0.19` + `tonic 0.14`; `advisories ok, bans ok, licenses ok, sources ok`. |

---

## 3. Area-by-Area Technical Review (12 Areas)

### 3.1 API Server Architecture & Request Lifecycle
- **Verified Strengths:** Clean Axum `Router` composition (`crates/rustora-api/src/rest.rs`) with request ID generation/propagation (`x-request-id`), 2 MiB `RequestBodyLimitLayer`, configurable `TimeoutLayer` returning `504 Gateway Timeout`, `TraceLayer::new_for_http()`, deterministic `ApiErrorResponse` JSON envelope, and strict DNS label/subdomain validation (`validate_dns_label`, `validate_dns_subdomain`).
- **Fixes Applied:** Removed `CorsLayer::permissive()` (**AUD-008**), reordered `enforce_authn_authz` ahead of payload validation in `create_resource_impl`, `update_resource_impl`, and gRPC `update_resource` (**AUD-008**), wired `shutdown_rx` into SSE watch streams (**AUD-004**), and secured gRPC `get_leadership_status` (**AUD-003**).

### 3.2 etcd Persistence, Transactions, Watch Compaction & Concurrency
- **Verified Strengths:** Sole authoritative store (`ADR-007`) with zero PostgreSQL coupling. `Keyspace` rejects path traversal (`..`, `/`, control characters, whitespace). `put` uses atomic `etcd` `Txn` with `Compare::create_revision == 0` (`MustNotExist`) or `Compare::mod_revision == expected` (`ExpectedVersion`), returning `AlreadyExists` / `Conflict` cleanly. `list` returns authoritative `header.revision` for consistent list-then-watch.
- **Fixes Applied:** Fixed idle watch task/stream leak via `tx.closed()` cancellation, attached structured `compact_revision` detail on compaction cancellation, added single-attempt `execute_once` for unconditioned `delete`/`transact` (**AUD-007**), and proved real `etcd v3.5.17` compaction + relist recovery in integration tests.

### 3.3 OIDC JWT Verification, JWKS Refresh & Authorization Enforcement
- **Verified Strengths:** Real cryptographic signature verification via `jsonwebtoken` (restricted to asymmetric `RS256/RS384/RS512/ES256/ES384/EdDSA` — explicitly excluding `HS*` and `none`), validating `exp`, `nbf`, `iss`, `aud`, `sub`, and `kid` lookup.
- **Fixes Applied:** Required `https://` on `jwks_uri`, validated JWK `public_key_use` (`Signature` only) and `key_algorithm` parity with `header.alg`, and blocked empty JWKS overwrites in `refresh_jwks()` (**AUD-006**).

### 3.4 RBAC Namespace Isolation & Fail-Closed Behavior
- **Verified Strengths:** `DenyAllAuthorizer` is the default when no RBAC policy is loaded. `ApiState` defaults `authenticator: None`, returning `401 Unauthenticated` on every protected route. `RoleBinding` enforces strict namespace match (`binding.namespace == request_ns`).
- **Fixes Applied:** Eliminated `RoleBinding` -> `ClusterRole` silent name-collision escalation via explicit `RoleRefKind` (**AUD-002**).

### 3.5 TLS/mTLS Configuration & Certificate Lifecycle
- **Verified Strengths:** Pure `rustls` (`ring` crypto provider), TLS 1.2/1.3 only, real client CA verification via `WebPkiClientVerifier::builder(roots).build()` when `client_ca_path` is provided, X.509 expiry/SAN/subject inspection via `x509-parser` (`inspect_pem_leaf_certificate`). Proven with real TLS/mTLS handshake test accepting valid client cert and rejecting anonymous client.
- **Remaining Scope:** Automated background certificate reload loop (`AUD-014`) and Tonic gRPC TLS listener (`AUD-015`) deferred to Phase 3 (gRPC loopback guard enforced now).

### 3.6 Event Engine Ordering, Retries, Shutdown & Dead-Letter Handling
- **Verified Strengths:** Deterministic hash-partitioned per-key FIFO ordering across bounded `mpsc` stripes, independent consumer isolation, exponential backoff retries on `Transient`, immediate dead-lettering on `Permanent` or exhausted retries.
- **Fixes Applied:** Added `shutting_down: AtomicBool` so post-shutdown `publish()` fails explicitly with `ErrorCode::Unavailable` instead of silently dropping events; unexpectedly closed channels now dead-letter and return `Err` (**AUD-005**).

### 3.7 Leader Election, Leases, Fencing & Split-Brain Prevention
- **Verified Strengths:** Atomic `etcd` CAS `Txn` (`create_revision == 0`) with lease attachment, monotonic `create_revision` exposed as `fencing_revision`, active key-deletion watcher, immediate lease revocation on graceful abdication.
- **Fixes Applied:** Added conservative local monotonic `lease_deadline` (`sleep_until` + `timeout_at` on `keep_alive` / `ka_stream.message()`) to guarantee local step-down BEFORE server-side lease expiration under silent network partitions, plus `LeaderElectionHandle::require_leader()` (**AUD-001**).

### 3.8 Graceful Shutdown & Resource Cleanup
- **Verified Strengths:** Deterministic shutdown sequence in `apps/rustora-control-plane/src/main.rs`: stop accepting new HTTP/gRPC requests -> terminate SSE streams & drain HTTP/gRPC -> drain `EventEngine` -> abdicate leader lease & revoke `etcd` lease.
- **Fixes Applied:** Fixed plain-HTTP SSE shutdown hang via `ApiState::with_shutdown` + bounded 10s drain window in `serve_http` (**AUD-004**).

### 3.9 Observability, Metric Cardinality & Sensitive-Data Leakage
- **Verified Strengths:**
  - **Bounded Metric Cardinality:** All Prometheus labels in `crates/rustora-observability/src/metrics.rs` use low-cardinality static strings: HTTP `route` uses static templates (e.g., `/api/v1alpha1/namespaces/:ns/resources/:res/:name` and `/fallback` on 404 — NEVER echoing user-supplied paths or invalid HTTP methods!), `etcd` uses static operation names, `authz` uses `allow`/`deny`/`unauthenticated`, `events` uses static `event_type` & internal `consumer` names.
  - **Secret Hygiene:** `AuthCredentials` wraps bearer tokens in `Redacted<String>` (`Debug`, `Display`, and `Serialize` all emit `"[REDACTED]"`). `AuditEvent` never embeds credentials, headers, or request payloads. `TraceLayer::new_for_http()` does not log HTTP headers by default.

### 3.10 Dependency Security & Licensing
- **Verified via live `cargo deny check`:**
  - `advisories ok` (0 RustSec vulnerabilities)
  - `bans ok` (0 denied crates; `#![forbid(unsafe_code)]` workspace-wide; zero `unwrap_used`/`expect_used`/`panic`)
  - `licenses ok` (permissive OSI-approved dependencies only)
  - `sources ok` (crates.io only; no untrusted git/registry overrides)

### 3.11 API Contract Consistency (OpenAPI vs Protobuf)
- **Verified & Reconciled:** Updated `api/openapi/v1alpha1/platform.openapi.yaml` to match all implemented cluster-scoped REST routes (`/api/v1alpha1/resources/{resource}`, `/{name}`, `/watch/{resource}`) and `status` field (**AUD-009**). Both OpenAPI and `api/proto/rustora/v1alpha1/control_plane.proto` align on `v1alpha1` metadata, health, leadership, and namespaced/cluster-scoped CRUD semantics, and `validate_grpc_json_payload` brings gRPC payload validation in line with REST's 2 MiB JSON object requirement.

### 3.12 Concurrency Safety, Memory Usage & Failure Handling
- **Verified Strengths:** Workspace-wide `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`. Bounded channels in `EventEngine` (`queue_capacity_per_stripe`) and `EtcdStateStore::watch` (256-slot channel), bounded 2 MiB HTTP/gRPC payload caps, bounded `JoinSet` reaping in TLS server loop (`while connections.try_join_next().is_some() {}`), and fixed watch task cleanup on receiver drop (**AUD-007**).

---

## 4. Verification Evidence (Post-Fix, Real `etcd v3.5.17`)

All commands below were executed locally against the actual remediated codebase on 2026-12-04:

1. `cargo fmt --all -- --check` — **PASSED (exit 0)**
2. `cargo clippy --workspace --all-targets -- -D warnings` — **PASSED (exit 0, 0 warnings)**
3. `cargo test --workspace -- --include-ignored` against real `etcd v3.5.17` (`http://127.0.0.1:23791`) — **PASSED: 56 passed, 0 failed, 0 ignored**:
   - `rustora-api` unit tests: 6 passed
   - `rustora-core` unit tests: 12 passed
   - `rustora-events` unit tests: 2 passed
   - `rustora-observability` unit tests: 2 passed
   - `rustora-security` unit tests: 11 passed
   - `rustora-state` unit tests: 4 passed
   - `tests/control_plane_api_security_events.rs`: 8 passed
   - `tests/etcd_persistence_and_watch.rs`: 6 passed
   - `tests/foundation_contracts.rs`: 4 passed
   - `tests/leader_election_multi_instance.rs`: 1 passed
4. `cargo deny check` — **PASSED: `advisories ok, bans ok, licenses ok, sources ok` (exit 0)**
5. `rustora-control-plane --validate-config` negative & positive security checks:
   - Default config -> **exit 0**
   - `--grpc-bind 0.0.0.0:9090 --oidc-issuer https://idp.rustora.local` -> **exit 1 (rejected)**
   - `--grpc-bind 127.0.0.1:9090` (no OIDC) -> **exit 1 (rejected)**
   - `--grpc-bind 127.0.0.1:9090 --oidc-issuer https://idp.rustora.local` -> **exit 0**
