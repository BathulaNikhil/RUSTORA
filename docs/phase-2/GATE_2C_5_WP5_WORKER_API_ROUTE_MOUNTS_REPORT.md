# RUSTORA — Gate 2C.5 WP5 Worker API Route Mounts Report

- **Gate / WP:** Gate 2C.5 — WP5 Authenticated Worker API Route Mounts
- **Date:** 2026-12-07
- **Authority:** `WP0_ACCEPTED`, `WP1`–`WP4` `*_ACCEPTED_WITH_LIMITATIONS`, `ADR-025` / `PROPOSAL-2C5-ROUTE-01`
- **WP5 verdict:** **`WP5_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Architecture and ADRs inspected

| Artifact | Notes |
| :--- | :--- |
| `ADR-025` §3.5 / `PROPOSAL-2C5-ROUTE-01` | Five OpenAPI `mtlsClientCert` stubs; business logic Gate 2D |
| ADR-020 Amendment A / ADR-023 Amendment A | Shared OptionalVerified listener; worker mTLS authn/authz |
| `GATE_2C_5_ARCHITECTURE_REVIEW.md` | Opt-in worker nest; parallel to Bearer `enforce_authn_authz` |
| `GATE_2C_5_ENDPOINT_INVENTORY.md` | Exact paths/methods |
| `GATE_2C_5_AUTHORIZATION_MATRIX.md` | Self-scope only; no admin inheritance |
| `GATE_2C_5_SECURITY_THREAT_MODEL.md` | TM-2C5-* mapped to WP5 HTTP mounts |
| `GATE_2C_5_IMPLEMENTATION_PLAN.md` / acceptance matrices | WP5 ownership of mounts + 501 stubs |
| WP1–WP4 reports | TLS / peer / authenticator / authz prerequisites |
| `api/openapi/v1alpha1/platform.openapi.yaml` | Authoritative path/method source |

---

## 2. Exact five routes mounted

Source: OpenAPI `platform.openapi.yaml` + ADR-025 §3.5 (identical).

| # | Method | Path | OpenAPI `operationId` |
| :---: | :--- | :--- | :--- |
| 1 | `PUT` | `/api/v1alpha1/nodes/{name}/register` | `registerNode` |
| 2 | `POST` | `/api/v1alpha1/nodes/{name}/heartbeat` | `submitNodeHeartbeat` |
| 3 | `GET` | `/api/v1alpha1/nodes/{name}/workloads` | `listNodeWorkloads` |
| 4 | `GET` | `/api/v1alpha1/nodes/{name}/workloads/watch` | `watchNodeWorkloads` |
| 5 | `PUT` | `/api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status` | `reportNodeWorkloadStatus` |

Axum path parameter for workload name uses `{workload_name}` (Rust convention); URL surface matches OpenAPI `{workloadName}`.

No renew/revoke worker mounts (Gate 2C.6). No unintended worker routes added.

---

## 3. Middleware composition and order

```text
build_router(state)
  ├─ OIDC/admin/enrollment/resources/health routes  (Bearer enforce_authn_authz only)
  └─ .merge(worker_routes(state))
        └─ worker_protected_router(state, five_routes)
              └─ worker_mtls_authz_middleware  (opt-in; NOT global)
                    1. Clear any injected AuthenticatedNodeSession (anti-forgery)
                    2. WP3 ClientCertAuthenticator(PeerClientCertificate)
                    3. Require WorkerNode + reject privilege escalation
                    4. WP4 path/query self-scope (node name / UID assertions)
                    5. Authz audit (fail closed)
                    6. Insert trusted session
              └─ handler: WorkerSession extractor + path re-assert + HTTP 501
```

Worker authentication and authorization always run before stub handlers. Missing peer / missing authenticator / wrong principal / cross-node → deny **before** 501.

---

## 4. WP3 authentication integration

- Middleware calls `ClientCertAuthenticator::authenticate` with trusted `PeerClientCertificate` only.
- Directory + point-get revocation via `EnrollmentService` adapters (`WorkerCertificateDirectory`, `RevocationLookup`).
- No certificate validation duplication; no header-based identity.
- `ApiState.client_cert_authenticator: Option<Arc<ClientCertAuthenticator>>` — absent → fail closed (`401`, reason `authenticator_not_configured`).

---

## 5. WP4 authorization integration

- Routes built only through `worker_protected_router`.
- Handlers take `WorkerSession` extractor (requires middleware-inserted session).
- Defense-in-depth: `authorize_session_for_operation(..., path_node_name, ...)` before 501.
- Namespace/workload path segments never establish node ownership.
- Spoof headers (`X-Node-ID`, `X-Client-Cert`, `X-Forwarded-Client-Cert`) ignored.

---

## 6. Node UID scope behavior

| Rule | Behavior |
| :--- | :--- |
| Authority | Trusted `AuthenticatedNodeSession` only |
| Path `{name}` | Must match authenticated `node_name`; mismatch → `403` |
| Query/body UID/name | Assertion-only (WP4); never override session |
| Cross-node | Denied before handler |
| Workload ns/name | Ignored for ownership |

---

## 7. Explicit not-implemented behavior

After successful authn+authz, every handler returns `RustoraError::unimplemented(...)` → **HTTP 501** with message documenting Gate 2D deferral.

Does **not**:

- Register nodes, persist heartbeats, list/stream workloads, mutate status
- Schedule work, mutate etcd business state, return fake `200`

Unauthenticated/unauthorized requests receive `401`/`403`/`503` as appropriate — never 501.

---

## 8. OIDC / administrator isolation

- Worker middleware is **not** layered on `build_router` globally.
- Enrollment, bootstrap, resources, leadership, healthz remain on existing Bearer path.
- WP5 probe: anonymous `GET /healthz` → `200` while worker routes → `401`.
- Control-plane OIDC suite (`control_plane_api_security_events`) **8/8** with real etcd.

---

## 9. Real etcd test configuration

| Item | Value |
| :--- | :--- |
| Docker | available (`29.10.1`) |
| Container | `rustora-etcd-g2c4` (preserved; not recreated) |
| Endpoint | `http://127.0.0.1:2379` (`RUSTORA_TEST_ETCD_ENDPOINTS`) |
| etcd version | **3.5.17** |
| Isolation | Per-test keyspace prefixes via `common::connect_real_etcd` / `StateStore` keyspace |
| Cleanup | Test-owned keys only; shared DB not wiped |

---

## 10. Previously ignored tests rerun

| Suite | Ignore reason | Rerun | Result |
| :--- | :--- | :---: | :--- |
| `gate2c5_wp5_worker_route_mounts` | live etcd | `--include-ignored` | **5/5 PASS** |
| `gate2c5_wp3_client_cert_authenticator` | live etcd | yes | **4/4 PASS** |
| `gate2c5_wp2_peer_certificate` | (not ignored) | yes | **8/8 PASS** |
| `gate2c5_wp4_worker_authorization` | (not ignored) | yes | **7/7 PASS** |
| `gate2c_bootstrap_enrollment` | live etcd | yes | **9/9 PASS** |
| `gate2c_enrollment_approval` | live etcd | yes | **6/6 PASS** |
| `control_plane_api_security_events` | 4 etcd-ignored | yes | **8/8 PASS** |
| `etcd_persistence_and_watch` | live etcd | yes | **6/6 PASS** |
| `leader_election_multi_instance` | live etcd | yes | **1/1 PASS** |

Default `cargo test --workspace` still marks live-etcd suites ignored until `--include-ignored` + endpoint env are set (by design).

---

## 11. Test results

**Platform:** Windows (`win32 10.0.26300`)  
**Toolchain:** `rustc`/`cargo` **1.100.1** via `+stable-x86_64-pc-windows-gnu`  
**PROTOC:** vendored `protoc-bin-vendored-win32` (MSVC path not required)  
**etcd:** **3.5.17** (`rustora-etcd-g2c4`)  
**Docker:** **29.10.1**  
**Locked:** `--locked`

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `clippy -p rustora-security -p rustora-api -p rustora-core -p rustora-state --all-targets --locked -- -D warnings` | 0 | PASS |
| `cargo deny check` | 1 | advisories FAILED (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650` **pre-existing**) |
| `cargo test -p rustora-security --lib --locked` | 0 | **48 passed** |
| `cargo test -p rustora-api --lib --locked` | 0 | **13 passed** |
| `cargo test --workspace --locked` | 0 | **128 passed**; **0 failed**; **32 ignored** (live-etcd default) |
| `… --test gate2c5_wp5_worker_route_mounts -- --include-ignored` | 0 | **5 passed** |
| WP2/WP3/WP4 regression (above) | 0 | **19 passed** |
| Gate 2C.3/2C.4 enrollment include-ignored | 0 | **15 passed** |
| OIDC `control_plane_api_security_events --include-ignored` | 0 | **8 passed** |

### WP5 coverage map

| Test | Maps to | Result |
| :--- | :--- | :---: |
| `wp5_authorized_worker_gets_501_on_all_five_routes` | A/D — five mounts + 501 | PASS |
| `wp5_missing_peer_and_cross_node_never_reach_501` | B/C/F — 401/403 before stub; healthz OK | PASS |
| `wp5_revoked_and_unknown_serial_fail_closed` | B/G — revoked → 401 | PASS |
| `wp5_concurrent_workers_isolated_and_no_state_mutation` | E/D — isolation; no node persistence | PASS |
| `wp5_wrong_method_does_not_expose_unintended_handler` | A — method not allowed / 404 | PASS |

---

## 12. Security findings and fixes

| Finding | Severity | Status |
| :--- | :--- | :--- |
| OpenAPI worker paths unmounted (pre-WP5) | High | Remediated — five routes behind WP3/WP4 |
| Authz bypass via reaching stub first | Critical | Prevented — middleware + extractor ordering |
| Cross-node path → 501 leak | High | Denied 403; never 501 |
| Spoofed identity headers | High | Ignored (WP2–WP4 + WP5 tests) |
| Fake success / empty 200 stubs | High (honesty) | Explicit 501 Unimplemented only |
| Global worker wrap of OIDC | High | Not applied |

No open Critical/High authentication or authorization bypasses in WP5 scope.

---

## 13. Exact files changed (WP5-primary)

| File | Change |
| :--- | :--- |
| `crates/rustora-api/src/worker_routes.rs` | **New** — five mounts + 501 stubs |
| `crates/rustora-api/src/rest.rs` | Merge `worker_routes` into `build_router` |
| `crates/rustora-api/src/lib.rs` | Module + export |
| `tests/tests/gate2c5_wp5_worker_route_mounts.rs` | **New** — real rustls + real etcd suite |
| `docs/phase-2/GATE_2C_5_WP5_WORKER_API_ROUTE_MOUNTS_REPORT.md` | This report |
| `docs/phase-2/GATE_2C_5_IMPLEMENTATION_PLAN.md` | WP5 status |
| `docs/phase-2/GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | WP5 evidence |
| `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` | WP5 status notes |

Reuses (unchanged contracts): `worker_authz.rs` (api+security), `mtls_authn.rs`, `enrollment_store` directory/revocation adapters, `server.rs` peer injection.

---

## 14. Known limitations

1. **Linux WP5 re-run blocked** — WSL has no `rustc`/`cargo`; not silently installed. Do not claim Linux from Windows.
2. **Pre-existing** `cargo deny` advisories `RUSTSEC-2026-0649` / `RUSTSEC-2026-0650` (not introduced by WP5).
3. **Control-plane binary** (`apps/rustora-control-plane`) still does not construct/wire `EnrollmentService` + `ClientCertAuthenticator` onto `ApiState`. Without that wiring, production worker calls fail closed (`401 authenticator_not_configured`). Integration harnesses wire both explicitly. Full binary composition belongs with later CP wiring / WP7 evidence — not Gate 2D business logic.
4. **WP6** full route-level audit correlation / scrubbing sweep not implemented (authn/authz audit from WP3/WP4 remains).
5. **Gate 2D** business handlers not implemented (intentional).
6. **Gate 2C.6** renew/revoke mounts not started.

---

## 15. WP6 audit requirements (not started)

1. Correlate per-request authn+authz outcomes on the five mounted OpenAPI routes with stable request IDs.
2. Endpoint scrubbing sweep: ensure no PEM, tokens, private keys, or sensitive bodies in audit/logs for worker stubs.
3. Document handler-phase audit for future Gate 2D mutations (register/heartbeat/status) without claiming them complete here.
4. Do not expand WP5 stub handlers to emit business “success” audits.

---

## 16. Gate 2D business-logic dependencies

Gate 2D must, behind the **already mounted** authn/authz boundary:

1. Implement register / heartbeat / workload list / watch / status semantics.
2. Persist node-UID ownership metadata for resource-scoped checks (`assert_resource_owned_by_session`).
3. Replace HTTP 501 stubs with real responses **only** after authz success.
4. Never weaken WP3/WP4/WP5 fail-closed or self-scope rules.
5. Keep renew/revoke in Gate 2C.6.

**Do not mark WP6, WP7, Gate 2C.6, or Gate 2D complete.**

---

## Final WP5 verdict

**`WP5_ACCEPTED_WITH_LIMITATIONS`**

Five OpenAPI worker routes are mounted behind WP3/WP4, return explicit HTTP 501 only after authorization, reject unauthenticated/unauthorized/cross-node callers before handlers, preserve OIDC isolation, and are evidenced with real rustls + real etcd on Windows. Limitations: no Linux re-run; pre-existing deny advisories; control-plane binary authenticator wiring deferred; WP6 audit program and Gate 2D business logic not started.
