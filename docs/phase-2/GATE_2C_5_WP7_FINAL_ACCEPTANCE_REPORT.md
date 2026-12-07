# RUSTORA — Gate 2C.5 WP7 Final Acceptance Report

- **Gate / WP:** Gate 2C.5 — WP7 Final Cross-Platform Acceptance
- **Date:** 2026-12-07
- **Authority:** WP0–WP6 accepted (with limitations); user authorized WP7
- **Final Gate 2C.5 verdict:** **`GATE_2C_5_ACCEPTED_WITH_LIMITATIONS`**
- **Companion matrix:** `GATE_2C_5_FINAL_ACCEPTANCE_MATRIX.md`

---

## 1. Final architecture overview

Shared HTTPS listener (`OptionalVerified` when client CA configured) → WP2 `PeerClientCertificate` → WP3 `ClientCertAuthenticator` (etcd directory + point-get revocation) → `AuthenticatedNodeSession` → WP4 worker self-scope middleware → WP5 five OpenAPI stubs (HTTP 501) → WP6 route/security audits via `TracingAuditSink`.

OIDC/admin routes remain on Bearer `enforce_authn_authz` and are **not** globally wrapped by worker middleware.

**WP7 closes** the production composition gap: the control-plane binary now constructs and installs the same enrollment + authenticator stack used by integration harnesses.

---

## 2. WP0–WP6 acceptance status

| WP | Prior verdict | WP7 reaffirmation |
| :--- | :--- | :--- |
| WP0 | ACCEPTED | Unchanged |
| WP1–WP6 | `*_ACCEPTED_WITH_LIMITATIONS` | Windows regressions re-executed (see §12) |

---

## 3–5. Control-plane binary integration (primary WP7 item)

### Missing wiring (pre-WP7)

`apps/rustora-control-plane` built `ApiState` with OIDC/RBAC/audit/etcd but **did not** attach `EnrollmentService` or `ClientCertAuthenticator` → worker routes fail closed with `authenticator_not_configured`.

### Implemented (approved interfaces only)

| Piece | Implementation |
| :--- | :--- |
| Helper | `rustora-api::security_wiring` — `build_worker_mtls_security_from_ca_files` / `apply_worker_mtls_security` |
| CA load | `LocalClusterCa::from_pem_files` (Gate 2C filesystem policy) |
| Directory + revocation | Single shared `EnrollmentService` (no duplicate etcd directory) |
| Authenticator | `ClientCertAuthenticator::new(issuing_ca_der, svc, svc, audit)` |
| CLI | `--node-root-ca-cert`, `--node-issuing-ca-cert`, `--node-issuing-ca-key` (+ env equivalents) |
| Fail-closed startup | OptionalVerified client CA **requires** complete Node CA trio; incomplete trio rejected |
| Router | Existing `build_router` → `worker_routes` merge; OIDC unchanged |

**Evidence:** `tests/tests/gate2c5_wp7_control_plane_wiring.rs` — real etcd + real rustls; five routes → 501; anon → 401; authn/route audits present. Binary `--validate-config --tls-client-ca …` without Node CA files exits **1**.

---

## 6. OIDC and administrator route isolation

- Worker middleware remains opt-in via `worker_protected_router`.
- `control_plane_api_security_events` **8/8** with real etcd (include-ignored).
- Workers cannot inherit admin principals (WP4 + WP7 chain).

---

## 7–8. Audit coverage and unresolved decisions

| Guarantee | Status |
| :--- | :--- |
| Emitted / tracing-accepted | Yes |
| Persisted / durably committed / restart-recoverable / integrity-verifiable | **No** |

**Acceptance statement:** Gate 2C.5 closes with **tracing-only** audit (`ADR-020` Phase 1 / WP6). This does **not** claim tamper-proof or production-grade durable audit.

### Classification

| Decision | Gate 2C.5 | Notes |
| :--- | :--- | :--- |
| Durable audit backend | **Future (B)** | Requires new ADR — not invented |
| TLS handshake audit hook | **Future (B)** | Documented observability limit |
| Fail-closed OIDC REST audit | **Future (B)** | Best-effort retained |
| Audit retrieval API | **Future (B)** | Not authorized |
| Signing / hash-chain | **Future (B)** | Needs KMS ADR |

Mandatory fail-closed audit on enrollment / CA / worker authn/authz / worker route response: **preserved**.

---

## 9. Windows verification (newly executed)

| Item | Value |
| :--- | :--- |
| Platform | win32 10.0.26300 |
| Toolchain | rustc/cargo **1.100.1** `+stable-x86_64-pc-windows-gnu` |
| etcd | **3.5.17** `rustora-etcd-g2c4` @ `http://127.0.0.1:2379` (healthy; not wiped) |
| Docker | **29.10.1** |

---

## 10. Linux verification

| Check | Result |
| :--- | :--- |
| WSL `rustc`/`cargo` | **Absent** |
| Local pinned `rust:*` image | **Absent** (not silently pulled) |
| CI pattern | `.github/workflows/ci.yml` uses `ubuntu-24.04` + `dtolnay/rust-toolchain@1.100.1` |

**Do not claim Linux from Windows.** Linux remains an explicit Gate 2C.5 limitation for this acceptance package. Recommended follow-up: CI job or approved `rust:1.100.1` container re-run — **not started** without pulling a new image in this session.

---

## 11. Real etcd evidence

Isolated keyspace prefixes via test harness. Container preserved. Suites: WP3, WP5, WP7, Gate 2C.3/2C.4, OIDC etcd tests — all PASS with `--include-ignored`.

---

## 12. Full security-chain / regressions (newly executed)

| Suite | Result |
| :--- | :---: |
| WP7 control-plane wiring `--include-ignored` | **2/2** |
| WP3 authenticator | **4/4** |
| WP4 authorization | **7/7** |
| WP5 worker routes | **5/5** |
| WP6 audit unit | **4/4** |
| Gate 2C.3 bootstrap | **9/9** |
| Gate 2C.4 approval | **6/6** |
| OIDC `control_plane_api_security_events` | **8/8** |
| `cargo test --workspace --locked` | **~140 passed / 0 failed / ~33 ignored** |
| `cargo fmt --check` | PASS |
| clippy `-D warnings` (security/api/core/state/control-plane) | PASS |
| `cargo deny check` | **PASS** (after serde_json upgrade) |
| CP `--validate-config` | PASS |
| CP `--validate-config --tls-client-ca` without Node CA | **FAIL closed (exit 1)** |

Ignored tests remain those marked `requires live etcd` unless `--include-ignored` + endpoint env are set.

---

## 13–14. Enrollment / OIDC regression

No weakening of fail-closed enrollment, `IssuedPendingAudit`, serial uniqueness, or OIDC RBAC semantics observed in re-runs above.

---

## 15. Cargo Deny advisories

| ID | Package | Prior | Remediation |
| :--- | :--- | :--- | :--- |
| RUSTSEC-2026-0649 | `serde_json` RawValue/Map validation | 1.0.154 | **Upgraded to 1.0.157** |
| RUSTSEC-2026-0650 | `serde_json` nesting DoS via RawValue | 1.0.154 | **Upgraded to 1.0.157** |

Workspace pin: `Cargo.toml` `serde_json = "1.0.157"`; lockfile updated. `cargo deny check` → **advisories ok**.

---

## 16. Security review findings

| Finding | Severity | Status |
| :--- | :--- | :--- |
| CP missing ClientCertAuthenticator | **High** | **Remediated (WP7)** |
| Silent OptionalVerified without authenticator | **High** | **Remediated** — startup fail-closed |
| Cross-node / spoof / missing peer | High (historical) | Mitigated WP2–WP5; regressions PASS |
| Secret leakage in audit | High | Mitigated WP6 sanitize; tests PASS |
| Tracing-only audit durability | Medium (architecture) | **Accepted limitation** — documented |
| No Linux re-run | Medium (evidence) | **Accepted limitation** |
| TLS handshake not audited | Medium (observability) | Documented; future ADR |
| OIDC REST best-effort audit | Low–Medium | Documented |

**No unresolved Critical/High authentication or authorization bypasses** in Gate 2C.5 scope after WP7 wiring.

---

## 17. Remaining limitations

1. Linux verification not executed in this package.
2. Tracing-only audit (not durable).
3. No TLS handshake audit; no audit retrieval; no signing.
4. OIDC REST audit best-effort.
5. Gate 2C.6 renew/revoke and Gate 2D business logic **not started**.
6. Compatibility remains foundation/unverified — **not production-ready**.

---

## 18. Exact changed files (WP7)

| File | Change |
| :--- | :--- |
| `crates/rustora-api/src/security_wiring.rs` | **New** CP security composition helpers |
| `crates/rustora-api/src/lib.rs` | Export security_wiring |
| `apps/rustora-control-plane/src/main.rs` | Wire CA files → enrollment + authenticator; fail-closed config |
| `Cargo.toml` / `Cargo.lock` | `serde_json` 1.0.157 |
| `tests/tests/gate2c5_wp7_control_plane_wiring.rs` | **New** real etcd+TLS composition test |
| `docs/phase-2/GATE_2C_5_WP7_FINAL_ACCEPTANCE_REPORT.md` | This report |
| `docs/phase-2/GATE_2C_5_FINAL_ACCEPTANCE_MATRIX.md` | Final matrix |
| `docs/phase-2/GATE_2C_5_IMPLEMENTATION_PLAN.md` | WP7 / gate status |
| `docs/phase-2/GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | WP7 evidence |
| `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` | Gate 2C.5 status |

---

## 19. Remaining architecture decisions (post–Gate 2C.5)

1. Durable audit backend ADR  
2. TLS handshake security-event integration  
3. Fail-closed OIDC REST audit product decision  
4. Audit retrieval API  
5. Audit integrity (signing / hash-chain + KMS)  
6. Gate 2C.6 certificate renew/revoke lifecycle  
7. Gate 2D node/workload business semantics  

---

## 20. Final Gate 2C.5 decision

### **`GATE_2C_5_ACCEPTED_WITH_LIMITATIONS`**

Mandatory Gate 2C.5 security chain (OptionalVerified → peer → authenticator → self-scope → five protected routes → audit emission) is implemented, wired into the **actual control-plane binary composition path**, and evidenced with real rustls + real etcd on Windows. Supply-chain advisories RUSTSEC-2026-0649/0650 are remediated. Remaining limitations (Linux evidence gap; tracing-only audit; deferred 2C.6/2D) are explicit and do not leave Critical/High authn/authz bypasses unresolved within approved scope.

**STOP.** Do not begin Gate 2C.6 or Gate 2D without explicit authorization.
