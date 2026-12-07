# RUSTORA — Gate 2C.5 WP1 TLS Implementation Report

- **Gate / WP:** Gate 2C.5 — WP1 OptionalVerified TLS Configuration
- **Date:** 2026-12-07
- **Authority:** `WP0_ACCEPTED`, `ADR-025` (`PROPOSAL-2C5-TLS-01`)
- **WP1 verdict:** **`WP1_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Files inspected

| Path | Notes |
| :--- | :--- |
| `crates/rustora-security/src/tls.rs` | Actual TLS builders (**not** `rustora-api/src/tls.rs` — that path does not exist) |
| `crates/rustora-api/src/server.rs` | Shared HTTPS `serve_http` / `TlsAcceptor` |
| `crates/rustora-core/src/config.rs` | `TlsConfig` / `ClientCertMode` |
| `apps/rustora-control-plane/src/main.rs` | Listener TLS wiring |
| `tests/tests/control_plane_api_security_events.rs` | Phase 1 Required mTLS HTTP regression |
| `Cargo.lock` | `rustls 0.23.48`, `tokio-rustls 0.26.6`, `rustls-webpki 0.103.17` |
| ADR-020 Amendment A, ADR-023 Amendment A, ADR-025 | Decision lock |
| `GATE_2C_5_IMPLEMENTATION_PLAN.md`, `GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | WP contracts |

---

## 2. Files changed

| File | Change |
| :--- | :--- |
| `crates/rustora-core/src/config.rs` | `ClientCertMode`, `TlsConfig.client_cert_mode`, `effective_client_cert_mode()`, validation |
| `crates/rustora-core/src/lib.rs` | Export `ClientCertMode` |
| `crates/rustora-security/src/tls.rs` | OptionalVerified via `WebPkiClientVerifier::allow_unauthenticated()`; real handshake tests incl. invalid signature |
| `crates/rustora-security/src/ca.rs` | `TlsConfig` literals include `client_cert_mode` |
| `apps/rustora-control-plane/src/main.rs` | Shared HTTPS uses `OptionalVerified` when `--tls-client-ca` is set |
| `crates/rustora-api/src/server.rs` | WP2 peer-cert extraction pointer comment only (no extensions) |
| `tests/tests/control_plane_api_security_events.rs` | Explicit Phase 1 Required default (`client_cert_mode: None`) |
| `docs/phase-2/GATE_2C_5_*` / this report | WP1 evidence |

No `Cargo.lock` changes. No `PeerClientCertificate`, `ClientCertAuthenticator`, worker routes, or Gate 2C.6 code.

---

## 3. TLS architecture implemented

```text
TlsConfig.client_ca_path + client_cert_mode
        │
        ▼
effective_client_cert_mode()
        │
        ├─ None            → ServerConfig::with_no_client_auth()
        ├─ Required        → WebPkiClientVerifier::builder(roots).build()
        └─ OptionalVerified→ WebPkiClientVerifier::builder(roots)
                              .allow_unauthenticated()
                              .build()
```

**Backward compatibility:** If `client_ca_path` is set and `client_cert_mode` is unset → **Required** (Phase 1 default). Control-plane shared HTTPS explicitly sets **OptionalVerified** when a client CA is configured.

Trust store loads PEM from `client_ca_path` only (Node Issuing Intermediate / client trust bundle). Server identity remains `cert_path`/`key_path`. Empty or malformed client CA PEM fails closed at config build time. Private CA keys are never loaded into the trust store.

---

## 4. Exact rustls APIs used

- `rustls::server::WebPkiClientVerifier::builder(Arc<RootCertStore>)`
- `.allow_unauthenticated()` for OptionalVerified only
- `.build()` → `Arc<dyn ClientCertVerifier>` (rejects empty roots via `VerifierBuilderError::NoRootAnchors`)
- `ServerConfig::builder().with_client_cert_verifier(verifier).with_single_cert(...)`
- `with_no_client_auth()` when no client CA mode

Pinned: **rustls 0.23.48** / **tokio-rustls 0.26.6**.

No `NoClientAuth` substitute for OptionalVerified. No custom accepting verifier.

---

## 5. Optional client certificate behavior

| Case | Transport result | Peer certs on server conn |
| :--- | :--- | :--- |
| No client cert + OptionalVerified | Handshake **succeeds** | `peer_certificates()` = **None** |
| Valid client cert + OptionalVerified | Handshake **succeeds** | `peer_certificates()` length ≥ 1 |
| Invalid presented cert + OptionalVerified | Handshake **fails** | N/A |
| No client cert + Required | Handshake **fails** | N/A |

OIDC/Bearer authorization code paths were not modified. Missing cert does **not** create a worker principal (WP2–WP4).

---

## 6. Invalid certificate rejection evidence

Real `tokio-rustls` handshakes in `rustora-security` `tls::tests`:

| Test | Result |
| :--- | :---: |
| `optional_verified_rejects_foreign_ca_client_cert` | PASS |
| `optional_verified_rejects_expired_client_cert` | PASS |
| `optional_verified_rejects_not_yet_valid_client_cert` | PASS |
| `optional_verified_rejects_server_auth_only_eku` | PASS |
| `optional_verified_rejects_invalid_client_cert_signature` | PASS |
| `empty_client_ca_file_fails_closed_for_optional_verified` | PASS |
| `malformed_client_ca_pem_fails_closed` | PASS |
| `required_mode_still_rejects_anonymous_clients` | PASS |
| `optional_verified_allows_missing_client_cert_without_granting_peer_identity` | PASS |
| `optional_verified_accepts_valid_client_cert_and_preserves_peer_certificates` | PASS |

Malformed **presented** leaf DER as raw wire fuzz is covered by rustls verify failures (foreign CA / EKU / expiry / spoofed-issuer signature) plus malformed trust-store startup rejection.

---

## 7. OIDC / API regression evidence

| Suite | Result |
| :--- | :--- |
| `rustora-core` lib tests | **17 passed**; 0 failed; 0 ignored |
| `rustora-security` lib tests | **37 passed**; 0 failed; 0 ignored |
| `rustora-api` lib tests | **13 passed**; 0 failed; 0 ignored |
| `control_plane_api_security_events::tls_mtls_http_server_accepts_verified_client_and_rejects_anonymous_client` | **PASS** (Required mode) |
| `ca::tests::two_tier_issued_node_cert_completes_real_mtls_handshake_and_rejects_foreign_ca` | **PASS** |

Authorization behavior was not changed in WP1. Fail-closed authn/RBAC tests remain green.

---

## 8. Peer-certificate preservation mechanism (WP2 contract)

After `TlsAcceptor::accept` succeeds, the server-side stream is `tokio_rustls::server::TlsStream<TcpStream>`.

**WP2 extraction point (not implemented in WP1):**

```text
tls_stream.get_ref().1.peer_certificates()
// → Option<&[CertificateDer<'_>]> on rustls::ServerConnection
```

- Present only when a client certificate was offered and verified.
- Must be copied into a trusted Axum extension by `server.rs` (WP2).
- Must never be sourced from HTTP headers/body/query.

Documented in `server.rs` comment at the accept site. Demonstrated by
`optional_verified_accepts_valid_client_cert_and_preserves_peer_certificates`
and `optional_verified_allows_missing_client_cert_without_granting_peer_identity`.

---

## 9. Security findings

| ID | Severity | Finding | Disposition |
| :--- | :---: | :--- | :--- |
| WP1-F1 | INFO | Mission mentioned `crates/rustora-api/src/tls.rs`; real module is `rustora-security/src/tls.rs` | Documented; implemented in real path |
| WP1-F2 | LOW | WSL has no `cargo`/`rustc`; Linux WP1 re-run not executed | Limitation below |
| WP1-F3 | INFO | Invalid signature spoof now covered by dedicated handshake test | Closed in this WP1 pass |

No fail-open OptionalVerified behavior observed. No insecure custom verifier. No header-based identity. No WP2/WP3 types introduced.

---

## 10. Test commands and results

Toolchain: `cargo +stable-x86_64-pc-windows-gnu` (MSVC `link.exe` unavailable on this host). Locked resolution. `PROTOC` set for `rustora-api`/integration builds.

```text
cargo fmt --all -- --check                                                    → PASS (exit 0)
cargo clippy -p rustora-core -p rustora-security -p rustora-api \
  -p rustora-control-plane --all-targets --locked -- -D warnings              → PASS (exit 0)
cargo deny check                                                              → advisories/bans/licenses/sources ok (exit 0)
cargo test -p rustora-core --lib --locked                                     → 17 passed; 0 failed; 0 ignored
cargo test -p rustora-security --lib tls::tests --locked                      → 11 passed; 0 failed; 0 ignored
cargo test -p rustora-security --lib --locked                                 → 37 passed; 0 failed; 0 ignored
cargo test -p rustora-api --lib --locked                                      → 13 passed; 0 failed; 0 ignored
cargo test -p rustora-integration-tests --test control_plane_api_security_events \
  tls_mtls_http_server --locked                                               → 1 passed; 0 failed; 0 ignored
```

Full workspace `cargo test --workspace` was not claimed as WP1 evidence (etcd/environment constraints); scoped TLS + API suites above are the WP1 acceptance basis.

---

## 11. Windows / Linux verification status

| Platform | Status |
| :--- | :--- |
| Windows (gnu toolchain) | **Verified** — real rustls handshake suite green |
| Ubuntu WSL | **Not verified for WP1** — WSL present (`5.15` kernel) but **no Rust toolchain** (`cargo`/`rustc` missing) |

---

## 12. Remaining limitations

1. Linux WP1 re-execution pending Rust toolchain in WSL or CI Linux job.
2. WP2 peer extension injection not done (by design).
3. Worker routes still unauthenticated at application layer until WP4–WP5 (transport may accept missing certs under OptionalVerified).
4. Full workspace / real-etcd Gate 2C.5 matrix not re-run as part of WP1 (out of TLS-config scope).

---

## 13. WP2 dependencies

WP2 must:

1. After `acceptor.accept`, read `peer_certificates()` from the rustls server connection.
2. Insert a trusted server-side extension (e.g. `PeerClientCertificate`) on every HTTP request for that connection.
3. Never trust caller-supplied certificate material.
4. Leave OptionalVerified TLS behavior intact.

**Do not start WP2 until explicitly authorized.**

---

## Final WP1 verdict

**`WP1_ACCEPTED_WITH_LIMITATIONS`**

OptionalVerified is implemented with real rustls evidence for missing/valid/invalid client certificates (including foreign CA, expiry, not-yet-valid, wrong EKU, and invalid signature), Phase 1 Required regression preserved, control-plane shared listener wired to OptionalVerified when a client CA is configured, and peer-certificate availability for WP2 demonstrated. Limitation: no Linux WP1 execution on this host’s WSL (no Rust toolchain).
