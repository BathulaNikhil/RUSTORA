# RUSTORA — Gate 2C.5 WP2 Peer Certificate Implementation Report

- **Gate / WP:** Gate 2C.5 — WP2 Verified TLS Peer Certificate Extraction & Trusted Axum Propagation
- **Date:** 2026-12-07
- **Authority:** `WP0_ACCEPTED`, `WP1_ACCEPTED_WITH_LIMITATIONS`, `ADR-025`
- **WP2 verdict:** **`WP2_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Architecture inspected

| Artifact | Notes |
| :--- | :--- |
| `crates/rustora-api/src/server.rs` | TLS accept loop: `TlsAcceptor` → Hyper `service_fn` → Axum `Router::oneshot` |
| `crates/rustora-security/src/tls.rs` | WP1 OptionalVerified / Required builders (`rustls 0.23.48`) |
| `crates/rustora-api/src/tls.rs` | **Does not exist** — TLS lives in `rustora-security` |
| Axum / Hyper | `axum 0.8.9`, `hyper 1.13.0`, `tokio-rustls 0.26.6` |
| ADR-025 / Gate 2C.5 design docs / WP0–WP1 reports | Decision lock + TLS contract |

No second HTTP server. Plaintext `axum::serve` path unchanged (no peer certs).

---

## 2. TLS → Axum extraction point

After successful `acceptor.accept` in `serve_http`:

```text
tls_stream.get_ref().1.peer_certificates()
  → Option<&[CertificateDer]>
  → PeerClientCertificate::from_rustls_peer_certificates(...)
  → cloned into each HTTP request via req.extensions_mut()
```

Per-connection capture (once), then injected on every request served on that TLS connection. Before insert, any existing `PeerClientCertificate` extension is **removed** so layers cannot retain a forged value.

---

## 3. `PeerClientCertificate` type

- **Owner:** `rustora-security::tls` (exported from `rustora-security`)
- **Fields:** leaf DER (`Arc<[u8]>`), intermediate DERs (`Arc<[Arc<[u8]>]>`)
- **Construction:** `from_rustls_peer_certificates` only (documented trusted-server path)
- **Not** `Serialize` / `Deserialize`
- **Debug:** fingerprint + lengths only (no PEM / raw DER dump)
- **No private keys**
- Leaf = rustls first peer certificate; intermediates = remaining presented chain entries
- **Does not** parse CN / SPIFFE / node identity (WP3)

---

## 4. Trust and construction boundaries

| Rule | Status |
| :--- | :--- |
| Source = verified rustls connection only | Implemented |
| Headers / body / query never establish identity | Tested (forged headers) |
| Missing client cert → no extension | Tested |
| Invalid presented cert → handshake fail; no Axum 200 | Tested |
| No global mutable “current cert” | Per-connection local `Option` |

---

## 5. Request extension propagation

Hyper `service_fn` wraps Axum:

1. `remove::<PeerClientCertificate>()`
2. `insert(cert)` if present
3. `router.oneshot(req)`

OIDC/Bearer middleware and routes unchanged.

---

## 6. Header isolation

Verified with forged `X-Node-ID`, `X-Client-Cert`, `X-Forwarded-Client-Cert`, `Forwarded`:

- Without client cert → probe reports `absent`
- With valid cert → fingerprint matches TLS leaf (headers ignored)

---

## 7. Connection isolation

- Concurrent connections with distinct client certs → distinct fingerprints
- HTTP/1.1 keep-alive on one TLS connection → same fingerprint on both requests

---

## 8. Tests and actual results

Platform: Windows, `cargo 1.100.1` / `rustc 1.100.1`, toolchain `stable-x86_64-pc-windows-gnu`, locked deps. `rustls 0.23.48`.

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | 0 | PASS |
| `clippy -p rustora-core -p rustora-security -p rustora-api -p rustora-control-plane --all-targets --locked -- -D warnings` | 0 | PASS |
| `cargo deny check` | 1 | **advisories FAILED** (pre-existing `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`; bans/licenses/sources ok; **no Cargo.lock change in WP2**) |
| `cargo test -p rustora-security --lib --locked` | 0 | **38 passed**; 0 failed; 0 ignored |
| `cargo test -p rustora-api --lib --locked` | 0 | **13 passed** |
| `cargo test -p rustora-integration-tests --test gate2c5_wp2_peer_certificate --locked` | 0 | **8 passed**; 0 failed; 0 ignored |
| `cargo test -p rustora-integration-tests --test control_plane_api_security_events tls_mtls_http_server --locked` | 0 | **1 passed** (Required-mode regression) |

### WP2 integration coverage (`gate2c5_wp2_peer_certificate`)

| Test | Maps to | Result |
| :--- | :--- | :---: |
| `wp2_valid_client_cert_propagates_peer_extension` | A | PASS |
| `wp2_missing_client_cert_has_no_peer_extension` | B | PASS |
| `wp2_foreign_ca_client_cert_never_reaches_axum` | C | PASS |
| `wp2_forged_identity_headers_do_not_create_peer_extension` | D | PASS |
| `wp2_concurrent_connections_isolate_peer_certificates` | E | PASS |
| `wp2_http_keepalive_reuses_same_peer_certificate` | F | PASS |
| `wp2_required_mode_rejects_anonymous_and_accepts_valid` | G | PASS |
| `wp2_graceful_shutdown_drains_tls_probe_server` | H (shutdown) | PASS |

Connection timeout / semaphore limits were **not** load-tested in WP2 (code paths preserved unchanged aside from extension injection). Full workspace `cargo test --workspace` not claimed.

---

## 9. Platform limitations

| Platform | Status |
| :--- | :--- |
| Windows (gnu) | **Verified** |
| Ubuntu WSL | **Not verified** — no `cargo`/`rustc` in WSL |

---

## 10. Files changed

| File | Change |
| :--- | :--- |
| `crates/rustora-security/src/tls.rs` | `PeerClientCertificate` + unit test |
| `crates/rustora-security/src/lib.rs` | Export type |
| `crates/rustora-api/src/server.rs` | Extract + inject trusted extension |
| `tests/tests/gate2c5_wp2_peer_certificate.rs` | **New** real TLS→HTTP probe suite |
| `docs/phase-2/GATE_2C_5_WP2_PEER_CERTIFICATE_IMPLEMENTATION_REPORT.md` | This report |
| `docs/phase-2/GATE_2C_5_IMPLEMENTATION_PLAN.md` | WP2 status |
| `docs/phase-2/GATE_2C_5_TEST_ACCEPTANCE_MATRIX.md` | Propagation evidence notes |
| `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md` | WP2 status / G2C-SEC-05 note |

No Gate 2C.6 / WP3 authenticator / worker routes / etcd lookup.

---

## 11. Remaining risks

1. Linux WP2 re-run pending Rust toolchain.
2. `cargo deny` advisories failing on pre-existing RUSTSEC entries (not introduced by WP2).
3. Application-level node authentication still absent until WP3 — possession of `PeerClientCertificate` is **not** worker authorization.
4. Probe route `/__gate2c5_wp2_peer_probe` exists only in tests (not mounted on production `build_router`).

---

## 12. WP3 dependencies

WP3 must:

1. Read `Option<PeerClientCertificate>` from Axum extensions only.
2. Run `verify_node_certificate_der` / Gate 2C identity contract.
3. Resolve `IssuedCertificateRecord` + enrollment eligibility + fail-closed `RevocationLookup`.
4. Produce `AuthenticatedNodeSession` / `PrincipalKind::WorkerNode`.
5. Never treat headers/body as identity; never treat bare TLS extension as authorization without those checks.

**Do not start WP3 until explicitly authorized.**

---

## Distinction (required)

- **WP1/WP2:** Transport verification + trusted request context for peer DER.
- **WP3+:** Certificate profile validation, directory lookup, revocation, worker principal, self-scope authz.

---

## Final WP2 verdict

**`WP2_ACCEPTED_WITH_LIMITATIONS`**

Real rustls TLS → Axum `PeerClientCertificate` propagation is demonstrated on Windows with valid/missing/invalid certs, header isolation, connection isolation, keep-alive reuse, Required-mode regression, and graceful shutdown. Limitations: no Linux re-run; pre-existing `cargo deny` advisories; WP3 authentication not implemented.
