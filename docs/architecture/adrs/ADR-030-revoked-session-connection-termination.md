# ADR-030 — Revoked Session Connection Termination Policy

- **Status:** **Accepted with Conditions** (WP 2C.6.10-A — L-03 security disposition)
- **Date:** 2026-12-08
- **Traces to:** ADR-025, ADR-028 §2.5 (`DECISION-2C6-REVOKE-LIFECYCLE-01`), Gate 2C.6 L-03, WP 2C.6.9-C
- **Companion:** `docs/phase-2/GATE_2C_6_10_A_L03_SECURITY_DECISION_REPORT.md`

---

## 1. Context

Gate 2C.6 L-03 records that certificate revocation does not forcibly terminate existing TCP/TLS connections. WP 2C.6.9-C retained that limitation by design and proved request-level / cache enforcement. WP 2C.6.10 must formally choose whether immediate connection kill is a security requirement or whether request-level revocation enforcement is sufficient.

**Observed implementation (code inspection):**

| Stage | Behavior | Evidence |
| :--- | :--- | :--- |
| TLS handshake | Chain/sig/`notAfter` via rustls; **no** RUSTORA revocation at handshake | `tls.rs` `build_server_tls_config` |
| Peer identity | Leaf DER captured **once per TLS connection**, cloned onto each HTTP request | `server.rs` peer capture + `service_fn` |
| Worker HTTP | Middleware → `ClientCertAuthenticator::authenticate` → `RevocationLookup::status` **every request** | `worker_authz.rs`, `mtls_authn.rs` |
| Keep-alive | Socket may remain open; next protected request re-checks revoke → 401 | ADR-028 §2.5; Gate 2C.5 keep-alive peer reuse |
| In-flight request | May complete; no mid-request abort | ADR-028 §2.5 |
| gRPC | Loopback OIDC/RBAC per RPC; **not** worker mTLS revoke path | `grpc.rs`, CP `--grpc-bind` |
| Kill registry | **None** — no serial→connection map, no revoke-triggered `abort` | `server.rs`; WP9C report |
| Cache degrade | Never returns stale `NotRevoked`; point-get or deny | `EtcdRevocationCache::status` |

---

## 2. Threat model

| Scenario | Residual window | Mitigation under request-level policy |
| :--- | :--- | :--- |
| Compromised node with keep-alive | Until next protected request | Next request fail-closed on `status()` |
| Idle keep-alive after revoke | Socket open, no authorized work | No capability without a request; next request 401 |
| Long-running HTTP/2 / gRPC worker stream | N/A in current Phase 2 worker surface (watch routes are 501 stubs; gRPC not worker mTLS) | Future streams must re-check revoke or bound lease (condition) |
| In-flight request at revoke instant | May finish one authorized unit of work | Accepted; no mid-body abort required (ADR-028) |
| Stale cache / etcd partition | Point-get fallback or deny; never permissive stale NotRevoked | WP5/WP7/WP9C |
| Reconnect with revoked cert | New handshake + first request deny | T-REV-01 / WP4 |
| Multi-CP | Watch/point-get per instance | WP5 multi-cache; WP9C |

**Risk window:** authoritative etcd revoke → enforcement on existing sessions = **at most until the next protected HTTP request** on that connection (typically milliseconds under load; idle sockets hold no grant).

---

## 3. Alternatives

| Option | Verdict |
| :--- | :--- |
| **A — Immediate TCP/TLS termination** | Rejected for Gate 2C.6 / Phase 2 — requires identity→connection registry, multi-instance fan-out, H2/gRPC abort, DoS bounds; not implemented; ADR-028 already locked “TCP teardown not required” |
| **B — Request-level revocation enforcement** | **Selected** |
| **C — Hybrid** | Deferred — revisit if long-lived worker streams ship or product mandates mid-stream kill |

---

## 4. Decision — Option B

| ID | Decision |
| :--- | :--- |
| **CONN-01** | RUSTORA does **not** require forced TCP/TLS teardown on certificate revocation in Phase 2. |
| **CONN-02** | Every subsequent **protected** worker HTTP operation MUST re-authenticate including `RevocationLookup::status` (or equivalent authoritative check). Fail closed on Revoked / lookup unavailable. |
| **CONN-03** | Maximum revocation enforcement delay for worker HTTP = **next protected request** on the connection (no separate authorization lease that outlives a request). |
| **CONN-04** | Idle connections MAY remain open without granting access. |
| **CONN-05** | In-flight requests MAY complete; mid-request abort is not required. |
| **CONN-06** | Cache degradation MUST NOT yield stale `NotRevoked` (point-get or deny). |
| **CONN-07** | New connections presenting a revoked leaf MUST fail (handshake expiry/profile and/or first-request revoke check). |
| **CONN-08** | Future long-lived streams (HTTP/2 / gRPC worker) require an ADR amendment before shipping; they must either re-validate revoke periodically with a hard bound or actively cancel on revoke. |
| **CONN-09** | Claiming “immediate connection kill” without a registry + tests is forbidden. |

---

## 5. Failure / compatibility / observability

- **Failure:** revoke path unavailable → deny authn (existing fail-closed).
- **Compatibility:** aligns with ADR-028 §2.5; no OpenAPI change.
- **Rollback:** N/A (documents existing behavior).
- **Observability:** existing mTLS deny audits (`worker_mtls_denied:certificate_revoked`); durable audit when ADR-029 sink configured.

---

## 6. Test acceptance criteria

1. After revoke, **new** mTLS connection / first request → 401 (existing WP4).
2. After revoke on **same keep-alive TLS connection**, subsequent protected request → 401 (WP 2C.6.10 keep-alive test).
3. Multi-cache / degraded cache never permissive for revoked serial (WP5/WP7/WP9C).
4. Reconnect with revoked credentials denied.
5. No test may assert forced TCP teardown under this ADR.

---

## 7. Residual risks (explicitly accepted)

1. Compromised peer may keep an idle TLS socket open until OS/timeout close.
2. One in-flight request may complete after revoke is written.
3. No active kill of non-HTTP transports until CONN-08 amendment.

These are **RISK-ACCEPTED** for Phase 2 under Option B. L-03 implementation of socket kill remains **not implemented**; limitation tracking records **RISK-ACCEPTED** rather than falsely CLOSED as “TCP kill done.”

---

## 8. Status

**Accepted with Conditions** (CONN-08 future-stream bound). Principal Architect disposition for WP 2C.6.10-A.

---

## Review R1 — CONN-08 long-lived worker stream policy (2026-12-22) [Append-Only]

**Status:** Proposed review / Proposed amendment pointer. Historical §§1–8 above are **not rewritten**. ADR-030 remains **Accepted with Conditions**, Option B. L-03 remains RISK-ACCEPTED. This review does not claim TCP kill and does not reopen Option A.

CONN-08 still requires an ADR amendment before shipping long-lived worker streams. Current worker watch is a 501 stub (`worker_routes.rs`). Request-level revoke (CONN-02) remains the Gate 2C.6 behavior.

**Proposed (not approved):** ADR-037 drafts the CONN-08 amendment:

- Do not ship long-lived worker SSE/HTTP2/gRPC watch until ADR-037 is approved and the bound is implemented.
- Until then, watch stays 501; after Gate 2D, assignment delivery may use authenticated list polling.
- If a stream later ships: re-validate revoke ≤ 5 seconds fail-closed, or cancel on revoke.
- Idle TLS sockets remain RISK-ACCEPTED. No TCP-teardown claim.

ADR-037 is **Proposed**. It is not an Accepted amendment of ADR-030. No stream implementation is authorized by this review.

## Review R2 — ADR-037 architecture acceptance (2026-12-22) [Append-Only]

Historical Review R1 is retained. After the Phase 3 architecture approval, ADR-037 is **Accepted**. Long-lived worker streams remain unimplemented. ADR-030 remains **Accepted with Conditions**, Option B. Gate 2C.6 is unchanged. No stream implementation is authorized by this acceptance.
