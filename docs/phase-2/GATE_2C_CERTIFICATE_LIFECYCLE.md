# RUSTORA — Gate 2C Certificate Lifecycle, Rotation & Revocation

- **Status:** Historical lifecycle sketch — **superseded for Gate 2C.6 normative design by** `GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md` + `ADR-026` (keyspace corrected to `security.rustora.io`; overlap/cache contracts refined)
- **Owner:** Security Engineer & Principal Architect
- **Traces to:** `ADR-020`, `ADR-023`, `ADR-026`, `crates/rustora-security/src/tls.rs`

---

## 1. Certificate Profiles & Validity Windows

| Certificate Tier | Algorithm | PathLen / CA | EKU | Default TTL | Configurable Test TTL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cluster Root CA** | ECDSA P-256 (`SHA-256`) | `CA=true, pathLen=1` | N/A (`KeyCertSign`, `CRLSign`) | 10 years | Yes |
| **Node Issuing Intermediate CA** | ECDSA P-256 (`SHA-256`) | `CA=true, pathLen=0` | `ClientAuth` | 1 year | Yes |
| **Control-Plane Server TLS Cert** | ECDSA P-256 (`SHA-256`) | `CA=false` | `ServerAuth` | 90 days | Yes |
| **Worker Node Client Cert** | ECDSA P-256 (`SHA-256`) | `CA=false` | `ClientAuth` ONLY | 24 hours (`86400s`) | Down to `2s` for real expiry tests |

- **Clock-Skew Backdate:** Every issued worker certificate sets `not_before = now - 60s` (configurable down to `0s` in tests) to tolerate minor NTP drift without breaking newly enrolled nodes.
- **Unique Serial Generation:** Every issued certificate uses a CSPRNG 128-bit positive integer serial number (stored as lowercase hex) so renewal always produces a distinct revocable serial.

---

## 2. Automated Rotation & Renewal Protocol

### 2.1 Renewal Threshold
- Reuses `rustora_security::tls::inspect_certificate_pem()` / `CertificateLifecycle` to compute remaining lifetime fraction.
- Worker renewal loop wakes on a bounded cadence (default every `60s`, or `ttl / 10` for short-TTL test certs) and initiates renewal once elapsed lifetime reaches **`>= 70%`** of total validity (i.e., `<= 30%` remaining).

### 2.2 Zero-Downtime Atomic Rotation on Worker
1. Generate a **fresh ECDSA P-256 keypair** and fresh PKCS#10 CSR (key rotation on every renewal — no static key reuse across renewals!).
2. Write the candidate key atomically (`0600`) to `node-key.next.pem`.
3. Submit `POST /api/v1alpha1/nodes/{name}/credentials/renew` over the **existing active mTLS connection** with `{ nodeUid, csrPem }`.
4. Control plane validates:
   - Peer certificate is valid, non-expired, and **NOT revoked** in `EtcdRevocationCache`.
   - `cert.node_name == {name}` AND `cert.node_uid == req.node_uid`.
   - New CSR self-signature and claims pass all CSR validation rules.
   - Signs new leaf certificate with a fresh `serial_hex`, updates active `cert_serial_hex` in `etcd` via CAS, emits `AuditEvent(renew, old_serial, new_serial)`, and returns `{ certChainPem, caBundlePem, serialHex, expiresAt }`.
5. Worker verifies the returned certificate chain locally (matches `node-key.next.pem` public key, valid `CN` and `SAN`, chains to `ca-bundle.pem`, `not_after > current_not_after`).
6. Worker atomically installs the new credential pair (`node-key.next.pem` -> `node-key.pem` and temp cert -> `node-cert.pem`, both `fsync`ed with parent-dir `fsync`), updates `agent-checkpoint.json` `cert_serial_hex`, and hot-swaps the `reqwest` mTLS client via `ArcSwap` / `RwLock`.
7. **Crash-Safe Rollback:** If the worker crashes before step 6 finishes, the previous still-valid `node-key.pem` + `node-cert.pem` remain intact on disk; on restart, the worker cleans up stale `*.next.pem` files and retries renewal cleanly.

### 2.3 Expiry Behavior (Missed Renewal Window)
- If a worker is offline long enough that its certificate expires (`now > not_after`):
  - Control plane rejects all mTLS requests immediately (`rustls` / `ClientCertAuthenticator` -> `401 Unauthenticated` + `Denied` audit event).
  - Expired credentials **CANNOT** call `/credentials/renew` (no grace-period bypass for expired certs!).
  - Worker marks local readiness unhealthy (`identity_expired`), logs an explicit `ERROR` event, and requires operator-authorized re-enrollment with a new single-use bootstrap token.

---

## 3. Immediate Revocation Architecture (`EtcdRevocationCache`)

### 3.1 Revocation Issuance
1. OIDC-authorized admin calls `POST /api/v1alpha1/nodes/{name}/credentials/revoke` with `{ serialHex?, reason }`.
2. If `serialHex` is omitted, control plane resolves the node's current active `serial_hex` from `etcd`.
3. Control plane writes `/rustora/v1/nodes.rustora.io/revocations/cluster/<serial_hex>` in `etcd` and updates the enrollment/node record to `Revoked` via atomic `etcd` transaction.
4. Emits `AuditEvent(revoke, node_name, serial_hex, reason)`.

### 3.2 Multi-Instance Watch Synchronization & Compaction Recovery
Every control-plane instance runs a background `EtcdRevocationCache` supervisor:
1. **Startup Sync (Fail-Closed):** Lists `/rustora/v1/nodes.rustora.io/revocations/` from `etcd`, populates an in-memory `RwLock<HashSet<String>>`, records `synced_revision`, and sets `initialized = true`. Until `initialized == true`, all mTLS worker requests fail closed (`503 Service Unavailable`).
2. **Continuous Watch:** Watches `/rustora/v1/nodes.rustora.io/revocations/` starting at `synced_revision + 1` and updates the in-memory set immediately on `Put`/`Delete`.
3. **Compaction & Disconnect Recovery:**
   - If `etcd` returns a compaction error (`compact_revision` structured detail from Phase 1 `rustora-state`), the supervisor immediately performs a full `list` relist and restarts watch from the new revision.
   - If `etcd` becomes unreachable for longer than `revocation_cache_max_stale_secs` (default `30s`), the cache flips `healthy = false` and **fails closed** on mTLS authentication until `etcd` reconnects and resyncs!

---

## 4. Failure Recovery & Revocation Scenarios Matrix

| Scenario | Expected System Behavior | Verification Target |
| :--- | :--- | :--- |
| **Worker crashes mid-enrollment (before receiving cert)** | Bootstrap token is already consumed in `etcd` (no replay); local key remains `0600`; operator approves or issues fresh token; zero corrupted state. | Gate 2C recovery test |
| **Worker crashes mid-renewal (after `/renew`, before atomic swap)** | Previous unexpired cert remains valid on disk; on restart worker retries `/renew` cleanly and replaces credential atomically. | Gate 2C renewal recovery test |
| **Control plane restarts during active cluster operation** | Re-hydrates `EtcdRevocationCache` from `etcd` before accepting mTLS traffic; previously revoked certs remain rejected immediately after restart. | Gate 2C restart + revocation test |
| **`etcd` compaction occurs while revocations are watched** | `EtcdRevocationCache` catches `compact_revision`, executes full relist, and retains 100% of revocations without dropping watch updates. | Gate 2C compaction test |
| **Compromised worker cert revoked while connection is idle or active** | Subsequent HTTP request on new or pooled TLS connection fails immediately with `401 Unauthenticated` + `Denied` audit event (even if TLS session was already established!). | Gate 2C immediate revocation test |
| **Expired certificate presented** | Rejected at TLS/authenticator layer with `401 Unauthenticated`; `/renew` denied; requires fresh bootstrap enrollment. | Gate 2C short-TTL expiry test |
| **Wrong-CA or self-signed certificate presented** | Rejected at `rustls` `WebPkiClientVerifier` TLS handshake before reaching HTTP handlers. | Gate 2C untrusted-CA test |
