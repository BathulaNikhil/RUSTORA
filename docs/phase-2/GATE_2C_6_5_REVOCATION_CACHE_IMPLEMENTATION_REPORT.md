# RUSTORA — Gate 2C.6 WP 2C.6.5 Revocation Cache Implementation Report

- **Gate / WP:** Gate 2C.6 — WP 2C.6.5 Revocation Cache / etcd Watch
- **Date:** 2026-12-07
- **Normative:** `ADR-026` (`PROPOSAL-2C6-CACHE-01`), `ADR-028` (schema/authz unchanged), architecture §8
- **Verdict:** **`WP_2C_6_5_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Executive summary

Each control-plane instance runs an `EtcdRevocationCache` that:

1. Takes an authoritative revision-pinned prefix snapshot of `security.rustora.io/revocations/`.
2. Starts an etcd watch at `snapshot_revision + 1` (gap-free handoff via `StateStore::list_page` + `watch`).
3. Applies Put events idempotently; treats unexpected Deletes as consistency violations (preserve entries, degrade).
4. Serves `NotRevoked` **only** when `Healthy` and fresh; otherwise falls back to etcd point-get and fails closed on lookup errors.

Real etcd 3.5.17 + rustls/mTLS evidence passed on Windows and Ubuntu 24.04.1. WP 2C.6.6–2C.6.8 were **not started**.

---

## 2. Source → implementation mapping

| Source | Mapping |
| :--- | :--- |
| ADR-026 CACHE-01 | `EtcdRevocationCache: RevocationLookup` with healthy-only cached `NotRevoked` |
| Architecture §8 | States `Initializing/Healthy/Degraded/Resynchronizing/Stopped`; max stale 30s |
| Key namespace | `/rustora/v1/security.rustora.io/revocations/cluster/{serial}` (v1 grace + v2 admin) |
| Issued certs / revokeops | Unchanged; cache watches revocations prefix only |
| `StateStore::watch` | Existing compaction → `FailedPrecondition` + `compact_revision` |
| Gap-free snapshot | New `list_page` with pinned revision + pagination |
| `ClientCertAuthenticator` | Uses cache as `RevocationLookup` via `security_wiring` |
| CP lifecycle | `start()` after CA wiring; `stop()` on shutdown |
| Metrics | Bounded `rustora_revocation_cache_*` (no serial/node labels) |

### Current key formats (unchanged)

| Record | Key |
| :--- | :--- |
| v1 grace / v2 admin revocation | `…/security.rustora.io/revocations/cluster/{serial_hex}` |
| Issued certificate | `…/security.rustora.io/issuedcertificates/cluster/{serial_hex}` |
| Revoke idempotency | `…/security.rustora.io/revokeoperations/cluster/{operationId}` |

Authn authority remains **key presence**. Malformed payloads never map to `NotRevoked`.

---

## 3. Cache state machine

| State | Cached `NotRevoked` | Behavior |
| :--- | :---: | :--- |
| `Initializing` | no | Snapshot in progress; point-get |
| `Healthy` | yes if fresh | Watch connected; last sync ≤ `max_stale_secs` |
| `Degraded` | no | Disconnect / overflow / unexpected delete; point-get |
| `Resynchronizing` | no | Compaction recovery snapshot; point-get |
| `Stopped` | no | Supervisor down; point-get |

---

## 4. Snapshot / watch handoff

1. Mark `Initializing` (or keep `Resynchronizing`).
2. `list_page(prefix)` first page → capture `revision = R`.
3. Continue pages with `revision=R` and `continue_after_key` until `more=false`.
4. Validate keys/payloads; insert presence entries (v1/v2/malformed kinds).
5. `watch(prefix, start=R+1)`.
6. On successful open → `Healthy`, touch `last_sync_at`.

Incomplete/partial snapshots never mark Healthy. Page revision drift fails closed.

**Revision note:** etcd revisions are cluster-global. Non-contiguous event revisions on a prefix watch are expected and are **not** treated as gaps. Applied revision never regresses per serial; older out-of-order Puts are ignored.

---

## 5. Compaction recovery

Watch cancel with `compact_revision` → `Resynchronizing` → full relist → new watch → `Healthy`. During recovery, authentication uses point-get only.

---

## 6. Reconnect / retry

Supervisor loop: exponential backoff with jitter (`initial_backoff_ms`…`max_backoff_ms`), single task, cancellation-aware, no duplicate workers. Disconnect → `Degraded` immediately (no stale `NotRevoked`).

---

## 7. Multi-control-plane

Each instance owns independent snapshot/watch/health. Propagation is via etcd. Verified with two caches on one etcd (`t_cache_multi_instance_propagation`).

---

## 8. Authentication fallback

```
if Healthy && fresh:
  in_set ? Revoked : NotRevoked
else:
  point-get(serial) → Revoked | NotRevoked | Err(fail closed)
```

No second authn path; Gate 2C.5 self-scope and 2C.6.4 revoke RBAC unchanged.

---

## 9. Bounded memory / performance

| Knob | Default |
| :--- | ---: |
| `max_entries` | 100_000 |
| `list_page_size` | 1_000 |
| `max_stale_secs` | 30 |
| Watch channel (store) | 256 |

Overflow → `Degraded` + point-get (never silently drop events while claiming Healthy). Lookup O(1) hash map under `RwLock`; network I/O not held across cache locks on the Healthy path. Snapshot/watch run on a dedicated supervisor task.

---

## 10. Metrics / logs

Gauges/counters: state, applied revision, watch connected, entries, reconnects, compaction recoveries, snapshot failures/duration, event failures, point-get fallbacks/failures, fail-closed. Structured tracing on handoff, degrade, compaction — no PEMs/tokens/serials as metric labels.

---

## 11. Files created / modified

### Created
- `crates/rustora-api/src/revocation_cache.rs`
- `tests/tests/gate2c6_wp5_revocation_cache.rs`
- `docs/phase-2/GATE_2C_6_5_REVOCATION_CACHE_IMPLEMENTATION_REPORT.md`

### Modified
- `crates/rustora-state/src/{store,etcd,lib}.rs` — `ListOptions` / `ListPage` / `list_page`
- `crates/rustora-observability/src/metrics.rs` — cache metrics
- `crates/rustora-api/src/{lib,security_wiring,enrollment_store}.rs`
- `apps/rustora-control-plane/src/main.rs` — start/stop cache
- `tests/tests/gate2c5_wp7_control_plane_wiring.rs`
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md`

---

## 12. Test evidence

### Windows (`1.100.1-x86_64-pc-windows-gnu`, etcd **3.5.17**)

| Command / suite | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | PASS |
| `cargo deny check` | PASS |
| `rustora-api --lib` | **26 passed** (incl. 5 cache unit) |
| `rustora-security --lib` | **56 passed** |
| `gate2c6_wp5_revocation_cache --include-ignored` | **4/4 PASS** (real etcd + mTLS) |
| WP2 renew / WP3 rotation / WP4 revoke regressions | **PASS** |

### Ubuntu **24.04.1 LTS** (WSL, rustc 1.100.1, etcd **3.5.17**)

| Suite | Result |
| :--- | :--- |
| fmt / clippy (scoped crates + integration tests) | PASS |
| `rustora-api --lib` | PASS |
| `gate2c6_wp5_revocation_cache --include-ignored` | **4/4 PASS** |

### Integration cases executed
- Snapshot + watch + mTLS accept then revoke deny
- Two-instance propagation + stopped instance point-get
- Compaction old-watch error + continued Revoked
- Degraded/Stopped point-get + metrics hygiene

Ignored by default under workspace test; executed with `--include-ignored` against live etcd (not counted as pass when skipped).

---

## 13. Remaining limitations

1. Cache is derived state — etcd remains SoT; Healthy window still bounded by `max_stale_secs`.
2. `max_entries` overflow degrades to point-get (intentional fail-closed).
3. Unexpected Delete cannot remove revocation presence from cache; requires resync.
4. Tracing-only audit durability (`UD-2C6-05`) unchanged.
5. Not every adversarial bullet has a dedicated named test; covered by protocol + core suites.
6. WP 2C.6.6 expiry/re-enrollment, 2C.6.7 consolidated adversarial, 2C.6.8 final acceptance **not started**.
7. ADR-027 remains **Proposed**.

---

## 14. Explicit non-claims

- WP 2C.6.6 / 2C.6.7 / 2C.6.8 — **not started**
- Durable audit backend — **not started**
- Confirmation RPC / ADR-027 acceptance — **not done**
- Schema/RBAC redesign — **not done**

---

## 15. Final verdict

**`WP_2C_6_5_ACCEPTED_WITH_LIMITATIONS`**
