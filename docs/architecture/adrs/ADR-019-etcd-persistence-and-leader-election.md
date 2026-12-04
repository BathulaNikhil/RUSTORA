# ADR-019 — Authoritative etcd v3 Persistence, Concurrency, Watch & Leader Election

**Status:** Accepted (Phase 1)  
**Date:** 2026-12-04  
**Review Date:** Before Phase 7 HA/DR certification (`UD-06`)  
**Owner:** Principal Architect, State Management Engineer, Reliability Engineer  
**Traces to:** ADR-007, ADR-008, `03-TECHNICAL-SPECIFICATIONS.md` §4.1

---

## 1. Context and Problem

RUSTORA designates `etcd` as the sole authoritative store for cluster orchestration state (`ADR-007`). Phase 1 requires real `etcd` v3 connectivity, CRUD with optimistic concurrency, atomic transactions, watch streams with compaction awareness, timeout/retry policies, connection failure handling, and multi-instance etcd lease-based leader election preventing split-brain.

## 2. Considered Alternatives

1. **In-memory store or SQLite fallback in production:** Rejected. Violates `ADR-007` and engineering prohibition on mock/fake production paths.
2. **Direct hand-rolled gRPC stubs for etcd v3:** Rejected. High maintenance burden for lease keep-alive streams, watch multiplexing, and cluster failover.
3. **`etcd-client` v0.21 (`tls-ring`) against official upstream `etcd` v3.5.17 (Selected):** Mature MIT/Apache-2.0 Rust etcd v3 client with pure-Rust TLS (`ring`), full Txn/Watch/Lease/Maintenance APIs, validated against real upstream `etcd v3.5.17`.

## 3. Decision and Rationale

### Persistence & Concurrency (`crates/rustora-state/src/etcd.rs`)
- Use `etcd-client 0.21.1` with configurable `EtcdConfig` (endpoints, connect timeout, request timeout, retry count, exponential backoff bounds, optional TLS/mTLS certs).
- **Create (`CompareAndSwap::MustNotExist`):** Atomic etcd `Txn` with `Compare::create_revision(key, Equal, 0)`. Conflict returns `ErrorCode::AlreadyExists` (HTTP `409`).
- **Update (`CompareAndSwap::ExpectedVersion(rv)`):** Atomic etcd `Txn` with `Compare::mod_revision(key, Equal, rv)`. Stale version returns `ErrorCode::Conflict` (HTTP `409`).
- **Delete:** Atomic etcd `Txn` verifying `mod_revision == expected_version` (or key existence when `expected_version == 0`). Missing key returns `ErrorCode::NotFound` (`404`); concurrent update returns `ErrorCode::Conflict` (`409`).
- **Multi-key Transactions:** `StateStore::transact` executes atomic multi-condition/multi-operation etcd transactions (`CompareAndSwap` checks + puts/deletes).
- **Watch Streams:** `EtcdWatchStream` streams `WatchEvent`s starting at `start_revision`, explicitly translating etcd compaction cancellations into `ErrorCode::FailedPrecondition` carrying the compacted revision so consumers trigger relist recovery.
- **Health Probe:** `EtcdStateStore` implements `rustora_observability::HealthCheck`, verifying real etcd connectivity via `status`/quorum health check and updating etcd connectivity metrics.

### Leader Election (`crates/rustora-state/src/election.rs`)
- Uses etcd `Lease` (`lease_grant(ttl_secs)`) + active `lease_keep_alive` renewal loop (`ttl / 3` interval).
- Acquisition uses an atomic etcd `Txn` on `/rustora/v1/coordination/leaders/<election_name>` comparing `create_revision == 0`; on success writes JSON `LeaderRecord { holder_id, lease_id, acquired_at }` bound to the lease.
- **Split-brain prevention:** Exposes a monotonic fencing token (`LeaderLease { holder_id, lease_id, revision }`) and revokes local leadership immediately if keep-alive fails, lease TTL expires, or etcd reports a different holder.
- **Followers:** Watch the election key and immediately attempt acquisition when the leader key is deleted or expires.
- **Graceful abdication:** On shutdown, the leader calls `lease_revoke` so standby followers promote immediately without waiting for TTL expiry.

## 4. Consequences

### Positive
- Real quorum-backed durability, linearizable reads, atomic CAS, and proven split-brain fencing.
- Zero dual-write dependency on PostgreSQL.

### Negative
- Integration tests require a real running `etcd` process; CI and developer workstations must launch `etcd` (via Docker Compose or native binary).

## 5. Security and Operational Implications

- `EtcdConfig` supports client/peer TLS and mTLS paths via `rustora-core::TlsConfig`; production 3-/5-member topology, encryption at rest, and quorum-loss runbooks remain tracked under `UD-06`.

## 6. Validation Evidence

- Verified against a live `etcd v3.5.17` server covering CRUD, concurrent CAS conflicts, multi-key transactions, watch streams, unreachable-endpoint failure handling, and multi-instance leader election failover.
