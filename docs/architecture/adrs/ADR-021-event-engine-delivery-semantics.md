# ADR-021 — Phase 1 Event Engine Delivery Semantics, Ordering & Retry Policy

**Status:** Accepted (Phase 1)  
**Date:** 2026-12-04  
**Review Date:** Before Phase 3 Controllers & Phase 9 Outbox Projections  
**Owner:** Event Engine Engineer & Principal Architect  
**Traces to:** `02-SYSTEM-ARCHITECTURE.md` §2.2 & §4.2, `03-TECHNICAL-SPECIFICATIONS.md` §3 & §6

---

## 1. Context and Problem

Control-plane state mutations must emit structured, correlated resource change events with predictable delivery semantics, per-resource ordering guarantees, retry with exponential backoff, and consumer failure isolation without introducing an unvalidated external message broker (`02-SYSTEM-ARCHITECTURE.md` §4.3).

## 2. Considered Alternatives

1. **Fire-and-forget `tokio::sync::broadcast` channel:** Rejected. Silently drops events on slow consumers, provides no retry/backoff, and gives no visibility into consumer failures.
2. **Require Kafka or NATS in Phase 1:** Rejected. Violates `02-SYSTEM-ARCHITECTURE.md` §4.3 ("Introduce message brokers only where a measured requirement justifies them").
3. **In-process reliable `EventEngine` with per-partition ordering, bounded retry/backoff, and dead-letter sink (`crates/rustora-events`) (Selected):** Delivers durable-contract semantics, strict per-resource FIFO ordering, configurable retry/backoff, dead-letter isolation, and Prometheus telemetry while keeping the consumer interface broker-agnostic for future phases.

## 3. Decision and Rationale

- `DomainEvent` carries `event_id` (UUID), `correlation_id` (`x-request-id`), `timestamp` (`jiff::Timestamp`), `event_type` (`ResourceCreated`, `ResourceUpdated`, `ResourceDeleted`, `LeadershipAcquired`, `LeadershipLost`), `partition_key` (canonical resource key), `resource_version`, `api_group`, `kind`, `namespace`, `name`, and sanitized payload summary (never raw secrets).
- `EventConsumer` async trait returns `Result<()>` distinguishing transient vs. permanent failures.
- `RetryPolicy` specifies `max_attempts`, `initial_backoff`, `max_backoff`, and `backoff_multiplier`.
- **Ordering Guarantee:** For each registered consumer, events sharing the same `partition_key` are processed sequentially in publish order, while distinct partitions may be processed concurrently.
- **Failure Isolation & Dead-Lettering:** Consumer failures retry according to `RetryPolicy`; if all attempts fail, a `DeadLetterRecord` (original event, consumer name, attempt count, final error) is passed to the `DeadLetterSink` and recorded in `PlatformMetrics`, without blocking other consumers or failing the already-committed etcd write.

## 4. Consequences

### Positive
- Deterministic per-resource ordering, automated retries, and explicit dead-letter visibility without external broker operational burden in Phase 1.
- Clean seam for future etcd-watch-backed event replay and PostgreSQL outbox projection consumers.

### Negative
- In-process queues do not survive process crashes across restarts; durable replay across restarts is provided by `etcd` watch streams from last checkpointed `resource_version`.

## 5. Security and Operational Implications

- Secret resources MUST redact payload bodies before emitting `DomainEvent` records.
- Bounded queue capacities prevent unbounded memory growth under consumer stalls.

## 6. Validation Evidence

- Integration tests verify ordered per-key delivery, transient-failure retry & recovery with backoff, permanent-failure dead-lettering, multi-consumer isolation, and correlation ID propagation.

---

## Review R1 — Controllers before Phase 3 (2026-12-22) [Append-Only]

**Status:** Proposed review. Historical §§1–6 above are **not rewritten**. ADR-021 remains Accepted (Phase 1). Review Date already required a check before Phase 3 Controllers.

ADR-021 §4 already records that in-process queues do not survive process restart and that durable replay is provided by etcd watch from last checkpointed `resource_version`.

**Proposed (not approved)** under ADR-034:

- Event Engine may wake a controller.
- Event Engine is **not** authoritative state and **not** the recovery source after CP restart or compaction.
- Controllers recover with `list_page` then `watch(listRV+1)` from etcd.
- Controllers must not treat PostgreSQL or worker checkpoints as SoT.

No Event Engine code is changed by this review. No amendment to delivery semantics is proposed.
