# RUSTORA — Gate 2C.6.9-A Durable Audit Report

- **Date:** 2026-12-08
- **Normative:** ADR-029 (**Accepted with Conditions**), ADR-007/008, ADR-020, WP6 schema v1
- **Verdict:** **`WP_2C_6_9_A_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Architecture decision

Durable audit persistence is **PostgreSQL append-only** (`audit_events`), not etcd and not tracing. Tracing remains observability via `CompositeAuditSink(TracingAuditSink, PgAuditSink)`.

Non-claims: not regulatory compliance, not hardware WORM, not SIEM delivery.

## 2. Implementation

| Item | Path |
| :--- | :--- |
| ADR | `docs/architecture/adrs/ADR-029-durable-security-audit-postgresql.md` |
| Sink | `crates/rustora-api/src/audit_pg.rs` |
| Migration | `crates/rustora-api/migrations/audit/001_audit_events.sql` |
| Read API | `crates/rustora-api/src/audit_routes.rs` (`GET …/security/audit-events/{id}`) |
| CP wiring | `RUSTORA_AUDIT_DATABASE_URL` → Composite(Tracing, Pg) |
| Sink API | `AuditSink::record` is **async** (fail-closed await commit) |

## 3. Tests

Suite: `tests/tests/gate2c6_wp9a_durable_audit.rs` (requires `RUSTORA_TEST_DATABASE_URL`)

| Test | Intent | Ubuntu 24.04.1 |
| :--- | :--- | :--- |
| persist/retrieve/idempotent/integrity/redaction/concurrent | Real Postgres | **PASS** |
| storage down fail-closed | Bad URL connect Err | **PASS** |
| unauthorized read denied | `DenyAllAuthorizer` | **PASS** |

**Ubuntu result:** **3/3 PASS** (`--include-ignored`, Postgres `rustora_mgmt`). Windows host could not authenticate to the WSL Postgres listener on `127.0.0.1:5432` (separate TCP endpoint); durable evidence is Ubuntu-backed.

## 4. Limitation disposition

- **L-01:** **CLOSED WITH EVIDENCE** (Ubuntu real Postgres). Production must set `RUSTORA_AUDIT_DATABASE_URL`.
- Runtime without the URL remains tracing-only with an explicit warn (dev convenience only).

## 5. Changed files (A)

- ADR-029 + ADR index
- `audit.rs` (async sink), call-site awaits across security/api/tests
- `audit_pg.rs`, `audit_routes.rs`, migrations, CP wiring, Cargo deps (`sqlx`)
- `gate2c6_wp9a_durable_audit.rs`
