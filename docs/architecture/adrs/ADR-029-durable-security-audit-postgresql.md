# ADR-029 — Durable Security Audit Persistence (PostgreSQL)

- **Status:** **Accepted with Conditions** (WP 2C.6.9-A — closes `UD-2C6-05` / Gate 2C.6 L-01 for remediation)
- **Date:** 2026-12-08
- **Traces to:** `ADR-007`, `ADR-008`, `ADR-016`, `ADR-020`, `ADR-026` (`UD-2C6-05`), Gate 2C.6 L-01
- **Companion:** `docs/phase-2/GATE_2C_6_9_A_DURABLE_AUDIT_REPORT.md`

---

## 1. Context

Gate 2C.6 shipped WP6 schema v1 audit events through `TracingAuditSink` only. That is observability emission, not durable commit, restart recovery, or integrity verification (`UD-2C6-05` / L-01).

Security-critical paths (enrollment, CA issuance, mTLS authn/authz, renew, revoke) already **fail closed** when `AuditSink::record` returns `Err`. A durable backend must preserve those contracts without becoming a competing authority for certificate validity or revocation (etcd remains SoT per ADR-007).

---

## 2. Alternatives considered

| Option | Verdict |
| :--- | :--- |
| Keep tracing-only | Rejected for L-01 closure |
| Append audit logs into **etcd** | Rejected — orchestration SoT must not become a high-volume compliance log; wrong query/retention model |
| Local file WORM only | Rejected as sole multi-CP enterprise store |
| External SIEM-only sink | Deferred — may fan-out later via `CompositeAuditSink` |
| **PostgreSQL append-only table** | **Accepted** — matches ADR-008 management/compliance metadata |

Driver selection for this path: **`sqlx`** (tokio + rustls). This narrows `UD-12` for durable audit only and does **not** claim full management-DB stack closure.

---

## 3. Decision

| ID | Decision |
| :--- | :--- |
| **AUDIT-DUR-01** | Authoritative durable audit persistence is **PostgreSQL**, not etcd and not tracing. |
| **AUDIT-DUR-02** | Production wiring uses `CompositeAuditSink(TracingAuditSink, PgAuditSink)`. Tracing remains non-authoritative observability. |
| **AUDIT-DUR-03** | Schema reuses WP6 `AuditEvent` v1 after `prepare_for_record` / redaction. Persist `content_sha256` over canonical JSON; optional `prev_hash` chain per writer instance for tamper evidence. |
| **AUDIT-DUR-04** | `audit_id` is the idempotency key (`INSERT … ON CONFLICT DO NOTHING` then verify presence). |
| **AUDIT-DUR-05** | App DB role is **append-only** for events (INSERT + SELECT). No UPDATE/DELETE grants for the runtime role. |
| **AUDIT-DUR-06** | Security-critical operations remain **fail-closed** on durable sink failure. No silent downgrade to tracing-only success. |
| **AUDIT-DUR-07** | Audit store is **never** consulted for certificate validity or revocation decisions. |
| **AUDIT-DUR-08** | Audit reads require explicit authorization (OIDC + RBAC). Unauthorized reads denied. |
| **AUDIT-DUR-09** | Retention default = retain-all in Phase 2. Purge is an explicit future admin operation, not automatic silent deletion. |

---

## 4. Failure semantics

| Condition | Behavior |
| :--- | :--- |
| Storage unavailable / timeout | `record` → `Err`; fail-closed callers abort |
| Duplicate `audit_id` | Idempotent success if existing row matches expected identity |
| Process crash mid-insert | Retry with same `audit_id` is safe |
| Corrupt / mutated row | Integrity verify fails; do not treat as trusted audit |
| Ambiguous commit | Caller retries; idempotent insert prevents duplicates |

Independent stores (etcd security state vs Postgres audit) are **not** claimed atomic across systems. Existing renew `IssuedPendingAudit` recovery and similar patterns remain the recovery model when state commits before audit.

---

## 5. Non-claims

- Not regulatory compliance certification
- Not hardware WORM / tamper-proof storage
- Not SIEM delivery or multi-region replication SLA
- Not a substitute for etcd revocation/enrollment authority

---

## 6. Consequences

- Control plane may require `RUSTORA_AUDIT_DATABASE_URL` when durable audit is enabled.
- `AuditSink::record` becomes async so durable I/O can await commit without nested runtime deadlocks.
- Integration tests must use real PostgreSQL (compose `postgres:17`).

---

## 7. Status

**Accepted with Conditions** for WP 2C.6.9-A. Conditions: non-claims in §5; etcd remains SoT; fail-closed preserved; sqlx choice scoped to audit path.
