# RUSTORA — Gate 2C.6 WP 2C.6.1 Architecture Decision Lock Report

- **Gate / WP:** Gate 2C.6 — WP 2C.6.1 Architecture and Decision Lock
- **Date:** 2026-12-07
- **Authority:** Gate 2C.5 `GATE_2C_5_ACCEPTED_WITH_LIMITATIONS`; Gate 2C.6 explicitly authorized for **WP 2C.6.1 only**
- **WP 2C.6.1 verdict:** **`WP_2C_6_1_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Deliverables produced

| Artifact | Path |
| :--- | :--- |
| Architecture | `docs/phase-2/GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md` |
| Implementation plan | `docs/phase-2/GATE_2C_6_IMPLEMENTATION_PLAN.md` |
| Test acceptance matrix | `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md` |
| ADR proposal | `docs/architecture/adrs/ADR-026-gate-2c6-certificate-lifecycle-decision-lock.md` |
| ADR index update | `docs/architecture/adrs/README.md` |
| Lifecycle doc pointer | `docs/phase-2/GATE_2C_CERTIFICATE_LIFECYCLE.md` (historical; keyspace note) |

**No implementation code** for renew, revoke, cache, or agent credential replacement was added (stop condition).

---

## 2. Locked proposals (ADR-026)

1. **KEYS-01** — Keep `security.rustora.io` keys  
2. **RENEW-01** — mTLS renew, fresh keypair, CA TTL, unique serial  
3. **OVERLAP-01** — Bounded dual-validity grace (default 300s) then irrevocable old-serial revoke  
4. **REVOKE-01** — Admin Bearer revoke; typed record; irreversible serial  
5. **CACHE-01** — Watch cache with no stale `NotRevoked`; point-get fallback  
6. **ROTATE-01** — Atomic worker file promote; Gate 2B perms  
7. **EXPIRY-01** — Expired cannot auth or renew; re-enroll via bootstrap  
8. **AUDIT-01** — WP6 interfaces; tracing-only durability preserved  

---

## 3. Unresolved decisions

| ID | Topic |
| :--- | :--- |
| UD-2C6-01 | Worker self-revoke |
| UD-2C6-02 | Policy-gated renew approval |
| UD-2C6-03 | Product default worker cert TTL |
| UD-2C6-04 | Explicit rotation-confirm RPC vs timer-only grace |
| UD-2C6-05 | Durable audit backend (out of Gate 2C.6) |

---

## 4. Exact source inspected

Listed in architecture §14 (security enrollment/CA/authn/audit, api enrollment_store/security_wiring/worker_*, state etcd/keyspace, node-agent state, control-plane main, OpenAPI, ADRs 020/023/025, Gate 2C.5 reports, existing lifecycle sketch, watch tests).

---

## 5. Security threat model

Captured in architecture §11 (CA/etcd/compaction/cache/concurrency/crash/audit/compromise/replay/multi-CP) with expected behavior, recovery, audit, and test mapping.

---

## 6. Limitations

1. Design-only; zero runtime lifecycle code in this WP.  
2. UD-2C6-* open.  
3. Historical `GATE_2C_CERTIFICATE_LIFECYCLE.md` still mentions `nodes.rustora.io` paths — normative docs now correct to `security.rustora.io`.  
4. Linux Agent-FS acceptance deferred to later WPs.

---

## 7. Next step

Await **explicit acceptance** of WP 2C.6.1 / ADR-026, then **explicit authorization** of WP 2C.6.2 (schema) before any coding.

**STOP.**
