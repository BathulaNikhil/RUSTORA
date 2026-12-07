# RUSTORA — Gate 2C.6 Implementation Plan

- **Gate:** Gate 2C.6 — Certificate Lifecycle Management
- **Date:** 2026-12-07
- **Status:** **WP 2C.6.1 PROPOSED** (architecture lock); **WP 2C.6.2+ unauthorized**
- **Normative:** `ADR-026`, `GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md`, `GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- **Precondition:** Gate 2C.5 `GATE_2C_5_ACCEPTED_WITH_LIMITATIONS`

---

## 1. Scope lock

### In scope (Gate 2C.6 overall)
1. Certificate renewal HTTP + etcd transactions  
2. Worker local rotation / credential files  
3. Admin certificate revocation HTTP + typed `RevocationRecord`  
4. `EtcdRevocationCache` (list/watch/compaction/stale/fail-closed)  
5. Authenticator eligibility for rotation grace  
6. Expiry enforcement + re-enrollment recovery paths  
7. Lifecycle audit events (WP6 interfaces)  
8. Tests per acceptance matrix  

### Out of scope
| Item | Owner |
| :--- | :--- |
| Durable audit backend | Future ADR |
| Gate 2D register/heartbeat/workloads business | Gate 2D |
| Intermediate CA rotation ceremony changes | Ops + existing Gate 2C.1 |
| Vault/SPIRE | Phase 8 |
| Worker self-revoke (unless UD-2C6-01 accepted) | Decision pending |

### WP 2C.6.1 only (this authorization)
Documentation + ADR proposals. **No** handlers, cache, workers, or agent credential code.

---

## 2. Work packages (eight)

| WP | Title | Depends on | Authorization |
| :--- | :--- | :--- | :--- |
| **2C.6.1** | Architecture & decision lock | Gate 2C.5 | **Current — proposed** |
| **2C.6.2** | Typed `RevocationRecord` + enrollment previous-serial schema + migrations/compat | 2C.6.1 accepted | Pending |
| **2C.6.3** | Renew handler (mTLS) + etcd txn + audits | 2C.6.2 | Pending |
| **2C.6.4** | Worker agent key/cert files + renew client + atomic rotation | 2C.6.3 | Pending |
| **2C.6.5** | Admin revoke handler + enrollment `Revoked` wiring | 2C.6.2 | Pending |
| **2C.6.6** | `EtcdRevocationCache` + CP wiring + staleness policy | 2C.6.2 | Pending |
| **2C.6.7** | Grace supersession / expiry / re-enrollment recovery | 2C.6.3–2C.6.6 | Pending |
| **2C.6.8** | Cross-platform acceptance & Gate 2C.6 closure | All prior | Pending |

Gate 2C.7 (independent audit) remains separate if scheduled.

---

## 3. Crate ownership

| Change | Owner | Crate |
| :--- | :--- | :--- |
| `RevocationRecord`, eligibility helpers | Security | `rustora-security` |
| Renew/revoke services + etcd txns | Control Plane + Security | `rustora-api` |
| Cache watch | Control Plane | `rustora-api` (+ `rustora-state` watch) |
| CP wiring | Control Plane | `apps/rustora-control-plane` |
| Agent credentials | Infra / agent | `rustora-node-agent`, `apps/rustora-agent` |
| Tests | QA + Security | `tests/` |
| Docs/ADRs | Principal Architect + Security | `docs/` |

**ADR-022:** agent must not gain etcd / `rustora-state` edges.

---

## 4. Dependency graph

```text
2C.6.1 (lock)
    └─► 2C.6.2 (schema)
          ├─► 2C.6.3 (renew API) ──► 2C.6.4 (agent rotate)
          ├─► 2C.6.5 (revoke API)
          └─► 2C.6.6 (cache)
                └─► 2C.6.7 (grace/expiry/re-enroll)
                      └─► 2C.6.8 (gate close)
```

2C.6.5 and 2C.6.6 may proceed in parallel after 2C.6.2 if staffing allows; both require 2C.6.1 acceptance.

---

## 5. Definition of done (future Gate 2C.6 acceptance)

1. All Critical/High lifecycle threats evidenced with real etcd + rustls.  
2. Renew + revoke OpenAPI routes mounted and authorized correctly.  
3. Cache never returns stale `NotRevoked`; point-get fallback works.  
4. Revoked/expired/superseded serials cannot authenticate.  
5. Agent atomic rotation + crash recovery evidenced on Linux.  
6. Docs/matrices consistent with ADR-026.  
7. No durable-audit false claims; no production-ready / K8s conformance claims.

---

## 6. Stop condition (WP 2C.6.1)

After architecture, plan, matrix, and ADR-026 proposal:

**STOP.** Do not implement renew, revoke, cache, or agent credential replacement until **WP 2C.6.1 is accepted** and **WP 2C.6.2 is explicitly authorized**.
