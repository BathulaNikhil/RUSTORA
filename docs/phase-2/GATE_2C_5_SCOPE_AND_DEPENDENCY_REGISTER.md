# RUSTORA — Gate 2C.5 Scope and Dependency Register

- **Date:** 2026-12-07
- **Status:** Frozen by WP0 (`ADR-025`)
- **Companions:** `GATE_2C_5_IMPLEMENTATION_PLAN.md`, `GATE_2C_IMPLEMENTATION_PLAN.md`, `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`

---

## 1. Responsibility split

| Concern | Gate 2C.5 | Gate 2C.6 | Gate 2D |
| :--- | :---: | :---: | :---: |
| OptionalVerified TLS + peer cert extensions | **Yes** | — | — |
| `ClientCertAuthenticator` + profile verify reuse | **Yes** | — | — |
| `IssuedCertificateRecord` directory lookup | **Yes** (temporary) | — | Migrates to Node registry |
| `RevocationLookup` trait + etcd point-get | **Yes** | Implements watch cache | — |
| Worker middleware + self-scope RBAC | **Yes** | — | — |
| Auth-gated OpenAPI stubs (5 routes) | **Yes** | — | Replaces stubs with business logic |
| Security audit for worker authn/authz | **Yes** | Extends for renew/revoke | — |
| `/credentials/renew` handler | Auth pattern may wrap later | **Yes** | — |
| `/credentials/revoke` admin handler | — | **Yes** | — |
| `EtcdRevocationCache` watch + compaction | — | **Yes** | — |
| Expiry / re-enrollment workflows | — | **Yes** | — |
| Worker-agent key/CSR/rotation client | — | **Yes** | Uses mTLS against CP |
| Register / heartbeat / workload semantics | Stub only | — | **Yes** |

**Explicit:** Gate 2C.5 **can authenticate** an eligible enrolled node (`Issued` enrollment + matching issued cert + not revoked) **without** implementing Gate 2D business operations.

---

## 2. Temporary certificate directory migration boundary

| Phase | Directory source | Notes |
| :--- | :--- | :--- |
| Gate 2C.5 | `IssuedCertificateRecord` + `EnrollmentRecord` | serial → name/uid; enrollment must be `Issued` |
| Gate 2D+ | Authoritative `Node` objects (+ issued cert linkage) | Must not change TLS peer extraction contract |
| Forbidden | Second parallel identity registry | Requires new ADR |

Create-only serial uniqueness and revocation `KeyNotExists` collision preservation from Gate 2C.3/2C.4 remain intact.

---

## 3. etcd keys (actual repository)

Via `EnrollmentStoreService` + `Keyspace` (`security.rustora.io`):

| Record | Key pattern |
| :--- | :--- |
| Issued certificate | `/rustora/v1/security.rustora.io/issuedcertificates/cluster/<serial_hex>` |
| Enrollment | `/rustora/v1/security.rustora.io/enrollments/cluster/<enrollment_id>` |
| Revocation | `/rustora/v1/security.rustora.io/revocations/cluster/<serial_hex>` |

---

## 4. Crate dependency isolation

| Crate | Gate 2C.5 role | Must not |
| :--- | :--- | :--- |
| `rustora-security` | TLS mode, `mtls_authn`, RBAC, audit types | Depend on `rustora-api` |
| `rustora-api` | server extensions, middleware, stubs, store wiring | Circular-depend on agent |
| `rustora-state` | etcd keyspace/store APIs | Gain worker-agent edges |
| `rustora-node-agent` / `apps/rustora-agent` | Untouched in 2C.5 | Depend on `rustora-state`, `etcd-client`, PostgreSQL (`ADR-022`) |

No circular dependencies among security ↔ api ↔ state.

---

## 5. gRPC

`--grpc-bind` remains loopback-only until Phase 3. Gate 2C.5 adds no external gRPC mTLS.

---

## 6. Authorization of downstream work

| Item | Status after WP0 |
| :--- | :--- |
| Gate 2C.5 WP1–WP7 | Requires explicit WP authorization |
| Gate 2C.6 | **Not authorized** |
| Gate 2D | **Not authorized** by Gate 2C.5 |
