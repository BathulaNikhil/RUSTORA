# RUSTORA — Phase 3 Risk Register

- **Date:** 2026-12-22
- **Source:** `59ae98a`
- **WP-P3-00:** Risks remain open. Proposed mitigations are not implemented. No residual risk is marked accepted by this package except the already RISK-ACCEPTED L-03 / ADR-030 Option B.
- **WP-P3-00A:** Metadata risks refined below.
- **WP-P3-01:** Core grammar, bounds, and helper mitigations implemented in `resource.rs`. API/CAS/RBAC residuals remain for later WPs.

| ID | Severity | Risk | Mitigation | Residual / approval |
| :--- | :--- | :--- | :--- | :--- |
| R-P3-01 | Critical | Treat untyped `/resources/workloads` as Phase 3 API; callers forge status | Typed APIs + live catalog cutoff implemented; remaining in-scope kinds mounted | Residual: Secret remains unmounted; Node remains disabled until Gate 2D |
| R-P3-02 | Critical | Kubernetes `Pod` / `/api/v1` before UD-01 | Native kinds only (OD-P3-01) | Honesty violation if ignored |
| R-P3-03 | Critical | Claim live NodeWorkload execution | Keep 501; sequence 2D–2F (OD-P3-04/20) | False Phase 2/3 exit |
| R-P3-04 | Critical | Worker identity from body/query/headers | Cert session only (ADR-025) | Stolen node key remains 2C residual |
| R-P3-05 | Critical | Worker A writes Worker B status | Self-scope + node_uid ownership | Compromised assigned node can lie about itself |
| R-P3-06 | Critical | Split-brain controllers | Leader-only sessions plus store-enforced election-key fencing and CAS (WP-P3-05); ReplicaSet child uniqueness proven in WP-P3-06 | Residual: lease TTL window remains |
| R-P3-07 | Critical | PostgreSQL workload SoT | etcd only | Forbidden |
| R-P3-08 | High | Unknown worker ops default to ListWorkloads | WP-P3-03 deny implemented | Residual: worker business handlers remain 501 until Gate 2D |
| R-P3-09 | High | Worker SSE without CONN-08 | OD-P3-14; poll interim | Revoked worker on open stream |
| R-P3-10 | High | Secrets in plaintext etcd | Default defer (OD-P3-08 / ADR-036 Proposed) | Needs explicit RISK-ACCEPT if included |
| R-P3-11 | High | Generation++ on status/label writes | OD-P3-10 | Controller hot loops |
| R-P3-12 | High | Hard delete ignores finalizers | WP-P3-01/04 | Future orphaned runtime |
| R-P3-13 | High | Controllers before metadata | WP-P3-01 first implementation | GC impossible |
| R-P3-14 | High | Event Engine as SoT | ADR-021 review | Lost events after crash |
| R-P3-15 | High | OpenAPI 200 on 501 routes | OD-P3-13 | Contract dishonesty |
| R-P3-16 | High | Open leftover gRPC bind under “Phase 3” label | OD-P3-12 keep loopback | Plaintext cross-node gRPC |
| R-P3-17 | High | Phase 2 security regression | Mandatory 2C.5/2C.6 suites | Gate 2C.6 status must not change |
| R-P3-18 | High | Agent depends on etcd/state | ADR-022 crate boundary | Trust boundary break |
| R-P3-19 | Medium | Truncated generic list | Phase 3 APIs paginate | Missed objects |
| R-P3-20 | Medium | Unauthenticated metrics cardinality | P2-LIM-09 isolation | Network-local observers |
| R-P3-21 | Medium | Explicit nodeName mis-assignment | Authorized operator; node must exist when 2D exists | Operator error |
| R-P3-22 | Medium | Tracing-only audit if PG URL unset | Document non-production | Same as Gate 2C.6 residual |
| R-P3-23 | Medium | Scope creep into scheduler/CNI/CSI | Exclusions in every WP | Later-phase leakage |
| R-P3-24 | Low | P2-LIM-04 documentation drift | Discovery records false execution claim | Reader confusion until corrected |
| R-P3-25 | Info | L-03 idle TLS after revoke | Carry RISK-ACCEPTED | Do not reopen Gate 2C.6 in Phase 3 |
| R-P3-26 | High | Treat Proposed ADRs as Accepted and start WP-P3-01 | Stop after WP-P3-00; wait for review | Process risk |
| R-P3-27 | High | Absorb Gates 2D–2H into Phase 3 | Ownership matrix in SCOPE | Boundary drift |
| R-P3-28 | Medium | Revise unimplemented Phase 2 NodeWorkload key plural without approval | ADR-032 Proposed; no persistence yet | Contract drift if ignored later |

## Metadata lifecycle risks (WP-P3-00A)

| ID | Likelihood | Impact | Risk | Mitigation | Owner / WP | Residual |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| R-P3-29 | Medium | High | Invalid or spoofed owner references | Core grammar + later existence/UID checks | WP-P3-01 / WP-P3-04 | Owner may not exist until API check lands |
| R-P3-30 | Medium | High | Cross-namespace ownership | Reject; no namespace field on OwnerReference | WP-P3-01 / WP-P3-04 | Compromised writer with valid same-ns refs |
| R-P3-31 | Medium | High | Multiple controller owners | At most one `controller=true` | WP-P3-01 | Dual writers before API authz |
| R-P3-32 | Medium | High | Finalizer deadlocks | Disallow adding finalizers after deletion starts; max 16 | WP-P3-04 | Stuck finalizer if owner never removes it |
| R-P3-33 | Medium | High | Unauthorized finalizer removal | API RBAC; core does not authorize | WP-P3-04 | Privileged operator error |
| R-P3-34 | Medium | High | Deletion races | CAS only; no clock-based last writer | WP-P3-04 | 409 retries |
| R-P3-35 | High | High | Generation drift | Spec-only increment helpers; API enforcement later | WP-P3-01 / WP-P3-04 | Generic REST still increments every PUT |
| R-P3-36 | Medium | High | Stale observedGeneration | Bound `0..=generation`; Ready rules later | WP-P3-01 / controllers | Stale `< generation` still possible by design |
| R-P3-37 | Medium | High | Legacy serialization incompatibility | Default missing fields; legacy fixtures | WP-P3-01 | Unknown future fields still accepted |
| R-P3-38 | Medium | High | Concurrent metadata mutations | CAS required on catalog writes | WP-P3-04 | Conflict retries |

## Security findings (added 2026-12-28)

| ID | Severity | Risk | Mitigation | Status |
| :--- | :--- | :--- | :--- | :--- |
| R-P3-39 | High | `P3-SEC-01`: a client-edited `continueToken` read objects from other namespaces on all nine typed catalog lists | Token must be a key of the authorized kind and namespace; `list_page` rejects keys outside its prefix | CLOSED 2026-12-28. Low and Info residuals F2 to F9 are listed in `PHASE_3_CROSS_NAMESPACE_AUTHORIZATION_SECURITY_REMEDIATION_REPORT.md` section 13 |

## Failure modes

| Failure | Security | Reliability |
| :--- | :--- | :--- |
| CP crash | No fail-open authn/revoke | etcd retains desired state; controllers relist |
| Leader failover | Old leader stops writes | New leader list+watch; no duplicate creates |
| etcd partition | 503 fail closed; no PG fallback | Workers must not invent desired state |
| Compaction | Revocation cache still fail-closed | Controllers relist |
| Worker disconnect | Revoked cert cannot report after reconnect | No Phase 3 reschedule |
| Orphan containers | Cleanup only managed labels | Gate 2F; not a Phase 3 claim |
