# RUSTORA — Phase 3 Dependency Register

- **Date:** 2026-12-22
- **Source:** `59ae98a`
- **WP-P3-00:** Proposed ADR-031..037 recorded. Dependencies below remain open until user approval and later WPs.
- **WP-P3-00A:** ADR-035 contract refined.
- **WP-P3-01:** ADR-035 Accepted for WP-P3-01. Core metadata implementation delivered. Later WPs remain unauthorized.

| ID | Dependency | Current state | Phase 3 impact | Required action |
| :--- | :--- | :--- | :--- | :--- |
| DEP-P2-2C6 | Gate 2C.6 | ACCEPTED_WITH_LIMITATIONS | Entry baseline | Do not change status |
| DEP-P2-L03 | ADR-030 Option B | RISK-ACCEPTED | Carry forward; CONN-08 | Do not claim TCP kill |
| DEP-P2-L05 | Workspace validation | CLOSED | Host gates remain mandatory | Re-run after implementation WPs |
| DEP-P2-L06 | Background cert renewal | Absent | Long-running workers inherit | Operators drive renew |
| DEP-P2-L07 | Lost checkpoint | Admin revoke | Node reassignment | Preserve |
| DEP-P2-2D | Register/heartbeat/NodeHealth | NOT STARTED; routes 501 | Live node inventory and worker consume | Phase 2 close-out; not a Phase 3 WP |
| DEP-P2-2E | CRI containerd client | Trait stub only | Image pull observation | Phase 2 close-out; not absorbed |
| DEP-P2-2F | Container lifecycle | Absent | Live execution/probes/orphans | Phase 2 close-out; not absorbed |
| DEP-P2-2G | Host telemetry | Types only | Pressure eviction | Do not fake; Phase 2 |
| DEP-P2-2H | Multi-node reliability | NOT STARTED | Multi-node worker evidence | Phase 2; later |
| DEP-P2-LIM01 | gRPC loopback | Guard in `main.rs` | Leftover transport | OD-P3-12 Proposed keep loopback |
| DEP-P2-LIM02 | CNI | Absent | Host/default networking | Phase 5 |
| DEP-P2-LIM03 | CSI | Absent | No real volumes | Phase 6 |
| DEP-P2-LIM04 | Scheduler / NodeWorkload execution claim | Scheduler Phase 4; execution missing | Explicit nodeName only | Honesty; no scoring |
| DEP-P2-LIM08 | Linux-only agent runtime | By design | CRI tests Ubuntu only | Windows still workspace-validates |
| DEP-P2-LIM09 | Unauthenticated /metrics /healthz /readyz | Open | Do not add secret labels | Network isolation |
| DEP-UD-01 | Kubernetes version/API matrix | OPEN | Blocks K8s APIs | Native only (OD-P3-01/19) |
| DEP-UD-02 | OS matrix | OPEN | Ubuntu 24.04 Phase 2/3 Linux target | No RHEL claim |
| DEP-UD-03 | Runtime matrix | OPEN | containerd path incomplete | No CRI-O claim |
| DEP-UD-06 | etcd ops | OPEN | Watch/compaction recovery required | Real etcd 3.5.17 tests |
| DEP-UD-08 | Workload identity | OPEN | Workload identity later | Phase 8 |
| DEP-UD-11 | CP packaging | OPEN | Co-located controllers Proposed | OD-P3-06 |
| DEP-UD-13 | Protobuf governance | OPEN | `node.proto` uncompiled | Compile only when served |
| DEP-P4 | Scheduler | Not started | No placement scoring | Phase 4 |
| DEP-P5 | Networking | Not started | No Services/DNS | Phase 5 |
| DEP-P6 | Storage | Not started | StatefulSet identity only | Phase 6 |
| DEP-P8 | Encryption / admission webhooks | Not started | Secrets gated | OD-P3-08 / ADR-036 Proposed |
| DEP-P13 | K8s conformance | Not started | No conformance claim | Phase 13 |
| DEP-CONN-08 | Long-lived worker streams | ADR-030 condition | Worker SSE blocked | OD-P3-14 / Proposed ADR-037 |
| DEP-BOOTSTRAP-HTTP | Enrollment mint/submit HTTP | Unmounted | Not Phase 3 unless scoped | Leave deferred |
| DEP-P2-LIM04-DOC | Limitations doc vs source | Doc claims execution | Planning honesty | Record discrepancy; do not treat as implemented |
| DEP-ADR-031-037 | Phase 3 ADRs | ADR-031..037 Accepted | Implementation follows authorized WPs | Do not rewrite historical Proposed text |
| DEP-WP-P3-00 | Decision lock package | Delivered for review | Later WPs unauthorized | Wait for explicit review |
| DEP-WP-P3-00A | Metadata contract closure | Contract refined | Historical | Completed before WP-P3-01 approval |
| DEP-WP-P3-01 | Metadata implementation | Core types and validators implemented | API/etcd lifecycle still WP-P3-04 | Completed |
| DEP-WP-P3-02 | Typed contracts | Catalog and Workload/NodeWorkload contracts implemented | Live handlers remain WP-P3-04 | Completed at contract scope |
| DEP-WP-P3-03 | Worker authz hardening | ACCEPTED_WITH_EVIDENCE | WP-P3-04 may start | Completed |
| DEP-WP-P3-04 | Typed Workload APIs | ACCEPTED_WITH_EVIDENCE | WP-P3-05 may start | Completed |
| DEP-WP-P3-05 | Controller runtime | ACCEPTED_WITH_EVIDENCE | WP-P3-06 may start | Completed |
| DEP-WP-P3-06 | ReplicaSet controller | ACCEPTED_WITH_EVIDENCE | ReplicaSet API and loop | Completed |
| DEP-WP-P3-07 | Deployment controller | ACCEPTED_WITH_EVIDENCE | Deployment API and loop | Completed |
| DEP-WP-P3-08 | Job controller | ACCEPTED_WITH_EVIDENCE | Job API and loop | Completed |
| DEP-WP-P3-09 | CronJob controller | ACCEPTED_WITH_EVIDENCE | CronJob API and loop | Completed |
| DEP-WP-P3-10 | DaemonSet controller | ACCEPTED_WITH_EVIDENCE | Fixture node inventory until Gate 2D | Completed at fixture scope |
| DEP-WP-P3-11 | StatefulSet identity | ACCEPTED_WITH_EVIDENCE | Identity only; no CSI | Completed |
| DEP-WP-P3-12 | ConfigMap APIs | ACCEPTED_WITH_EVIDENCE | Mounts wait Gate 2F | Completed |
| DEP-WP-P3-13 | Secret APIs | DEFERRED_BY_ARCHITECTURE | ADR-036 | Remain unmounted |
| DEP-WP-P3-14 | Probe contracts and acceptance | ACCEPTED_WITH_EVIDENCE | Injected probes only | Completed |

## Decision / WP / risk / acceptance trace

| OD | ADR | WP | Risk | Acceptance |
| :--- | :--- | :--- | :--- | :--- |
| OD-P3-01 | ADR-031/032 | WP-P3-00/04 | R-P3-02 | P3-C01, P3-C16 |
| OD-P3-02 | ADR-032 | WP-P3-02/04 | R-P3-01 | P3-C06 |
| OD-P3-03 | ADR-032 | WP-P3-04 | R-P3-05 | P3-C09 |
| OD-P3-04 | ADR-031 | Phase 2 2D–2H | R-P3-03 | Honest non-claims |
| OD-P3-05 | ADR-033 | WP-P3-05 | R-P3-18 | P3-C07 |
| OD-P3-06 | ADR-033 | WP-P3-05 | R-P3-06 | P3-C08 |
| OD-P3-07 | ADR-031 | WP-P3-04/10 | R-P3-21/23 | P3-C09 |
| OD-P3-08 | ADR-036 | WP-P3-13 gated | R-P3-10 | P3-C22 |
| OD-P3-09 | ADR-032 | WP-P3-12 | R-P3-10 | P3-C20 |
| OD-P3-10 | ADR-035 | WP-P3-01/04 | R-P3-11, R-P3-35, R-P3-36 | P3-C03, P3-C26, P3-C27, P3-REC-06 |
| OD-P3-11 | ADR-035 | WP-P3-01/04 | R-P3-12/13, R-P3-29..34, R-P3-37, R-P3-38 | P3-C13, P3-C23..C25, P3-C28, P3-REC-07 |
| OD-P3-12 | ADR-031 | Transport track | R-P3-16 | No gRPC bind change |
| OD-P3-13 | ADR-032 | WP-P3-02 | R-P3-15 | P3-C16 |
| OD-P3-14 | ADR-037 | Gate 2D watch | R-P3-09 | Watch remains 501 |
| OD-P3-15 | ADR-032 | WP-P3-11 | R-P3-23 | P3-C21 |
| OD-P3-16 | ADR-031 | WP-P3-14 | R-P3-03 | P3-C10 |
| OD-P3-17 | ADR-032 | WP-P3-02/04 | R-P3-01 | P3-C02 |
| OD-P3-18 | ADR-025 review | WP-P3-03 | R-P3-08 | P3-C19 |
| OD-P3-19 | ADR-032 | WP-P3-00/02 | R-P3-02 | P3-C16 |
| OD-P3-20 | ADR-031 | WP-P3-14 | R-P3-03 | Exit table |

## Crate / contract dependencies

- Controllers depend on `StateStore`, not Event Engine, not PostgreSQL
- `rustora-node-agent` must not depend on `rustora-state` or `rustora-controller`
- New `rustora-controller` requires ADR-013 review plus Proposed ADR-033 approval
- `Cargo.lock` unchanged until a justified dependency change
- WP-P3-00 did not change Cargo.toml, Cargo.lock, or crate membership
