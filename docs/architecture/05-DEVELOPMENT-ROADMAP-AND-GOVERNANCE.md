# 05 — Development Roadmap and Engineering Governance

## 1. Scope statement

RUSTORA is a full-scale product. The roadmap is phased to control dependencies, integration risk and verification. It is not an MVP plan and does not authorize temporary architecture or deliberate omission of required product domains.

## Approved architecture constraints (2026-12-04)

The user has approved the recommendations for Kubernetes compatibility strategy, initial Linux distribution direction (Ubuntu LTS, RHEL, Rocky Linux), CNI/CSI standards-based integration, etcd authoritative state with a three-member quorum baseline and a five-member option for larger deployments, profile-based SLO/RPO/RTO definition, OIDC + RBAC + workload identity, and universal cloud/on-prem/bare-metal/VM/edge deployment through adapters. Exact versions, certified integrations and numeric objectives remain Phase 0 validation gates; do not treat them as already certified.

## 2. Phase roadmap

### Phase 0 — Architecture and governance
Deliverables:
- Product requirements.
- System architecture.
- Technical specifications.
- Competitor capability matrix.
- Architecture decision records.
- Threat model.
- API and resource model strategy.
- Test and release strategy.
- Initial capacity and failure assumptions.
Exit gate: architecture review approval and resolved critical design questions.

### Phase 1 — Control-plane foundation
- API server and API lifecycle.
- Authentication and authorization foundations.
- Resource schemas and versioning.
- etcd persistence and watch semantics.
- State manager.
- Event and condition model.
- Leader election.
- Control-plane health and observability.
Exit gate: durable API resource lifecycle with concurrency, watch recovery and failure tests.

### Phase 2 — Worker and runtime
- Secure worker enrollment.
- Rust worker agent.
- Node heartbeat and status.
- CRI adapter.
- Image and container lifecycle.
- Runtime reconciliation.
- Node-local telemetry.
Exit gate: authenticated worker executes and reports workloads through the control plane.

### Phase 3 — Workload APIs and controllers
- Pod and workload models.
- Deployment and replica controllers.
- StatefulSet and DaemonSet.
- Jobs and CronJobs.
- ConfigMaps and Secrets.
- Probes and lifecycle.
Exit gate: workload lifecycle and controller recovery tests pass.
Kickoff (2026-12-22): planning pack in `docs/phase-3/`. Implementation remains unauthorized until WP-P3-00 is explicitly approved. Native APIs stay `*.rustora.io` until `UD-01`. Live container execution still depends on Phase 2 Gates 2D–2F.
WP-P3-00 (2026-12-22): Proposed ADR-031..037 drafted in `docs/architecture/adrs/`. OD-P3-01..20 have Proposed dispositions only. No Phase 3 implementation WP is authorized. Exit interpretation remains desired-state + controller recovery on real etcd; live execution is not Phase 3 evidence.

### Phase 4 — Scheduling
- Scheduling queue.
- Filter and score framework.
- Resource fit.
- Affinity and anti-affinity.
- Taints and tolerations.
- Topology spread.
- Priority and preemption.
- Scheduling diagnostics.
Exit gate: deterministic scenario suite, fairness tests and throughput benchmarks.

### Phase 5 — Networking
- CNI integration.
- IPAM.
- Pod connectivity.
- Services.
- DNS.
- Ingress/Gateway.
- Network policy.
- Dual-stack strategy.
Exit gate: supported network plugins pass lifecycle, connectivity and failure tests.

### Phase 6 — Storage
- CSI controller and node integration.
- PV/PVC and storage classes.
- Provision, attach, mount and detach.
- Snapshots and restore.
- Expansion and topology.
- Stateful workload recovery.
Exit gate: supported drivers pass lifecycle, recovery and data-integrity tests.

### Phase 7 — Reliability and scaling
- Self-healing.
- HPA and VPA strategy.
- Cluster autoscaling integration.
- High availability.
- Disruption budgets.
- Node and zone failure handling.
- Upgrade and rollback foundations.
Exit gate: failure-injection and scaling behavior validated against declared SLOs.

### Phase 8 — Security and governance
- OIDC and identity.
- RBAC.
- Service and workload identity.
- Secrets encryption and rotation.
- Admission and policy.
- Audit.
- Supply-chain security.
- Runtime security integrations.
Exit gate: threat model controls implemented and security assessment completed.

### Phase 9 — Delivery and developer platform
- Rolling, blue-green and canary delivery.
- Rollback.
- GitOps integrations.
- CLI and dashboard workflows.
- Application templates.
- Self-service and delegated administration.
Exit gate: complete delivery workflows tested through supported APIs and UI.

### Phase 10 — Observability and operations
- Metrics, logs and traces.
- Alerts and SLO dashboards.
- Diagnostics.
- Incident workflows.
- Capacity reporting.
- Support bundles.
Exit gate: operational runbooks and telemetry coverage validated.

### Phase 11 — Multi-cluster and universal deployment
- Fleet inventory.
- Cross-cluster governance.
- Cluster provisioning.
- Cloud provider adapters.
- Bare-metal and VM workflows.
- Edge and disconnected operation.
- Regional placement.
Exit gate: multi-cluster failure isolation and environment-specific acceptance tests.

### Phase 12 — Intelligence and optimization
- Cost allocation.
- Rightsizing recommendations.
- Predictive capacity.
- Anomaly detection.
- AI-assisted diagnostics.
- Approval-controlled remediation.
Exit gate: recommendation quality, explainability, security and rollback safeguards validated.

### Phase 13 — Kubernetes compatibility
This work begins with compatibility architecture in Phase 0 and continues throughout implementation. This phase consolidates:
- API coverage completion.
- Resource semantics.
- Client compatibility.
- kubectl and Helm coverage.
- CRD and extension compatibility.
- Conformance suites.
- Version and deprecation policy.
Exit gate: published compatibility matrix backed by repeatable test evidence.

### Phase 14 — Production certification and release
- Full regression.
- Performance and capacity tests.
- Chaos engineering.
- Security audits.
- Upgrade and rollback.
- Backup and restore.
- Documentation and support model.
- Release signing and provenance.
Exit gate: formal production-readiness review and release approval.

## 3. Cross-phase workstreams

These are continuous, not deferred to one phase:
- Security engineering.
- API compatibility.
- Documentation.
- Test automation.
- Observability.
- Performance engineering.
- Dependency and supply-chain management.
- Accessibility and UX.
- Release engineering.
- Operational readiness.

## 4. Quality gates

### Design gate
- Requirements traceability.
- Component ownership.
- API and data contracts.
- Failure-mode analysis.
- Threat model.
- Upgrade implications.
- Test plan.

### Implementation gate
- Code review.
- Formatting and linting.
- No unexplained unsafe Rust.
- Dependency and license checks.
- Unit and contract tests.
- Structured diagnostics.

### Integration gate
- Real dependency integration.
- Multi-component tests.
- Retry and timeout behavior.
- Failure injection.
- Compatibility tests.
- Resource and performance measurement.

### Production-readiness gate
- Security review.
- SLO evidence.
- Backup and restore drill.
- Upgrade and rollback drill.
- Runbooks.
- Capacity limits.
- Support and incident procedures.
- Release approval.

## 5. Status model

Use the following statuses consistently:
- NOT STARTED
- IN DESIGN
- DESIGN APPROVED
- IN DEVELOPMENT
- IMPLEMENTED
- UNIT TESTED
- INTEGRATION TESTED
- E2E TESTED
- SECURITY REVIEWED
- PERFORMANCE VALIDATED
- INTEGRATED
- PRODUCTION READY

A status must be supported by evidence: test reports, review records, benchmark outputs, security results or operational drills.

## 6. Repository and branch governance

Proposed repository layout:
- `crates/` — Rust libraries and services.
- `apps/` — deployable control-plane and agent binaries.
- `api/` — protobuf, OpenAPI and resource schemas.
- `dashboard/` — React application.
- `deploy/` — manifests, Helm charts and installation assets.
- `tests/` — integration, E2E, conformance and chaos tests.
- `benchmarks/` — repeatable performance suites.
- `docs/` — architecture, ADRs, API and operations documentation.

Use protected main branch, mandatory review, signed releases, dependency pinning and reproducible CI. Release branches and support windows must be defined before the first public release.

## 7. Release and compatibility governance

- Semantic versioning for platform releases where applicable.
- Versioned API groups and documented deprecation.
- Explicit control-plane/agent version skew policy.
- Upgrade preflight and rollback plan.
- Supported Kubernetes API compatibility profile per RUSTORA release.
- Supported runtime, CNI, CSI, OS and kernel compatibility matrices.
- Signed artifacts and published SBOM.
- Security patch and vulnerability disclosure process.

## 8. Project management artifacts

Maintain:
- Product requirements traceability matrix.
- Architecture decision records.
- Module specifications.
- API compatibility matrix.
- Threat model and risk register.
- Dependency inventory and SBOM.
- Test evidence index.
- Release readiness checklist.
- Known limitations and support matrix.
- Production operations runbooks.

## 9. Phase 0 exit criteria

Phase 0 is complete only when:
1. Product scope is approved.
2. Architecture boundaries and ownership are approved.
3. Kubernetes compatibility strategy and version target are specified.
4. State ownership and consistency semantics are defined.
5. Security trust boundaries and threat model are reviewed.
6. Deployment profiles are documented.
7. API and resource model conventions are approved.
8. Failure modes and recovery responsibilities are documented.
9. Test strategy and quality gates are approved.
10. Critical technology choices are validated or recorded as explicit risks.
11. Phase 1 detailed implementation specifications are ready.


## Implementation kickoff and Phase 0 exit gates (2026-12-04)

### Approved starting baselines

The user approved the implementation defaults recorded in `06-ARCHITECTURE-DECISIONS.md`: Kubernetes compatibility baseline freeze; Ubuntu LTS/RHEL/Rocky Linux with kernel 5.15+ and cgroup v2 as the initial engineering floor; containerd via CRI; Cilium primary and Calico alternative CNI candidates; Longhorn initial CSI candidate with generic CSI support; etcd three-member quorum baseline (five only where justified); initial SLO/RPO/RTO targets; OIDC, RBAC, mTLS and workload identity; and provider adapters for AWS/Azure/GCP/on-prem/bare-metal/VM/edge.

### Can begin immediately

The following work does not need to wait for every certification decision: repository/workspace scaffolding, shared Rust libraries, configuration and error conventions, CI quality gates, API contract skeletons, etcd client abstraction, CRI/CNI/CSI adapter interfaces, observability foundations, threat-model workshops and test harnesses.

### Required gates before compatibility-sensitive or production claims

1. Freeze the exact Kubernetes upstream version and mandatory API/resource/verb matrix before implementing compatibility-sensitive behavior.
2. Pin supported OS releases, CPU architectures, kernel/cgroup and containerd version matrix before declaring node support.
3. Validate Cilium/Calico candidate versions and Longhorn/CSI driver versions in repeatable integration environments.
4. Approve etcd version, member placement, backup/restore and quorum-loss runbooks before production deployment.
5. Turn initial SLO/RPO/RTO targets into measurable definitions, then prove them with load, fault-injection and disaster-recovery tests.
6. Complete threat model, OIDC provider/claims contract, certificate authority/bootstrap/rotation design and RBAC authorization matrix before exposing production access.
7. Establish crate ownership, API/protobuf compatibility rules, resource schema/versioning, migration policy, dependency/license policy and release process.

### Phase 0 exit criteria

Phase 0 is closed only when the above decisions have named owners, recorded evidence and acceptance criteria; the repository can build reproducibly; CI runs formatting, linting, unit tests, dependency/security checks and license checks; API and protobuf contracts are versioned; and the Phase 1 implementation backlog is decomposed into reviewable tasks. Exact integration certification and production SLO proof remain later test/release gates, not prerequisites for creating the repository or foundational abstractions.
