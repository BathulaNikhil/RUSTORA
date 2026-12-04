# 03 — RUSTORA Technical Specifications

## Approved technology and platform direction (2026-12-04)

Approved: Kubernetes compatibility against a selected stable upstream release with a versioned compatibility matrix; initial Linux distribution direction of Ubuntu LTS, RHEL and Rocky Linux; standards-based CNI and CSI integrations; etcd as authoritative cluster state with a three-member quorum baseline (five members may be appropriate for larger deployments); OIDC, enterprise RBAC and workload/service identity; and provider adapters for AWS, Azure, GCP, on-premises, bare metal, VMs and edge. Numeric SLO/RPO/RTO targets and exact version/vendor selections remain subject to engineering validation. See `06-ARCHITECTURE-DECISIONS.md`.


## Approved implementation baselines (2026-12-04)

The user has approved these defaults for implementation planning:

- Runtime: containerd through CRI; retain a runtime adapter boundary so CRI-O can be added without changing orchestration logic.
- Linux: Ubuntu Server LTS, RHEL and Rocky Linux; initial engineering floor Linux kernel 5.15+ and cgroup v2. Exact release/architecture matrix remains to be pinned.
- Networking: Cilium is the primary CNI candidate and Calico is the alternative candidate. Integrate via the CNI contract.
- Storage: Longhorn is the initial CSI candidate; maintain generic CSI integration and do not make Longhorn a universal requirement.
- etcd: authoritative cluster state; three-member quorum baseline, five members only when justified by failure-domain and scale requirements.
- Identity: OIDC human authentication, RBAC authorization, mTLS for internal/node communication, workload identity and automated certificate rotation.
- Kubernetes: freeze an exact stable upstream release and API coverage matrix before compatibility-sensitive semantics are implemented.
- Initial service objectives: control-plane availability 99.95%; API request success 99.9%; control-plane RTO 15 minutes; etcd RPO 0 for acknowledged committed writes subject to quorum guarantees; management metadata RPO 5 minutes and RTO 30 minutes. These are engineering targets, not proven guarantees.

All versions and integrations require compatibility, security, performance and recovery testing before being advertised as supported or certified. The detailed decision register is in `06-ARCHITECTURE-DECISIONS.md`.

## 1. Rust engineering baseline

### 1.1 Workspace
Use a Cargo workspace with bounded crates grouped by domain. Avoid a single crate containing all control-plane logic.

Proposed top-level crate groups:
- `rustora-api-*`
- `rustora-core-*`
- `rustora-state-*`
- `rustora-scheduler-*`
- `rustora-controller-*`
- `rustora-agent-*`
- `rustora-runtime-*`
- `rustora-network-*`
- `rustora-storage-*`
- `rustora-security-*`
- `rustora-observability-*`
- `rustora-compat-*`
- `rustora-cli-*`

Exact crate boundaries are finalized after dependency mapping and architecture review.

### 1.2 Proposed technology choices

| Concern | Proposed technology | Notes |
|---|---|---|
| Language | Rust stable toolchain | Pin toolchain per release |
| Async runtime | Tokio | Runtime for I/O-bound services |
| HTTP | Axum | API and management endpoints |
| gRPC | Tonic + Prost | Internal and standard gRPC interfaces |
| Serialization | Serde | JSON and internal serialization |
| YAML | serde_yaml_ng or maintained compatible library | Validate parser and maintenance status |
| CLI | Clap | Commands and shell completion |
| Errors | thiserror / anyhow at appropriate boundaries | Typed library errors; contextual application errors |
| Tracing | tracing + OpenTelemetry | Structured diagnostics |
| Metrics | Prometheus client | Metrics exposition |
| State | etcd v3 API | Authoritative cluster state |
| Enterprise DB | PostgreSQL | Management and reporting data |
| Runtime | CRI gRPC | containerd initially |
| Image format | OCI | Image and runtime compatibility |
| Networking | CNI | Plugin integration |
| Storage | CSI | Driver integration |
| Frontend | React + TypeScript | Management experience |
| UI | MUI or design-system equivalent | Consistent enterprise UI |
| Build | Cargo, reproducible build tooling | Locked dependencies |
| CI | GitHub Actions or equivalent | CI provider must remain replaceable |

Dependencies must be checked for license, maintenance, security posture, MSRV and compatibility before approval.

## 2. API architecture

### 2.1 API principles
- Resource-oriented REST API with JSON representation.
- Versioned API groups and schemas.
- OpenAPI publication for supported REST surfaces.
- gRPC for internal service-to-service contracts.
- Explicit authentication and authorization.
- Pagination, filtering and field selection.
- Optimistic concurrency and resource-version semantics.
- Watch/stream support with reconnect and relist behavior.
- Structured error responses and stable error codes.
- Idempotency for operations where retries are expected.

### 2.2 Kubernetes compatibility API
The compatibility API must be designed around observable Kubernetes API behavior, not just resource names.

Required investigation and specification:
- API discovery and group/version endpoints.
- Object metadata and schema behavior.
- Create, get, list, watch, update, patch and delete.
- Resource versions and optimistic concurrency.
- Labels, annotations and selectors.
- Status subresources.
- Server-side apply semantics where supported.
- Admission, defaulting and validation.
- Authentication and authorization integration.
- API deprecation and version skew.
- CRDs and API aggregation.
- `kubectl` and Helm behavior.

Publish supported API coverage by Kubernetes version and test suite. Avoid implying compatibility with APIs that have not passed conformance tests.

### 2.3 Native RUSTORA API
Native extensions should use a clearly separated API group and versioning policy. Do not overload standard Kubernetes resource semantics with proprietary fields that change their meaning.

Potential native APIs:
- Fleet and cluster governance.
- Cost allocation and budgets.
- Global placement policies.
- Operational automation policies.
- AI recommendation and approval objects.

## 3. Internal communication

Use:
- gRPC for typed service-to-service communication where request/response or streaming semantics fit.
- etcd watches for authoritative cluster state observation.
- Explicit event contracts for asynchronous workflows.
- Versioned protobuf schemas with compatibility checks.

Do not create hidden direct database access between services. Each state-owning component must expose a documented contract.

## 4. State and persistence specifications

### 4.1 etcd
- Use etcd v3 API.
- Define keyspace prefix and schema version.
- Use transactions for atomic state changes where needed.
- Define resource-version and compare-and-swap semantics.
- Implement watch compaction recovery.
- Implement periodic snapshots and restore drills.
- Monitor quorum, leader changes, disk latency, DB size and fragmentation.
- Protect client and peer communication with TLS.
- Define retention, compaction and defragmentation policies.

### 4.2 PostgreSQL
- Use migrations with forward and rollback strategy where safe.
- Separate transactional tables from analytical projections where appropriate.
- Define tenant isolation and row-level access strategy.
- Use connection pooling with bounded concurrency.
- Use backups, point-in-time recovery and restore testing.
- Never store plaintext secrets.
- Avoid dual writes with etcd; use event/outbox and reconciliation patterns.

### 4.3 Resource model
Every API resource should define:
- `apiVersion`
- `kind`
- `metadata`
- `spec`
- `status` where applicable

Metadata semantics must include stable identity, namespace/scope, labels, annotations, generation, resource version, owner references and finalization behavior where required by compatibility.

## 5. Scheduler technical specification

Scheduler pipeline should be plugin-oriented:
1. Queue and eligibility.
2. Pre-filter.
3. Filter.
4. Score.
5. Normalize score.
6. Reserve.
7. Permit / wait where supported.
8. Bind.
9. Post-bind.
10. Failure and retry handling.

Inputs:
- Node capacity and allocatable resources.
- Pod requests and constraints.
- Labels, taints and topology.
- Storage and network constraints.
- Priority and disruption rules.
- Policy constraints.

Requirements:
- Deterministic behavior for equivalent inputs where feasible.
- Explainable scheduling outcomes.
- Bounded plugin execution.
- Fairness and starvation controls.
- Backpressure and queue prioritization.
- Metrics for scheduling latency and failure reasons.

## 6. Controller and reconciliation specification

- Reconciliation must be idempotent.
- Controllers must tolerate duplicate and out-of-order notifications.
- Use work queues with bounded retries and exponential backoff.
- Use observed generation and status conditions.
- Avoid unbounded hot loops.
- Use leader election or partition ownership to prevent unsafe concurrent controllers.
- Provide per-controller metrics and diagnostic logs.
- Define finalizer and deletion semantics.
- Controllers must recover after restart by re-reading authoritative state.

## 7. Worker agent specification

Responsibilities:
- Bootstrap and secure node identity.
- Establish authenticated control-plane connection.
- Report heartbeat, capacity and conditions.
- Watch or receive workload assignments.
- Translate desired workload state to CRI operations.
- Coordinate CNI and CSI lifecycle.
- Report actual runtime state.
- Apply node-local limits and safe execution behavior.
- Reconnect and reconcile after temporary disconnection.

Agent requirements:
- Least-privilege host access.
- Explicit privilege boundaries.
- Signed and verified releases.
- Bounded memory, CPU and queue use.
- Structured logs and metrics.
- Graceful shutdown and upgrade.
- Compatibility with supported Linux distributions and kernel versions.

## 8. Security specifications

### Identity
- OIDC for human users.
- Separate machine identities for control-plane services and worker nodes.
- Short-lived credentials and certificate rotation.
- Explicit trust bootstrap and node enrollment.

### Authorization
- RBAC with resource, verb and scope evaluation.
- Service-account and workload identity.
- Policy enforcement for sensitive operations.
- Deny-by-default for privileged actions.

### Secrets
- Encryption in transit and at rest.
- External KMS integration strategy.
- Rotation and revocation.
- No secret values in logs, events or diagnostics.
- Access auditing.

### Supply chain
- Dependency scanning.
- SBOM generation.
- Signed artifacts and container images.
- Provenance attestations.
- Reproducible build strategy where feasible.
- Vulnerability response and patch policy.

### Runtime
- Container isolation and security context controls.
- Seccomp, capabilities, namespaces and cgroup integration.
- Image policy and admission enforcement.
- Network segmentation.
- Runtime detection integration.

Threat modeling must cover API abuse, privilege escalation, malicious images, compromised nodes, malicious extensions, etcd compromise, supply-chain attacks and tenant escape.

## 9. Networking and storage specifications

### Networking
- CNI integration lifecycle.
- IPAM contract.
- Pod network setup and teardown.
- Service virtual IP and load-balancing design.
- DNS integration.
- Network policy enforcement through supported plugins.
- Ingress and Gateway API compatibility strategy.
- MTU, dual-stack and IPv6 requirements.
- Network partition and plugin failure behavior.

### Storage
- CSI controller and node service integration.
- Volume provisioning and binding.
- Attach/detach and mount/unmount state machines.
- Topology-aware scheduling.
- Snapshot and restore workflows.
- Expansion and cloning where supported.
- Stateful workload fencing and safe recovery.
- Driver capability discovery and compatibility.

## 10. Observability

Every service must expose:
- Health and readiness endpoints.
- Structured logs with correlation identifiers.
- Prometheus metrics.
- Distributed traces through OpenTelemetry.
- Audit records for security-sensitive actions.

Baseline metric families:
- API request rate, errors and latency.
- Scheduler queue depth and scheduling duration.
- Controller reconcile count, errors and duration.
- etcd health, latency, leader changes and database size.
- Node heartbeat age and conditions.
- Runtime operation duration and failures.
- Workload desired versus observed replicas.
- Network and storage operation failures.
- Upgrade and backup status.

## 11. Reliability and SLO design

Numeric SLOs are not invented at architecture stage. They must be set by deployment profile and validated by benchmarks.

For each service define:
- Availability SLI.
- Latency SLI.
- Error-rate SLI.
- Saturation indicators.
- Recovery objectives.
- Dependency failure behavior.

Define RPO and RTO separately for:
- Cluster state.
- Fleet metadata.
- Audit data.
- Workload application data (typically owned by application/storage backup systems).

## 12. Testing specifications

Required test layers:
- Unit tests.
- Contract tests.
- API conformance tests.
- Integration tests with real etcd and PostgreSQL.
- Runtime integration tests using supported CRI runtimes.
- CNI and CSI integration suites.
- Multi-node end-to-end tests.
- Upgrade and migration tests.
- Chaos and fault-injection tests.
- Security and penetration testing.
- Performance and scalability benchmarks.
- Backup and restore drills.

A green unit-test suite alone is not sufficient for release readiness.
