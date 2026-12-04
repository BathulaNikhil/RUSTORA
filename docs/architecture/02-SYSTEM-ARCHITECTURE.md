# 02 — RUSTORA System Architecture

## 1. Architecture summary

RUSTORA uses a hybrid architecture:
- A modular control plane, logically separated into bounded services/crates and deployable in highly available control-plane instances.
- Lightweight Rust worker agents installed on participating nodes.
- Pluggable integrations for container runtime, networking, storage, cloud provisioning and observability.
- A management plane for multi-cluster administration, enterprise governance and user experience.

The architecture must support both consolidated deployments for smaller environments and distributed deployments for large installations without changing resource semantics.

## 2. Logical layers

### 2.1 Management plane
Responsibilities:
- Web dashboard and developer portal.
- CLI and automation clients.
- Organization, tenant and project administration.
- Fleet and multi-cluster inventory.
- Central policy and governance.
- Identity federation and audit views.

The management plane must not become a synchronous dependency for every local workload operation. A cluster must continue operating according to its last accepted configuration when the fleet management service is unavailable, within documented limits.

### 2.2 Cluster control plane
Core components:
1. API server: authenticated, authorized, versioned resource API.
2. API aggregation / extension gateway: extension API routing and discovery.
3. Admission pipeline: validation, defaulting, mutation and policy checks.
4. State manager: durable authoritative cluster state.
5. Scheduler: placement decisions for unscheduled workloads.
6. Controller manager: reconciliation loops for built-in resources.
7. Event manager: event persistence, distribution and retention.
8. Cluster manager: cluster lifecycle and configuration.
9. Certificate and identity services: cluster and component identities.
10. Upgrade manager: orchestrated version transitions.

Control-plane components should communicate through versioned internal contracts. Avoid shared mutable in-process state across independently deployable boundaries.

### 2.3 Worker plane
Each worker runs a Rust agent responsible for:
- Secure enrollment and node identity.
- Heartbeat and node status reporting.
- Receiving authenticated desired workload assignments.
- Translating workload specifications to runtime operations.
- Calling the configured CRI-compatible runtime.
- Reporting container and Pod status.
- Coordinating CNI and CSI integrations through supported interfaces.
- Collecting local health and resource observations.
- Enforcing node-local policy and reporting violations.

The worker agent must be resilient to temporary control-plane disconnection. It must not invent new desired state while disconnected; it should maintain already accepted workloads according to the node execution policy and report observations when connectivity returns.

### 2.4 Infrastructure adapters
- Runtime adapter: CRI gRPC, initially targeting containerd and evaluating CRI-O.
- Networking adapter: CNI execution and plugin configuration.
- Storage adapter: CSI controller and node-side integration.
- Cloud adapters: provider APIs behind provider-neutral interfaces.
- Observability adapters: Prometheus exposition and OpenTelemetry pipelines.

## 3. Component responsibilities and boundaries

| Component | Owns | Must not own |
|---|---|---|
| API server | API lifecycle, validation entry, authn/authz integration | Scheduling policy |
| State manager | Durable resource state and concurrency | Workload execution |
| Scheduler | Placement decisions and scheduling status | Container runtime operations |
| Controller manager | Desired/observed reconciliation | Direct node process management |
| Worker agent | Node-local execution and reporting | Global cluster scheduling |
| Runtime adapter | Runtime protocol translation | Cluster policy |
| Network adapter | CNI lifecycle integration | Workload business logic |
| Storage adapter | CSI lifecycle integration | General metadata database |
| Fleet manager | Cross-cluster inventory and governance | Per-container local execution |
| Observability pipeline | Telemetry collection and routing | Authoritative orchestration state |

## 4. State architecture

### 4.1 etcd
etcd is the authoritative store for cluster orchestration state, subject to final validation of schema, keyspace, transaction and watch design.

Store:
- Cluster-scoped resource objects.
- Resource versions and concurrency metadata.
- Desired state and controller-maintained status.
- Leases and coordination records where appropriate.
- API discovery and selected cluster configuration.

Design requirements:
- Versioned keyspace layout.
- Compaction and defragmentation operations.
- Snapshot backup and tested restore.
- Encryption in transit and at rest through supported mechanisms.
- Quorum-aware failure behavior.
- Watch recovery and relisting behavior.
- Explicit transaction size and object size limits.

### 4.2 PostgreSQL
PostgreSQL is for enterprise and management-plane data, not a competing source of truth for cluster workload state.

Potential data:
- Organizations, tenants, projects and users' platform preferences.
- Billing and cost allocation records.
- Fleet inventory projections.
- Audit search indexes and reporting projections.
- Workflow metadata and operational history.
- Product configuration not requiring etcd's cluster-state semantics.

Use an outbox/event projection pattern when data must be derived from authoritative cluster events. Do not create dual-write assumptions between etcd and PostgreSQL.

### 4.3 Caches and queues
Introduce caches or message brokers only where a measured requirement justifies them. Caches must be rebuildable. Durable event delivery semantics, retention and replay must be specified before selecting a broker.

## 5. Primary data flows

### 5.1 Apply workload
1. Client authenticates to API server.
2. Authorization evaluates identity, verb, resource and scope.
3. Admission validates, defaults and applies policy.
4. API server persists desired resource state.
5. Controller observes the state change.
6. Scheduler selects a suitable node where required.
7. Assignment is persisted.
8. Worker agent observes assignment.
9. Agent requests runtime operations through CRI.
10. Agent reports observed state.
11. Controllers update resource status and events.
12. API clients observe progress through list/watch or get.

### 5.2 Node failure
1. Heartbeat or health signal becomes stale.
2. Node controller marks the node condition according to failure policy.
3. Workload controllers assess affected workloads.
4. Replacement scheduling occurs only where workload semantics and storage/network constraints permit.
5. Disruption, fencing and duplicate-execution risks are evaluated.
6. Status and events explain the recovery decision.

For stateful workloads, replacement must respect storage attachment, fencing and application-level recovery semantics. A network partition must not lead to unsafe duplicate writers.

### 5.3 Control-plane failure
- Multiple control-plane instances serve API traffic behind a supported endpoint.
- etcd quorum determines state write availability.
- Leader-elected controllers and schedulers avoid conflicting active leaders.
- Worker agents retain their last accepted workload state during temporary disconnection.
- Reconnection uses resource-version-aware watches and relisting.
- Restore procedures are tested against snapshots and documented RPO/RTO profiles.

## 6. Deployment topologies

### Small / edge
- Consolidated control-plane services where supported.
- Local worker agent.
- Local or remote state store according to supported profile.
- Explicit resource and availability limitations.

### Standard production
- Multiple control-plane instances.
- Dedicated etcd quorum members or validated co-location topology.
- Multiple worker nodes.
- Redundant API endpoint.
- External or integrated observability.

### Large / multi-cluster
- Independent cluster control planes.
- Fleet management plane.
- Central policy, inventory and observability projections.
- Regional placement and governance.
- Failure isolation between clusters.

No topology may be marketed as highly available until its quorum, failure-domain and recovery characteristics are tested.

## 7. Trust boundaries

1. External user/client to API endpoint.
2. Management plane to cluster control plane.
3. Control plane to worker agent.
4. Worker agent to container runtime.
5. Workload to host kernel.
6. Workload to network and storage infrastructure.
7. Cluster to cloud-provider APIs.
8. Extension/controller to API server.

Each boundary requires authenticated identity, authorization, encryption where applicable, input validation, auditability and resource limits.

## 8. Extension model

RUSTORA should support extensibility through:
- Versioned API resources.
- Custom resource definitions or compatible equivalents.
- Controller/operator interfaces.
- Scheduler extension points.
- Admission and policy extensions.
- Runtime, CNI, CSI and cloud-provider adapters.

Extensions must have explicit permissions, resource budgets, version compatibility and failure isolation. Untrusted extensions must not execute inside privileged control-plane processes.

## 9. Availability and failure domains

Architecture review must define:
- Control-plane instance failure.
- etcd member and quorum failure.
- Worker node loss.
- Network partition.
- Availability-zone loss.
- Cloud API outage.
- Runtime daemon failure.
- CNI/CSI plugin failure.
- Certificate expiry.
- Clock skew.
- Storage exhaustion.
- API overload and event backlog.

For each scenario, specify detection, containment, user-visible status, recovery, data integrity and operator action.

## 10. Architecture constraints

- Linux is the initial worker-host target; other operating systems require explicit support design.
- Kubernetes-compatible behavior is defined by a versioned compatibility matrix.
- OCI, CRI, CNI and CSI are preferred integration standards.
- Cluster control plane must not depend on PostgreSQL availability for core scheduling and reconciliation.
- Management-plane outage must not automatically stop already-running workloads.
- No AI component is part of the trusted control path by default.
