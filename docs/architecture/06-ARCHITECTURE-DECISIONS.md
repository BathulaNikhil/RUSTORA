# 06 — RUSTORA Architecture Decision Records

This document records the baseline decisions and items requiring validation.

## ADR-001 — Product direction
**Status:** Accepted  
**Decision:** Build a full-scale enterprise container orchestration platform, not an MVP or reduced-scope prototype.  
**Consequence:** All architecture, quality and roadmap decisions must support the intended complete product.

## ADR-002 — Primary implementation language
**Status:** Accepted  
**Decision:** Rust is the primary language for core control-plane services, worker agents, CLI and orchestration engines.  
**Consequence:** Establish Rust workspace standards, async conventions, error handling, dependency governance and unsafe-code policy.

## ADR-003 — Kubernetes compatibility
**Status:** Approved direction; exact release target pending  
**Decision:** RUSTORA will pursue Kubernetes-compatible APIs and workload semantics, with native RUSTORA extensions.  
**Consequence:** Compatibility is tested by API behavior and ecosystem conformance, not YAML resemblance. A target Kubernetes version and supported API matrix must be selected.

## ADR-004 — Universal deployment
**Status:** Accepted  
**Decision:** Target cloud, on-premises, bare-metal, virtual-machine and edge environments.  
**Consequence:** Provider-specific behavior must be behind adapters and deployment profiles. Environment-specific limitations must be documented.

## ADR-005 — Hybrid architecture
**Status:** Accepted  
**Decision:** Use a modular control plane and lightweight Rust worker agents.  
**Consequence:** Define service boundaries and protocols while allowing consolidated deployment profiles where operationally appropriate.

## ADR-006 — Container runtime
**Status:** Accepted direction  
**Decision:** Integrate through CRI, initially targeting containerd and evaluating CRI-O.  
**Validation:** Runtime version compatibility, lifecycle semantics, streaming operations, security and upgrade behavior.

## ADR-007 — Cluster state
**Status:** Accepted direction  
**Decision:** Use etcd as authoritative cluster orchestration state.  
**Validation:** Keyspace model, resource versions, watches, transaction limits, backup/restore, compaction and operational burden.

## ADR-008 — Enterprise metadata
**Status:** Proposed  
**Decision:** Use PostgreSQL for management-plane metadata, cost and reporting projections, not as a second source of truth for cluster workload state.  
**Validation:** Tenant isolation, projection consistency, backup, schema migration and availability.

## ADR-009 — Networking and storage
**Status:** Accepted direction  
**Decision:** Integrate through CNI and CSI standards rather than implementing vendor-specific networking and storage systems in the core.  
**Consequence:** Publish tested plugin and driver compatibility matrices.

## ADR-010 — Frontend
**Status:** Proposed  
**Decision:** React + TypeScript for the management dashboard and developer portal.  
**Validation:** Design system, accessibility, API client generation and long-term maintenance.

## ADR-011 — Observability
**Status:** Accepted direction  
**Decision:** Prometheus metrics and OpenTelemetry instrumentation, with pluggable log and trace backends.  
**Consequence:** Telemetry must not become a synchronous dependency for core orchestration.

## ADR-012 — AI operations
**Status:** Proposed  
**Decision:** AI features begin as advisory and explainable. State-changing remediation requires explicit policy, authorization, audit and rollback safeguards.  
**Consequence:** AI is not trusted as an unrestricted control-plane authority.

## Approved architecture directions — user confirmation 2026-12-04

The user approved the recommendations below. These approvals establish the product direction and design constraints. They do **not** claim that specific versions, vendors, integrations or numeric service objectives have already been selected, tested or certified.

| Area | Approved direction | Still requires engineering validation |
|---|---|---|
| Kubernetes compatibility | Target a specific stable upstream Kubernetes release; maintain a versioned compatibility matrix and test observable API/workload behavior. | Select the exact upstream release, API groups/resources/verbs, supported client/tool behavior and conformance suite. No full-compatibility claim before passing tests. |
| Linux platforms | Initial support direction: Ubuntu LTS, RHEL and Rocky Linux, with an extensible distribution support model. | Pin supported distribution releases, kernel versions, architectures, cgroup mode, container prerequisites and lifecycle policy. |
| Networking | Integrate standard CNI implementations; keep networking pluggable rather than building a proprietary CNI stack as a prerequisite. | Select candidate CNI projects/versions and certify IPAM, policy, MTU, dual-stack, upgrade and failure behavior. |
| Storage | Integrate standard CSI drivers; keep storage pluggable rather than implementing vendor-specific storage systems in core. | Select candidate CSI drivers/providers and certify provisioning, attach/mount, snapshots, expansion, topology and recovery behavior. |
| etcd | etcd is authoritative for cluster orchestration state. Use a three-member quorum as the baseline; evaluate five members for larger deployments where justified. | Pin etcd version, member placement, backup/restore, quorum-loss procedures, latency/scale limits, upgrade policy and co-location rules. |
| Production SLOs | Define separate SLOs by deployment profile for API/control-plane availability, reconciliation, worker availability and workload availability; define RPO/RTO separately. | Set numeric targets only after failure-domain assumptions, workload profiles, capacity modelling and recovery tests are agreed. |
| Identity | OIDC for human authentication, enterprise RBAC for authorization, and a dedicated workload/service identity model. | Select supported identity-provider flows, token/certificate lifecycle, federation, service-account semantics and workload identity integration. |
| Cloud and infrastructure | Universal deployment direction: AWS, Azure, GCP, on-premises, bare metal, VMs and edge, through provider adapters and deployment profiles. | Define provider-specific scope, provisioning boundaries, supported services, credentials model, conformance and support tiers. |

## Remaining architecture decisions

1. Select the exact Kubernetes upstream compatibility release and mandatory API coverage.
2. Select supported Linux distribution releases, kernel baselines, architectures and cgroup requirements.
3. Select and certify the initial CNI implementations and versions.
4. Select and certify the initial CSI drivers/providers and versions.
5. Select the etcd release and detailed three-/five-member deployment, backup and upgrade topology.
6. Approve numeric SLO, RPO and RTO targets for each deployment profile after modelling and testing.
7. Finalize identity-provider interoperability and workload identity specifications.
8. Define the exact cloud-provider service matrix and provisioning boundaries.
9. Finalize control-plane service deployment model and service ownership map.
10. Finalize licensing, distribution and commercial support model.

## Decision policy

Each new architecture decision must record:
- Context and problem.
- Considered alternatives.
- Decision and rationale.
- Positive and negative consequences.
- Security and operational implications.
- Validation evidence.
- Status and review date.


## Approved implementation baselines — user confirmation 2026-12-04 (update 2)

The user approved the following concrete starting recommendations. These are implementation defaults/candidates, not a claim of completed interoperability certification.

| Area | Approved starting baseline | Validation before production certification |
|---|---|---|
| Kubernetes | Target the latest stable upstream release available at the formal compatibility-baseline freeze; publish a versioned API/resource/verb matrix and conformance suite. | Record the exact release number and supported API surface before implementing compatibility-sensitive semantics. Do not claim full compatibility until tests pass. |
| Linux | Ubuntu Server LTS, RHEL and Rocky Linux as initial distribution targets. Linux kernel 5.15+ and cgroup v2 as initial engineering baseline. | Pin exact distribution releases, architectures, kernel combinations, systemd/runtime prerequisites and support lifecycle. Validate kernel features and vendor support. |
| Runtime | containerd as the initial default runtime, integrated through CRI; preserve an adapter boundary for CRI-O. OCI image compatibility. | Pin supported containerd/CRI versions and test create/start/stop/exec/log/stream/stats, upgrades, sandbox lifecycle and failure recovery. |
| CNI | Cilium as primary initial candidate; Calico as alternative candidate. RUSTORA integrates through CNI and does not own a proprietary CNI implementation. | Test supported versions, IPAM, policy, service routing, MTU, IPv4/IPv6/dual-stack, upgrade, rollback and node/network failure. |
| CSI | Longhorn as initial storage candidate; additional CSI drivers remain supported through the standard. | Verify driver maturity and compatibility; test provisioning, attach/detach, mount, snapshots, restore, expansion, topology, node loss and data integrity. Longhorn is not mandatory for all deployments. |
| etcd | etcd authoritative for cluster orchestration state. Three members as standard HA baseline; five members only where scale/failure-domain requirements justify the added quorum cost. | Pin etcd release, placement, peer/client TLS, backup cadence, restore objectives, compaction, upgrade, quorum-loss runbooks and performance limits. |
| SLO / RPO / RTO | Initial design targets: 99.95% control-plane availability; 99.9% API request success; control-plane RTO 15 minutes; etcd RPO 0 for acknowledged committed writes while quorum guarantees hold; management metadata RPO 5 minutes and RTO 30 minutes. | These are targets, not guarantees. Define measurement windows/error budgets and deployment profiles; prove through load, fault-injection, backup/restore and disaster-recovery tests. |
| Identity | OIDC for human login; RBAC for authorization; mTLS for service/node communication; dedicated workload identity; automated certificate lifecycle and rotation. | Specify supported OIDC flows/claims, token TTL/revocation, CA hierarchy, bootstrap, rotation, service-account semantics, federation and audit requirements. |
| Cloud/infrastructure | AWS, Azure, GCP, on-premises, bare metal, VMs and edge through provider adapters and deployment profiles. | Define provider-by-provider provisioning scope, credentials, supported services, disconnected mode and support tiers. |

### Decision interpretation

- The user has approved the above starting directions. Do not ask the user to reselect them unless a material technical conflict is discovered.
- Engineering may proceed with scaffolding and adapter contracts while exact versions and certification matrices are validated.
- Compatibility-sensitive behavior, release support claims and production SLO commitments must not be declared complete until their validation evidence is recorded.
