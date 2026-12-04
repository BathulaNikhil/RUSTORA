# RUSTORA — Phase 0 Architecture Pack

**Product:** RUSTORA  
**Status:** Architecture baseline for review and approval  
**Scope:** Full-scale enterprise container orchestration platform; explicitly not an MVP  
**Primary implementation language:** Rust  
**Architecture:** Hybrid modular control plane + lightweight Rust worker agents  
**Compatibility direction:** Kubernetes-compatible API and workload semantics, with native RUSTORA extensions  
**Deployment targets:** Cloud, on-premises, bare metal, virtual machines and edge

## Included documents

1. `01-PRODUCT-REQUIREMENTS.md` — product vision, personas, scope, requirements and acceptance criteria.
2. `02-SYSTEM-ARCHITECTURE.md` — logical architecture, components, trust boundaries, data flows and deployment topologies.
3. `03-TECHNICAL-SPECIFICATIONS.md` — Rust stack, protocols, APIs, state model, reliability, security and operational specifications.
4. `04-COMPETITOR-CAPABILITY-MATRIX.md` — capability sources, adoption strategy and differentiation.
5. `05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md` — phases, dependencies, quality gates, release criteria and engineering governance.
6. `06-ARCHITECTURE-DECISIONS.md` — architecture decision records, approved baselines and remaining validation.
7. `07-CODING-READINESS-CHECKLIST.md` — implementation kickoff, blockers, Phase 0 exit gates and first coding workstreams.

## Status and interpretation

This pack is a detailed Phase 0 architecture baseline. It is not a claim that the platform has been implemented, tested, certified or made production-ready. Decisions marked **Proposed** require validation through spikes, threat modeling, interoperability tests and architecture review before implementation is committed.

## Foundational principles

- Full product scope; phased delivery is sequencing, not scope reduction.
- No temporary architecture that must be discarded after an MVP.
- Prefer mature open standards and interoperable interfaces.
- Build RUSTORA's orchestration control plane and differentiating engines.
- Reuse established container runtimes, CNI plugins, CSI drivers and observability protocols.
- Treat Kubernetes compatibility as a conformance program with explicit supported API coverage.
- Security, operability, upgradeability and failure recovery are first-class design requirements.


## Architecture approval update — 2026-12-04

The user approved the recommended architecture directions for Kubernetes compatibility, initial Linux platform support (Ubuntu LTS, RHEL and Rocky Linux), CNI/CSI standards-based integrations, etcd authoritative state (three-member quorum baseline; five-member option for larger deployments), profile-based SLO/RPO/RTO design, OIDC + RBAC + workload identity, and universal deployment across AWS, Azure, GCP, on-premises, bare metal, VMs and edge. Exact versions, certified integrations, detailed topology and numeric service objectives remain validation items; see `06-ARCHITECTURE-DECISIONS.md`.


## Latest approval update — 2026-12-04

The user approved the concrete implementation starting baselines, including containerd/CRI, Cilium and Calico candidates, Longhorn as an initial CSI candidate, Linux kernel 5.15+ with cgroup v2 as the initial engineering floor, initial measurable SLO/RPO/RTO targets, and the security identity direction. These are recorded as approved defaults/candidates, not certified support claims. See ADRs 003–009 and the approved implementation baseline section.
