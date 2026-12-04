# 07 — RUSTORA Coding Readiness Checklist

**Purpose:** Make the distinction between work that can start now and gates that must be closed before compatibility claims or production deployment. RUSTORA remains a full enterprise product; this checklist does not reduce scope to an MVP.

## 1. Readiness decision

**Decision: APPROVED TO START FOUNDATIONAL CODING.** The user-approved architecture directions are sufficient to begin repository setup, Rust workspace foundations, API contracts, state abstractions, observability, security foundations and adapter interfaces. The project is **not yet Phase 0 closed**, and no production or full Kubernetes-compatibility claim is authorized.

## 2. Approved implementation baselines

| Area | Baseline | Status |
|---|---|---|
| Kubernetes | Stable upstream target, versioned compatibility matrix | Direction approved; exact release freeze required before compatibility-sensitive implementation |
| Linux | Ubuntu LTS, RHEL, Rocky Linux; kernel 5.15+; cgroup v2 | Direction and initial engineering floor approved; exact OS/kernel/architecture matrix required |
| Runtime | containerd through CRI; adapter boundary for CRI-O | Approved starting choice; pin/test versions |
| CNI | Cilium primary candidate; Calico alternative | Approved candidates; certify versions and capabilities |
| CSI | Longhorn initial candidate; generic CSI contract | Approved candidate; certify driver/version and recovery behavior |
| Cluster state | etcd authoritative; 3-member quorum baseline; 5-member option | Approved direction; topology/runbooks required |
| SLO/RPO/RTO | 99.95% control-plane availability; 99.9% API success; 15m control-plane RTO; etcd RPO 0 for acknowledged committed writes subject to quorum; management DB RPO 5m/RTO 30m | Approved initial targets; definitions and test evidence required |
| Identity | OIDC, RBAC, mTLS, workload identity, certificate rotation | Approved direction; protocol and lifecycle specifications required |
| Deployment | AWS, Azure, GCP, on-prem, bare metal, VMs, edge | Approved direction; provider scope matrix required |

## 3. Work that can start immediately

- Create the Git repository and Cargo workspace.
- Pin Rust stable toolchain and enforce `rustfmt`, Clippy and locked dependencies.
- Define crate boundaries, ownership and dependency direction.
- Establish shared types, configuration, typed errors, logging and tracing.
- Define versioned REST/OpenAPI and gRPC/Protobuf contract conventions.
- Build the API server skeleton with health/readiness endpoints and request validation.
- Define resource metadata/spec/status schemas and resource-version semantics.
- Create the etcd storage interface and test harness; implement against the approved etcd direction.
- Define CRI, CNI and CSI adapter traits/contracts without hard-coding provider-specific behavior into core orchestration.
- Establish CI, unit/integration test structure, dependency/license scanning, SBOM and security checks.
- Start threat modelling and security design for OIDC, RBAC, mTLS, node enrollment and workload identity.

## 4. Gaps to close before the relevant implementation or release gate

| Gap | Needed before | Owner | Evidence / exit condition |
|---|---|---|---|
| Exact Kubernetes release and API matrix | Kubernetes compatibility semantics | Architecture + API | Versioned supported API matrix and conformance plan |
| Exact OS releases, architectures, kernel and cgroup matrix | Certified node/agent support | Worker/platform | Automated node validation matrix |
| containerd and CRI version matrix | Runtime support claim | Runtime | CRI integration suite passes lifecycle and recovery tests |
| Cilium/Calico versions and feature matrix | Certified networking support | Networking | CNI integration, policy, IPAM, dual-stack and failure tests |
| Longhorn/CSI version and supported storage matrix | Certified storage support | Storage | Provision/mount/snapshot/restore/expand/node-loss tests |
| etcd version, topology and recovery procedures | Production control-plane deployment | State/platform/SRE | Backup restore drill, quorum-loss runbook and upgrade test |
| SLO measurement definitions and evidence | Production SLO claim | SRE/performance | SLI definitions, dashboards, load/fault/DR test results |
| OIDC provider, claims, token and certificate lifecycle | Production authentication | Security | Threat model, authn/authz test matrix, rotation/revocation tests |
| Provider-by-provider infrastructure scope | Cloud and edge provisioning | Infrastructure | Adapter contract and provider capability matrix |
| License, dependency and distribution policy | External distribution/release | Product/legal/engineering | Approved license inventory and distribution policy |

## 5. Repository and CI acceptance gate

Before Phase 1 feature work is considered underway, the repository must have:

- Documented directory/crate map and dependency rules.
- Reproducible build using pinned toolchain and lockfile.
- CI for format, lint, compile, unit tests and integration tests.
- Dependency vulnerability and license checks.
- Secret scanning and generated SBOM.
- Branch protection and required review policy.
- Issue/PR templates and definition of done.
- Versioned API/protobuf schema checks.
- Local developer environment instructions and repeatable test dependencies.

## 6. First implementation workstreams

1. **Platform foundation:** workspace, config, errors, logging, tracing, health and build pipeline.
2. **API foundation:** API server, versioning, OpenAPI, auth middleware interfaces and resource envelope.
3. **State foundation:** etcd client, keyspace, transactions, resource versions, watches and compaction recovery design.
4. **Security foundation:** identity model, OIDC integration boundary, RBAC policy model, mTLS and audit event schema.
5. **Integration foundation:** CRI/CNI/CSI adapter contracts and conformance harnesses.
6. **Quality foundation:** integration environment, test fixtures, fault injection and performance baselines.

Workstreams may proceed in parallel only after shared contracts and crate ownership are agreed. Avoid parallel agents editing the same crate or inventing incompatible interfaces.

## 7. Definition of done for every implementation slice

- Requirement and acceptance criteria linked to the change.
- Reviewed design/API/schema changes.
- Implementation with appropriate error handling and telemetry.
- Unit and integration tests; failure-path tests where relevant.
- Security, dependency and license checks pass.
- Documentation and operational notes updated.
- No unverified feature marked complete.
- Review evidence recorded in the phase tracker.

## 8. Current status

- Architecture direction: approved by user.
- Foundational coding: may begin.
- Phase 0 closure: pending repository/CI setup and decision evidence listed above.
- Phase 1 production readiness: not yet established.
- Full Kubernetes compatibility: not claimed; requires versioned conformance evidence.
