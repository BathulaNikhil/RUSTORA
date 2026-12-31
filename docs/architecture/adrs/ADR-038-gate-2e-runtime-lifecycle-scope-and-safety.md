# ADR-038 — Gate 2E Runtime Lifecycle Scope and Safety

- **Status:** **Accepted** (owner decision 2026-12-28 for the scope move and its safety rules). Not implemented and not validated at the time of writing.
- **Date:** 2026-12-28
- **Owner:** Principal Architect, Infrastructure Integration Engineer & Security Engineer
- **Traces to:** ADR-003, ADR-006, ADR-013, ADR-016, ADR-022, ADR-024, `GATE_2E_ARCHITECTURE_DECISION_LOCK.md`, `GATE_2E_EXISTING_CRI_IMPLEMENTATION_AUDIT.md`
- **Review Date:** Before Gate 2F starts, and again before Phase 5 (CNI)
- **Detailed decisions:** `G2E-DEC-08` to `G2E-DEC-26` in `docs/phase-2/GATE_2E_ARCHITECTURE_DECISION_LOCK.md`, Addendum 2026-12-28

---

## 1. Context and problem

ADR-024 §3.2 defines one runtime trait that includes pod sandbox and container lifecycle. It does not say which gate implements those methods, but ADR-024 §6, the Gate 2E lock and the Phase 2 plan all place them in Gate 2F.

The Gate 2E execution request asked for the same operations inside Gate 2E. The audit of 2026-12-28 recorded the conflict (section 6.2) and did not resolve it. It also found that the lifecycle work lacked decisions on security defaults, networking, logs, identity, retries and removal safety (section 6.3), and that the existing client has defects that lifecycle calls would make worse (D-01 to D-31).

The owner resolved the scope conflict on 2026-12-28.

## 2. Considered alternatives

1. **Keep the lifecycle in Gate 2F.** Rejected by the owner. The reconciler would then be built at the same time as the calls it depends on, so a failure could not be attributed to one or the other.
2. **Move the operations and the reconciler into Gate 2E.** Rejected. It would merge two gates and add a path from the control plane to a running container before the operations are proven.
3. **Move only the adapter-level operations into Gate 2E (selected).** The operations are proven alone against a real containerd. Everything that decides *when* to use them stays in Gate 2F.

## 3. Decision and rationale

### 3.1 Scope

| Gate 2E now includes | Gate 2F keeps |
|---|---|
| `RunPodSandbox`, `StopPodSandbox`, `RemovePodSandbox`, sandbox status and list | Workload reconciliation and assignment execution |
| `CreateContainer`, `StartContainer`, `StopContainer`, `RemoveContainer`, container status and list | Crash and restart recovery, adoption, orphan handling |
| Typed specs, security defaults, ownership checks and error semantics for those calls | Restart policy, probes, ConfigMap/Secret injection, mounts |
| Real containerd evidence for each call | Real etcd plus containerd evidence for the full workload path |

The operations exist on `ContainerRuntimeAdapter` only. In Gate 2E no REST route, gRPC method, heartbeat field, CLI command or agent code path calls them. There is no remote way to start a container. A source-level test enforces this.

On non-Unix platforms every operation returns `UnsupportedPlatform`. There is no fake success.

### 3.2 Safety rules

These rules apply to every lifecycle call. The lock addendum gives the details.

1. **Unsafe options are not representable.** The adapter's container type has no field for mounts, devices, CDI devices, privileged mode, or host PID/IPC.
2. **Security settings are sent, not assumed.** Fields where containerd's default is weaker or unclear are always set explicitly.
3. **Only our own objects are changed.** Labels must show `io.rustora.managed=true` and this node's name before any stop, start, remove or create-in.
4. **A create is never repeated blindly.** If the request may have been sent and no definite answer came back, the caller gets `OutcomeUnknown`, not a retry.
5. **The socket is verified on every connection,** including the credentials of the process behind it.
6. **State is reported as observed.** A socket connection is not readiness, missing network support stays visible, and an exit code exists only for an exited container.

### 3.3 Relation to ADR-024

ADR-024 stays Accepted and its text is unchanged. This ADR differs from it in these points only:

| ADR-024 text | This ADR |
|---|---|
| §6 assigns sandbox and container evidence to Gate 2F | Per-operation evidence moves to Gate 2E. Restart, recovery and workload idempotency evidence stays in Gate 2F |
| §3.2 generation label `io.rustora.generation` | `io.rustora.workload.generation`, from the later and more specific contract `PHASE2_API_AND_PROTOCOL_CONTRACTS.md` §4 |
| §3.2 `create_container(sandbox_id, &ContainerSpec)` | Takes the sandbox spec as well, because CRI requires `sandbox_config` in the request, and a separate adapter type instead of the public `ContainerSpec` |
| §3.2 error names `Timeout`, `NotFound`, `AlreadyExists`, `InvalidSpec` | `DeadlineExceeded` is kept from the lock. The other three are added |
| §5 privileged only when "explicitly permitted by validated spec policy" | Stricter: privileged is not possible at all in this gate |
| §4 "host/default sandbox networking" | The pod network is the default. Host networking is an explicit opt-in |

The cgroup v2 baseline in ADR-024 §3.1 is not changed. The current test host does not meet it (section 6).

### 3.4 Ownership

The Infrastructure Integration Engineer owns the adapter work. Additive changes to `rustora-observability` (one gauge and new error categories) and to `rustora-node-agent` are coordinated through this ADR, as the governance rule requires.

## 4. Consequences

### Positive

- Lifecycle calls are tested in isolation before a reconciler depends on them.
- Gate 2F starts from defined retry, identity and ownership rules.
- The defects that lifecycle calls would amplify are fixed first.

### Negative

- Gate 2E is larger, and its earlier image-only evidence is not enough to accept it.
- The adapter ships operations that no production path calls until Gate 2F.
- The strict defaults stop many common images from running: no capabilities, a read-only root filesystem and no writable mounts. Gate 2F must decide how public workloads request the documented opt-outs.
- Without CNI, a default sandbox cannot be created. Workloads need either CNI (Phase 5) or an approved use of host networking.

## 5. Security and operational implications

- This gate adds code that can start processes as root on a worker. The control is that nothing calls it, plus the rules in section 3.2.
- A container whose image runs as root is uid 0 on the host as well, because user namespaces are not used. It has no capabilities, `no_new_privs`, and the default seccomp profile. This is a stated residual risk.
- CRI access is equivalent to root on the node. The agent must be able to open the socket, so a compromised agent can control the runtime. These rules prevent mistakes, not a hostile agent.
- Ownership labels are not a security boundary against other users of the same containerd. Anyone with socket access can forge them.
- Audit records for runtime operations are local structured logs. They are not tamper-proof and are not in the central audit trail.

## 6. Validation evidence

No evidence exists yet for the decisions in this ADR. Gate 2E acceptance requires:

1. Real containerd runs of every operation in section 3.1, on an isolated daemon as root in Ubuntu 24.04 WSL2.
2. In-container checks of the security defaults, read from inside the running container.
3. Negative tests for ownership, socket trust, unknown outcomes and unsupported versions.
4. Exact containerd and runc versions, taken from the CRI response and the binaries.

Limits of the current test host, verified on 2026-12-28:

| Fact | Effect |
|---|---|
| cgroup v1 in hybrid mode | cgroup v2, the ADR-024 baseline, stays unproven. Changing it needs a global WSL kernel setting that is not authorized |
| No AppArmor | AppArmor confinement stays unproven |
| No CNI plugins or configuration | Pod networking stays unproven. Only the typed failure can be tested |

Gate 2E can therefore be accepted only with limitations until those runs exist elsewhere. Passing these tests is not Kubernetes conformance and is not production readiness (ADR-003).

## 7. Status and history

- 2026-12-28: Accepted by the owner, in answer to the conflict in the Gate 2E audit, section 6.2.
