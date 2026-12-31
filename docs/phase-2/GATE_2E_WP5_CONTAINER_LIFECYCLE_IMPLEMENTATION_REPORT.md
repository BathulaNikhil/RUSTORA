# Gate 2E WP5 — Container Lifecycle Implementation Report

- **Date:** 2026-12-29
- **Verdict:** `ACCEPTED`
- **Decisions:** ADR-024, ADR-038, `GATE_2E_ARCHITECTURE_DECISION_LOCK.md` Addendum 2026-12-28 (`G2E-DEC-12` to `G2E-DEC-17`, `G2E-DEC-20` to `G2E-DEC-22`, `G2E-DEC-24`)
- **Tests:** `GATE_2E_WP5_CONTAINER_LIFECYCLE_TEST_REPORT.md`
- **Evidence:** `D:\rustora-tmp\g2e-20261228\wp5\`. Rollback copies are in `before-wp5`
- **Scope of claim:** This accepts one work package. It does not accept Gate 2E, and it makes no claim of production readiness or Kubernetes conformance.

## Summary

WP5 completes the lifecycle surface of `ContainerRuntimeAdapter`. Four container operations are new. `ListContainers` and `ContainerStatus` already existed from WP6 (inspection), which runs before WP5 in the execution order, and were extended and validated instead of being written twice. The accepted WP4 sandbox implementation is unchanged: `src/cri/sandbox.rs` and `src/cri/logs.rs` have their pre-WP5 hashes, and the earlier content of `tests/tests/gate2e_containerd.rs` is byte-for-byte identical.

## Operations

| CRI operation | Adapter method | Behaviour |
|---|---|---|
| `CreateContainer` | `create_container(&SandboxId, &PodSandboxSpec, &ContainerSpec) -> ContainerId` | Validates, checks the sandbox and image, looks the identity up, then sends once and returns the ID that the runtime generated |
| `StartContainer` | `start_container(&ContainerId)` | Only from `Created`. Any other state is `FailedPrecondition` |
| `StopContainer` | `stop_container(&ContainerId, grace: Duration)` | Sends the grace in whole seconds. Deadline is grace plus the operation timeout. Absent is success |
| `RemoveContainer` | `remove_container(&ContainerId)` | Removes `Created` and `Exited`. Refuses `Running` and `Unknown`. Absent is success |
| `ListContainers` | `list_containers(Option<&SandboxId>) -> Vec<ContainerSummary>` | Existing filter by ownership labels and optional sandbox. Now also returns the image |
| `ContainerStatus` | `container_status(&ContainerId) -> ContainerStatus` | Existing strict state, time and exit mapping. Now also returns `image_id` |

CRI has no pagination for `ListContainers`, so none was added.

### Create

The order of a create:

1. Validate the sandbox spec and the container spec. Invalid input sends nothing.
2. Reserve the identity (sandbox ID, container name, attempt). A second create of it gets `FailedPrecondition`.
3. Read the sandbox. It must exist, be ours, be `Ready`, and match the given spec's identity and generation. The network mode and runtime handler that the runtime reports must equal those of the spec.
4. Confirm the image ID with `confirm_image`. A missing image is `ImageNotFound`.
5. Look up the container identity. One match is `AlreadyExists` with its ID. Several matches are `FailedPrecondition`.
6. Require `RuntimeReady`.
7. Prepare the log directory off the async thread, within the deadline and shutdown. A container log path that exists and is not a plain file is refused.
8. Build the CRI request. The repeated `sandbox_config` comes from WP4's `pod_sandbox_config`. The network mode comes from the sandbox's report.
9. Send once. An unusable returned ID is `OutcomeUnknown`, because the runtime said that it created a container.

The adapter does not undo a failed create. `G2E-DEC-16` defines automatic cleanup only for `RunPodSandbox`, and removing a matching container after a failure could remove one that another client had created. The caller lists the sandbox's containers and decides.

### Changes of an existing container

Start, stop and remove reserve the container ID inside the adapter, read its status, require ownership and an equal ID, check the state, and send once. A change of a container that is already being changed in the same adapter gets `FailedPrecondition`.

Stopping an exited container is passed to the runtime, which succeeds as CRI requires. Stop and remove also succeed when the container disappears between the check and the call.

## API and model changes

- `ContainerRuntimeAdapter` has the four methods above.
- `ContainerStatus` gained `image_id: Option<ImageId>`.
- `ContainerSummary` gained `image_ref: String` and `image_id: Option<ImageId>`.
- `image_id` is CRI's `image_id` field, or `image_ref` when that is itself an image ID. containerd 1.7.24 and 2.0.15 leave the CRI field empty, report the image ID in a list entry and report a repository digest in the status.
- `ContainerSpec`, `PodSandboxSpec` and every public workload contract are unchanged.

## Reused components

| Source | Component |
|---|---|
| WP4 | `pod_sandbox_config`, `prepare_log_dir`, the sandbox lifecycle used by the tests, the `status_by` and AppArmor access on `CriClient` |
| WP1 | `CallExecutor` for deadlines, permits, cancellation, retry class and `OutcomeUnknown` |
| WP3 | `ContainerSpec` validation, `SandboxId`, `ContainerId`, `ImageId`, `ResourceLimits` |
| WP6 | `inspect_sandbox_by`, `inspect_container_by`, `find_container_by`, `labels_for_container`, `list_containers`, `container_status` |
| WP7 | `confirm_image`, `image_spec` |
| WP8 | `container_config_base`, `SecuritySupport`, AppArmor detection, `AuditRecord`, `Redactor` |

## Files changed

Paths are relative to `crates/rustora-adapters/` unless stated.

| File | Change |
|---|---|
| `src/cri/container.rs` | New. Configuration, the four operations, reservation, audit and error redaction |
| `src/cri/resources.rs` | New. CPU and memory mapping of `G2E-DEC-14` |
| `src/cri/contract_tests/container.rs` | New. Contract tests with the production client |
| `src/runtime.rs` | Trait methods and image fields |
| `src/containerd.rs` | Forwards the four methods |
| `src/cri/mod.rs`, `src/cri/contract_tests/mod.rs` | Module registration |
| `src/cri/client.rs` | Reservation field |
| `src/cri/call.rs` | `wait_locally`, which bounds local preparation by the same deadline and shutdown |
| `src/cri/inspect.rs` | Image fields, and the reported runtime handler for the internal comparison |
| `src/cri/audit.rs` | `describing` adds the workload and container of a change. Stale lint expectation removed |
| `src/cri/image_ops.rs`, `src/cri/ownership.rs`, `src/cri/security.rs` | Stale lint expectations removed. Security settings are unchanged |
| `src/cri/testing.rs` | Mock container handlers and scripted replies |
| `tests/cri_contract.rs` | Platform, shutdown and validation checks of the new methods |
| `tests/tests/gate2e_containerd.rs` (repository root) | Appended module with ten real WP5 tests |

## Reliability

- Every call goes through `CallExecutor`. Lifecycle mutations use the general permits and the `ConnectOnly` retry class, so a sent change is never retried.
- One deadline covers the checks and the mutation. Local file system work is bounded by the same deadline and by shutdown.
- An interruption before sending is `DeadlineExceeded` or `Cancelled`. After sending it is `OutcomeUnknown` with the operation and the identity.
- Dropping a future releases the reservation. Shutdown releases no container and stops none.
- Errors are mapped by the existing gRPC code table. No text rule was added.

## Security review

No Critical or High finding remains.

| Area | Result |
|---|---|
| Hardening | The WP8 security context is used unchanged. The in-container checks of `G2E-DEC-13` passed on both runtimes, with defaults and with each opt-out |
| Ownership | Every mutation requires this node's labels and an equal 64-hex ID. Foreign containers survived on both runtimes |
| Host access | No mounts, devices, privileged mode or host PID. The only file system access is the validated log path |
| Socket | The existing trust checks of `G2E-DEC-11` apply. No new access path |
| Secrets | Environment values of a create are cut out of its errors. With more than 16 values, or one above 1 KiB, the whole runtime message is dropped. Values shorter than 8 bytes are left to the pattern sanitizer. Audit logs contain no environment, command or arguments |
| Audit | Each change logs start and result on `rustora::cri::audit`, including refusals after validation |

Lower-severity observations:

1. **Low.** A failed `StartContainer` and the `message` of a container status can repeat the executable path that runc reports. The adapter has no copy of the spec at that point, so it applies only the general sanitizer.
2. **Low.** `NET_BIND_SERVICE` has no effect for a non-root user. It stays in the bounding set only, because `G2E-DEC-13` sets no ambient capabilities. This fails closed.
3. **Low.** A container without a CPU or memory limit is allowed and logged as a warning, as `G2E-DEC-14` decides.
4. **Informational.** The serialization of one container's changes holds inside one adapter only. Another client of the same daemon can still act between check and call, which `G2E-DEC-17` records.

## Real containerd results

Both runs used the isolated harness on Ubuntu 24.04 WSL2.

- containerd v1.7.24 with runc 1.2.4: 22/22 passed (10 WP5, 12 earlier), exit 0
- containerd v2.0.15 with runc 1.3.6: 22/22 passed (10 WP5, 12 earlier), exit 0

Cleanup: after every WP5 test the harness `ctr` listed no containers and no tasks. The test image was removed. containerd was stopped after each version, no `k8s.io` cgroup or containerd mount remained, and the files of 2026-12-23 were unchanged.

## Deviations

- `audit.rs` is outside the plan's file list. It was saved in `before-wp5`. It lets the audit of start, stop and remove name the workload and container.
- `src/lib.rs` needed no change.
- The foreign-container test uses two sources. A container created by `ctr` is invisible to CRI, so it only shows that such a container survives. A second adapter with another node name creates the CRI container on which the ownership refusal is shown.
- Grace must be whole seconds, the unit of CRI. A fraction is `InvalidSpec` instead of being rounded.
- A create also refuses a runtime that is not `RuntimeReady`, and a sandbox whose network or runtime handler differs from the spec.
- The WP5 tests live in a module `container` of `gate2e_containerd.rs`. Their names contain `real_containerd_`, which `--skip real_containerd_` matches.

## Remaining limitations

- `ContainerStatus.image_id` is `None` on both tested runtimes. `ContainerSummary.image_id` has the ID.
- The lowest accepted memory limit, 4 MiB, is sent exactly, but runc could not start it on this cgroup v1 host. 16 MiB ran.
- containerd can record `finished_at` slightly before `started_at` for a process that ends at once. Both values are passed on unchanged.
- After a cancelled or timed-out stop the container may still run. One was observed to exit later and others stayed `Running`. The caller must read the status.
- A mismatch of DNS settings or of the pod hostname in the repeated sandbox spec cannot be detected, because CRI does not report them.
- cgroup v2, AppArmor and pod networking were not exercised on this host.
- containerd 1.7.24 reports no runtime handlers and lacks the strict supplemental groups policy.
- Logs are not rotated or deleted by the adapter.
- No production caller uses these operations yet, as `G2E-DEC-08` requires.

## Gate 2F exclusions

WP5 does not include workload reconciliation, assignment execution, restart policy, crash recovery, probes, mounts or volumes, ConfigMap and Secret injection, exec, attach, port forwarding, container statistics, or any lifecycle call from the agent. Gate 2G telemetry was not added.

## Repository state

HEAD remains `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` and `Cargo.lock` keeps SHA-256 `0298853ED3E4EB4D1E13017996B9F519A7BF8B617E078E1D465299BA9ABCFE21`. Nothing was committed or pushed. The index still shows the 213 files that were staged earlier. WP9, the next package in the execution order, was not started.
