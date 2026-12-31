# Gate 2E WP6 — Inspection Audit

- **Date:** 2026-12-29
- **State audited:** After the accepted WP5. Rollback copies are in `D:\rustora-tmp\g2e-20261228\before-wp6b`
- **Decisions:** ADR-024, ADR-038, `GATE_2E_ARCHITECTURE_DECISION_LOCK.md` Addendum 2026-12-28

## Background

WP6 ran fifth in the Gate 2E execution order, before WP4 and WP5. Its four inspection operations already exist and WP4 and WP5 depend on them. At that time there was no way to create objects, so the real containerd test of WP6 could only check empty lists and unknown IDs. WP6 was accepted from raw logs without its own report.

This pass audits that implementation against the requested inspection behavior and completes what is missing. The original evidence in `wp6\` and `before-wp6\` is left unchanged.

## What already exists and is reused

| Operation | Implementation | Evidence |
|---|---|---|
| `PodSandboxStatus` | `pod_sandbox_status` → `inspect_sandbox_by` → `inspect::sandbox_status` | `contract_tests/inspect.rs`, WP4 lifecycle |
| `ListPodSandbox` | `list_pod_sandboxes` → `sandbox_list` | Same |
| `ContainerStatus` | `container_status` → `inspect_container_by` → `inspect::container_status` | `contract_tests/inspect.rs`, WP5 lifecycle |
| `ListContainers` | `list_containers` → `container_list` | Same |
| Ownership | `ownership.rs`: all RUSTORA labels complete, valid and equal to the metadata | `foreign_node_label_is_not_managed`, `status_of_foreign_objects_is_refused_without_details` |
| Errors | One deadline, read-only retries, `NotFound` and `NotManaged` from `error_map.rs` | `inspections_are_retried_when_the_runtime_is_unavailable` |

Container states, timestamps, exit codes, reason and message follow `G2E-DEC-15`. Foreign objects produce only `NotManaged` with the requested ID. Lists are filtered by this node's labels and checked again. Verbose CRI replies are never requested, and annotations, mounts and log paths are never returned.

## Container inspection

| Item | Finding |
|---|---|
| ID, metadata, state, creation, start and finish time, exit code, reason, message | Complete |
| Image reference and image identity | Complete. Status has no ID on containerd 1.7.24 and 2.0.15, the list entry has it |
| Sandbox association | CRI `ContainerStatus` has no sandbox ID. It is available only from the list entry |
| Runtime handler | CRI has no runtime handler on containers. It is a property of the sandbox |
| Other runtime-specific data | Mounts, log path and verbose `info` are withheld because they contain host paths and environment variables |

## Sandbox inspection

| Item | Finding |
|---|---|
| ID, metadata, state, creation time | Complete |
| Node ownership | Enforced. Only objects of this node are returned |
| Runtime handler | Read for WP5 comparisons but not returned |
| Network readiness | CRI defines no per-sandbox readiness. It reports the network mode and IP addresses, and neither is returned |
| Other runtime-specific data | Annotations and verbose `info` withheld |

## Listing

| Item | Finding |
|---|---|
| Ownership | Complete |
| Sandbox filter on containers | Complete |
| ID, state, namespace, workload and name filters | Missing. ADR-024 §3.2 names a `filter` for both lists |
| Order | The runtime's order is passed on. CRI does not define one |
| Cross-sandbox association | A container is accepted by its own labels. Its workload is not compared with the sandbox that it reports |

## Gaps to close

1. Return the sandbox's runtime handler, network mode and validated IP addresses.
2. Offer a combined container view that takes the sandbox ID and image ID from the matching list entry and the runtime handler from that sandbox.
3. Refuse a combined view when the sandbox is foreign or belongs to another workload.
4. Add typed, validated filters for both lists, with a defined order.

The four existing methods and their results stay unchanged, because WP4 and WP5 were accepted with them. The additions are new read-only methods built on the same internal calls and mapping.
