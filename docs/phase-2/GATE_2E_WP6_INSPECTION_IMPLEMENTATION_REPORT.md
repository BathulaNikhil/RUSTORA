# Gate 2E WP6 — Inspection Implementation Report

- **Date:** 2026-12-31
- **Verdict:** `NOT_ACCEPTED`. Windows checks passed. Ubuntu and real containerd were not rerun because `C:` fell below the 3 GB guard used by `ubuntu.ps1` and `root.ps1`. The 2026-12-29 Ubuntu evidence is for the earlier source.
- **Audit:** `GATE_2E_WP6_INSPECTION_AUDIT.md`
- **Tests:** `GATE_2E_WP6_INSPECTION_TEST_REPORT.md`

## What was added

The existing `pod_sandbox_status`, `list_pod_sandboxes`, `container_status` and `list_containers` are reused and unchanged. Four read-only methods build on the same internal calls:

| Method | Result |
|---|---|
| `sandbox_details(&SandboxId)` | `SandboxDetails`: status, runtime handler, reported network mode and validated IP addresses |
| `container_details(&ContainerId)` | `ContainerDetails`: status, its sandbox, the sandbox's runtime handler and the image ID |
| `list_sandboxes_where(&SandboxFilter)` | Matching sandboxes of this node, oldest first and then by ID |
| `list_containers_where(&ContainerFilter)` | Matching containers of this node in the same order |

`SandboxFilter` selects by ID, state, namespace and workload. `ContainerFilter` also selects by sandbox and container name. Filters are validated before any RPC. They are sent to CRI together with this node's labels and applied again to the reply. `Unknown` is selected locally, because an undefined CRI state number is also `Unknown`.

`container_details` lists the container by ID to learn its sandbox, reads that sandbox, and reads the container's status last, all under one deadline. It fails when the sandbox is foreign, when the workloads or generations differ, or when list and status disagree. The image ID comes from the status or the matching list entry.

CRI defines no readiness of a sandbox's network, so none is reported. Mounts, log paths, annotations and verbose output stay internal.

## Files changed

- New: `crates/rustora-adapters/src/inspection.rs`, `src/cri/details.rs`, `src/cri/contract_tests/details.rs`
- `crates/rustora-adapters/src/{runtime,containerd,lib,spec}.rs`
- `crates/rustora-adapters/src/cri/{client,mod,ownership,testing}.rs`, `cri/contract_tests/mod.rs`
- `crates/rustora-adapters/tests/cri_contract.rs`
- `tests/tests/gate2e_boundaries.rs`, `tests/tests/gate2e_containerd.rs`

Rollback copies are in `D:\rustora-tmp\g2e-20261228\before-wp6b`.

## Security

No Critical or High finding. Foreign objects still return only `NotManaged` with the requested ID. Invalid handlers and addresses produce fixed error text.

## Remaining limitations

- The Windows verification is outstanding.
- In a filtered list without a sandbox, containers are not compared with their sandboxes. `container_details` and a filter with a sandbox do that.
- The named runtime handler was exercised only on 2.0.15. Assigned IP addresses were not exercised on real containerd, because the host has no CNI.
- The earlier list methods keep the runtime's order.

WP9 was not started.

## Closure on 2026-12-31

Windows `D:` had 76.52 GB free before the rebuild. `D:\RUSTORA\target` was absent after the earlier user-requested clean. The Ubuntu target `/home/nikhil/rustora-linux-target` is 54G and was left in place. No build directory was deleted in this closure.

The 2026-12-29 source matched the Ubuntu mirror before this closure. Windows then found three defects that Ubuntu had not shown, or had not compiled:

- `every_method_returns_unsupported_platform` is Windows-only and exceeded the line limit.
- Filtered lists ordered by `SystemTime`. On Windows that type cannot keep a 2 ns or 5 ns difference, so the stable order fell back to the ID. Lists now order by the runtime nanoseconds, then the ID.
- A parallel test with no subscriber could disable the warning that `foreign_labels_and_annotations_stay_secret` captures. A process-wide subscriber now keeps those callsites enabled.

An unscoped container list previously kept a container whose labels were ours even when its sandbox belonged to another node. The list result includes that sandbox ID. `G2E-DEC-17` owns a listed object by its managed and node labels, and it also says a foreign container must survive. Returning another node's sandbox ID is outside that isolation. An unscoped `list_containers_where` now keeps a container only when its sandbox is also listed as ours. `unscoped_container_list_keeps_only_this_node` covers a foreign container, an unlabeled container, and a container of ours inside a foreign sandbox. `container_details` still returns `NotManaged` for that last container.

Malformed addresses now also include `256.0.0.1` and `gg::1`. IPv4 and IPv6 parsing is covered by the mock. The real host still has no CNI, so real sandboxes report `addresses: []`.

containerd 1.7.24 reported `handlers=[]` in `wp6b/run4`. The named handler `runc` was reported only by 2.0.15. That earlier real evidence is unchanged, and it was not rerun for this source.

WP9 was not started.
