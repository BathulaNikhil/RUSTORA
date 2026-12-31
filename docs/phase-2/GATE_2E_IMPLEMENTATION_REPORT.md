# Gate 2E Implementation Report

- **Date:** 2026-12-28
- **Status:** In progress. WP1, WP2, WP3, WP8, WP6, WP7, WP4 and WP5 are implemented. WP9, WP10, WP11 and WP12 are not.
- **Decisions:** `GATE_2E_ARCHITECTURE_DECISION_LOCK.md`, Addendum 2026-12-28, and ADR-038
- **Evidence:** `D:\rustora-tmp\g2e-20261228\`

This report is updated after each package. Earlier packages were accepted from their raw logs before this report existed; their results are summarised here from those logs.

## Repository

- Branch `main`, HEAD `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- `Cargo.lock` SHA-256 `0298853ED3E4EB4D1E13017996B9F519A7BF8B617E078E1D465299BA9ABCFE21`
- Nothing was committed or pushed by this work
- At 21:30 IST the git index was rewritten: 213 files are staged, and the working tree matches the index. This session did not run `git add`. The index was left as it is

## Package results

| Package | Result | Windows | Ubuntu | Real containerd |
|---|---|---|---|---|
| WP1 transport | Accepted earlier | 92 adapter tests | 109 | not applicable |
| WP2 discovery | Accepted earlier | see `wp2` | see `wp2` | 3/3 on 1.7.24 and 2.0.15 |
| WP3 specs | Accepted earlier | 87 | 88 | 3/3 on both |
| WP8 security | Accepted earlier | 154 + 14 | 171 + 14 | 3/3 on both |
| WP6 inspection | Accepted from raw logs | 156 lib tests | 157 lib tests | 4/4 on both |
| WP7 images | Passed the checks below | 180 lib tests | 181 lib tests | 9/9 on both |
| WP4 sandboxes | Passed the checks below | 199 lib tests | 201 lib tests | 12/12 on both |

## WP7 — Image pull, inspect, list and removal

### What changed

- A pull sends `repository@digest` when a digest is known. The tag is kept for display and is not verified.
- `ImageSpec.digest` is combined with the reference. Two different digests are refused. Digests must be lowercase.
- A pull succeeds only when `ImageStatus` finds the image by the sent reference and by the returned ID, and both name that ID. With a digest, `repo_digests` must contain that digest for the same repository. Otherwise the result is `ImagePullFailed`.
- The result is `PulledImage`, with `PullVerification::Digest` or `TagOnly`.
- Removal needs `ImageRemovalAuthorization::new(expected_id, actor, reason)`. `explicit()` is gone. The removal is refused, and nothing is sent, when the ID differs, the image is pinned, another name would be lost and the caller did not accept that, a container uses the image, a container's image is unknown, or the container list cannot be read. An absent image is a success.
- Removal and pull are audited. Removal logs the actor and the reason.
- `ImageInfo` now includes `pinned`.
- `confirm_image` checks an image ID. WP5 will call it.

### Real pull errors, captured on containerd 1.7.24 and 2.0.15

| Case | Result |
|---|---|
| Missing repository | `ImagePullFailed`. Text contains `pull access denied, repository does not exist or may require authorization` |
| Missing tag | `ImageNotFound`. containerd answers gRPC `NotFound` |
| Unknown registry host | `ImagePullFailed`. Text contains `no such host` |
| Missing digest | `ImageNotFound`. containerd answers gRPC `NotFound` |

The other pull text rules are still marked `not captured`. No private registry was used.

### Checks

- Windows: fmt, clippy `-D warnings`, 180 adapter library tests, integration and boundary tests. All exit 0. Logs `wp7\win-*.log`
- Ubuntu 24.04: the same, 181 adapter library tests. Exit 0. Logs `wp7\ubuntu-*.log`
- Real containerd: 9 tests, including tag pull, digest pull, wrong digest, cancel in flight, and the error texts. 9/9 on 1.7.24 and 9/9 on 2.0.15. The host had no containerd left, and the 2026-12-23 files were unchanged. Log `wp7\root-real.log`
- Mutations: 14 changes, each caught by a test. Summary `wp7\mutations-summary.txt`

### Deviations

- `error.rs` gained `ImageRemovalRefused`. The plan did not list that file. The refusal has to be a typed error
- `contract_tests/connection.rs` was updated because a removal now reads the image and the containers before it sends `RemoveImage`
- A bare name is pulled as `repository:latest`, which is the name containerd stores

### Still open

- No evidence from a private registry
- The server address form `https://registry-1.docker.io` is still based on the containerd source and the mock
- A container created between the check and the removal is not covered. The lock records this

## WP4 — Sandbox lifecycle

### What changed

- New `src/cri/sandbox.rs`: `pod_sandbox_config`, `run_pod_sandbox`, `stop_pod_sandbox`, `remove_pod_sandbox`
- New `src/cri/logs.rs`: path `<root>/<uid>/<attempt>`, and on Unix the directory is created with mode `0750`. A symlink, a wrong owner, or a directory writable by other users is refused
- Order of a create: validate, runtime handler, `NetworkReady` for a pod network, identity lookup, reserve the identity, log directory, one send
- A second create of the same identity while the first is running returns `FailedPrecondition`. Dropping the future releases the identity
- After a definite failure: one lookup, and stop plus remove only for exactly one `NotReady` match that has no running, unknown or foreign container. Never after `OutcomeUnknown`
- Stop and remove list the sandbox containers without the managed filter. They refuse `Running`, `Unknown` or foreign containers. An absent sandbox is success. A sandbox that is not ours is not touched
- Every host-network sandbox logs a warning
- The mock gained `RunPodSandbox`, `StopPodSandbox` and `RemovePodSandbox`

### API for later packages

- `run_pod_sandbox(&PodSandboxSpec) -> SandboxId`
- `stop_pod_sandbox(&SandboxId)` and `remove_pod_sandbox(&SandboxId)`

### Checks

- Windows: fmt, clippy `-D warnings`, 199 adapter library tests, node-agent tests, foundation and boundary tests. All exit 0. Logs `wp4\win-*.log`
- Ubuntu 24.04: fmt, clippy, 201 adapter library tests, including the log-directory mode and symlink test. Exit 0. Logs `wp4\ubuntu-*.log`, overall 0 at 2026-12-28T16:28:01Z
- Real containerd: 12/12 on 1.7.24 and 12/12 on 2.0.15. The host-network sandbox was `Ready`, then `NotReady` after stop, then absent. The six labels were read back with `ctr` and matched exactly. The log directory mode was `750`. A pod-network sandbox failed with `NetworkNotReady` and left no sandbox. A second create returned `AlreadyExists` with the same ID. The host had no containerd left, and the 2026-12-23 files were unchanged. Log `wp4\root-real.log`, overall 0 at 2026-12-28T16:29:24Z
- Mutation: cleanup that required `Ready` instead of `NotReady` made `partial_sandbox_is_cleaned_after_definite_error` fail. The code was restored and the test passed. Logs `wp4\mutation-cleanup.log` and `wp4\mutation-restored.log`

### Deviations

- Several sandboxes with the same identity return `FailedPrecondition`, not `AlreadyExists`, because no single ID is the right one
- The Unix log-directory test lives in `logs.rs`. The helper is crate-private, so `cri_unix_socket.rs` cannot call it
- The real test reads labels with the harness `ctr`. The public status does not return labels
- `audit.rs`, `ownership.rs` and `security.rs` lost lint expectations that this package made false. `SecuritySupport::new` keeps the word `apparmor` inside `security.rs`
- On Windows the log path is built and not created. Runtime calls on Windows return `UnsupportedPlatform` before that

### Still open

- A directory owned by another user was not tested. The Ubuntu tests do not run as root, and the real tests run as root
- Pod networking was not exercised. This host has no CNI
- Logs are not rotated or deleted by the adapter
- The git index still shows 213 staged files. This package did not stage, commit or push

## WP5 — Container lifecycle

Accepted on 2026-12-29. Details are in `GATE_2E_WP5_CONTAINER_LIFECYCLE_IMPLEMENTATION_REPORT.md` and `GATE_2E_WP5_CONTAINER_LIFECYCLE_TEST_REPORT.md`.

## WP6 — Inspection closure

`NOT_ACCEPTED` on 2026-12-31. Windows fmt, clippy, unit tests and contract tests passed. The Ubuntu and real containerd rerun did not start because `C:` is below the 3 GB guard. WP9 was not started. See `GATE_2E_WP6_INSPECTION_IMPLEMENTATION_REPORT.md` and `GATE_2E_WP6_INSPECTION_TEST_REPORT.md`.
