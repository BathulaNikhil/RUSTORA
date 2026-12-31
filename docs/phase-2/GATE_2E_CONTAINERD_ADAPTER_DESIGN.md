# Gate 2E containerd Adapter Design

- **Date:** 2026-12-23
- **Type:** `ContainerdRuntimeAdapter`
- **Trait:** `ContainerRuntimeAdapter`

## Responsibilities

`ContainerdRuntimeAdapter` implements the Gate 2E subset of ADR-024:

- `version`
- `runtime_status`
- `readiness`
- `capabilities`
- `list_images`
- `inspect_image`
- `pull_image`
- `remove_image` with `ImageRemovalAuthorization::explicit()`
- `image_fs_info`
- `shutdown`

It maps CRI responses into `RuntimeVersionInfo`, `RuntimeStatusInfo`, `RuntimeReadiness`, `ImageInfo`, and `ImageFilesystemInfo`.

## Agent integration

`rustora-node-agent` owns `WorkerRuntime`. The daemon:

- validates CRI configuration at startup
- constructs the adapter
- probes readiness and records metrics
- reports runtime failures honestly in logs and typed state
- shuts the adapter down with the daemon

Gate 2D `/readyz` remains daemon lifecycle plus local checkpoint. CRI readiness is a separate typed signal. Node `Ready`/`NotReady` remains deferred.

## Deferred Gate 2F surface

The adapter does not create sandboxes or containers, reconcile workloads, or report workload status.
