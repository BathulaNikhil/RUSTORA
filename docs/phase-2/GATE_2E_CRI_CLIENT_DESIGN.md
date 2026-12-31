# Gate 2E CRI Client Design

- **Date:** 2026-12-23
- **Crate:** `rustora-adapters`
- **Protocol:** Kubernetes CRI v1 (`runtime.v1`)

## Transport

The client connects to a local Unix domain socket using `tonic` and the vendored proto at `api/proto/cri/v1/api.proto`.

- Linux/Unix: `Endpoint::connect_with_connector` + `tokio::net::UnixStream` + `hyper_util::rt::TokioIo`
- Non-Unix: `RuntimeError::UnsupportedPlatform`
- Default socket: `/run/containerd/containerd.sock`
- Gate 2E test socket: `/run/rustora-g2e/containerd.sock`

Generated protobuf types remain inside `rustora_adapters::cri`. Callers use typed adapter contracts.

## Services used in Gate 2E

- `RuntimeService.Version`
- `RuntimeService.Status`
- `ImageService.ListImages`
- `ImageService.ImageStatus`
- `ImageService.PullImage`
- `ImageService.RemoveImage`
- `ImageService.ImageFsInfo`

Sandbox and container RPCs are compiled from the official proto and are not invoked by the Gate 2E adapter.

## Bounds

| Bound | Default |
|---|---|
| Connect timeout | 5s |
| Operation timeout | 30s |
| Pull timeout | 300s |
| Max concurrent operations | 8 |
| Reconnect | bounded `RetryPolicy` |

The channel-level timeout is the pull timeout so image pulls are not truncated by the shorter operation timeout. Each RPC also sets its own request deadline.

## Connection lifecycle

1. Validate configuration.
2. Probe the socket and map missing/permission errors.
3. Establish a tonic channel lazily.
4. Reuse the channel until an unavailable/timeout failure invalidates it.
5. `shutdown()` drops the channel and causes later operations to return `Cancelled`.

## Error normalization

IO and tonic failures map to `RuntimeError`. Diagnostics are sanitized and truncated. Credentials are never copied into errors.
