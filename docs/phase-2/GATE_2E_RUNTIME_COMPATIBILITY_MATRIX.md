# Gate 2E Runtime Compatibility Matrix

- **Date:** 2026-12-23
- **Evidence source:** isolated containerd on Ubuntu 24.04.1 WSL2
- **Closeout note:** these real-runtime rows were recorded earlier in the Gate 2E session. Closeout could not re-run them because the WSL2 VM froze after the host `C:` volume filled. No additional containerd version is claimed.

## Tested earlier in this Gate 2E session

| Dimension | Value | Evidence |
|---|---|---|
| OS | Ubuntu 24.04.1 LTS WSL2 x86_64 | Real CRI tests recorded earlier on 2026-12-23 |
| Runtime | containerd `v1.7.24` | `containerd --version` and CRI `Version` |
| CRI API | `runtime.v1` / reported `v1` | CRI `Version.runtime_api_version=v1` |
| Socket | `/run/rustora-g2e/containerd.sock` | Isolated daemon, not Docker Desktop |
| Snapshotter | overlayfs | containerd boot log |
| Test image | `docker.io/library/busybox:1.36.1` | digest `sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` |
| Image ID | `sha256:b116e155074440ffd9e449559433feb4cd2341eb3554b1da1c638c976e56451d` | CRI inspect |

## Compilation / unit-test only

| Environment | Status |
|---|---|
| Windows MSVC | Compiles; runtime operations return `UnsupportedPlatform`; real CRI NOT RUN |

## Not claimed

| Environment | Reason |
|---|---|
| containerd 1.6 / 2.x | Not executed |
| CRI-O | Not executed |
| Docker Engine API | Forbidden substitute |
| Docker Desktop embedded containerd `v2.4.2` | Not the Gate 2E target |
| Host `/run/containerd/containerd.sock` | Not present on the Ubuntu WSL host |
| `NetworkReady=true` | Isolated daemon has no CNI config; Gate 2E readiness uses `RuntimeReady` |

## Known limitations

- Isolated test daemon runs as root with a world-accessible test socket (`0666`) so the unprivileged test user can connect.
- CNI is absent; `NetworkReady` is false. This does not block Gate 2E image/runtime discovery.
- Real CRI tests are Linux-only.
- Closeout re-execution of Ubuntu real-CRI tests is blocked while WSL2 remains frozen.
