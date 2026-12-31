# Gate 2E Risk and Limitations

- **Date:** 2026-12-23

## Limitations

1. Real CRI evidence is limited to isolated `containerd v1.7.24` on Ubuntu 24.04.1 WSL2. That run was recorded earlier in this Gate 2E session; closeout could not re-execute it because the WSL VM froze after `C:` filled.
2. Windows has compilation and unit/contract tests. Real containerd CRI was not run on Windows.
3. `NetworkReady` is false when the isolated daemon has no CNI configuration.
4. Node `Ready`/`NotReady` is not derived from runtime health in Gate 2E.
5. Registry authentication supports in-memory credentials only.
6. Sandbox and container lifecycle remain Gate 2F.
7. Host telemetry remains Gate 2G.
8. Multi-node reliability remains Gate 2H.
9. The historical `GATE_2E_CRI_INTEGRATION_REPORT.md` remains the earlier `GATE_2E_NOT_COMPLETE` record and is not rewritten.
10. Gate 2D, Gate 2C.5/2C.6, and Phase 3 etcd regression could not be re-run at closeout because Docker Desktop and etcd were unavailable after the WSL freeze.
11. `worker_cri_reconnects_total` exists, and the client reconnects after invalidation, but the agent probe path does not currently increment the reconnect counter.
12. Agent CRI metrics are recorded on the startup probe. The daemon does not pull images in Gate 2E, so live pull-duration metrics are not emitted by the worker process.

## Risks

- Production socket permissions must be restricted; the isolated test used mode `0666`.
- CRI pull duration depends on registry availability.
- A missing runtime does not fail Gate 2D process `/readyz`; operators must use the typed runtime readiness signal and CRI metrics.
- Host `C:` exhaustion can freeze WSL2 and block Linux/runtime revalidation until the VM is recovered with elevation.
