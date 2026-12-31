# Gate 2E Existing CRI Implementation Audit (Phase 0)

## 1. Baseline

| Item | Value |
|---|---|
| Date | 2026-12-28 |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` (`main`), plus a large uncommitted working tree |
| Scope | `rustora-adapters`, `rustora-node-agent`, `apps/rustora-agent`, CRI metrics, vendored CRI proto, `gate2e_containerd.rs`, `deploy/phase2-linux-test`, ADR-016/022/024, Gate 2E/2F and Phase 2 documents |
| Method | Source reading, repository-wide term search, two Windows test runs, reading the `tonic` 0.14.9 source in the local cargo registry, and one standalone reproduction of `sanitize_runtime_detail` outside the repository |
| Not done | No Linux run, no containerd, no etcd, no mock-server run (that suite is Unix-only) |
| Raw logs | `D:\rustora-tmp\g2e-20261228\audit-*.log` |

Almost all of the CRI code is uncommitted: `containerd.rs`, `error.rs`, `src/cri/`, `build.rs`, the adapter tests, the agent's `runtime.rs`, the proto and the harness are untracked.

Three evidence labels are used below:

- **Code**: established by reading this repository.
- **Reproduced**: executed during this audit.
- **Upstream**: containerd behaviour from general knowledge, not verified here. Confirm it against the containerd version under test.

**No real containerd evidence was produced or found by this audit.** Mock-server tests only prove client mapping.

## 2. Inventory

Paths are shortened: `client.rs`, `config.rs`, `error_map.rs` and `image.rs` mean `crates/rustora-adapters/src/cri/*`. `agent/` means `crates/rustora-node-agent/src/`.

| Capability | Existing implementation | Missing work | Evidence |
|---|---|---|---|
| Runtime configuration | `RuntimeConfig` with bounds, validated in both the agent and the adapter | CLI/env control for anything except the socket; absolute-path check; proper config error category | `config.rs:55-75`; `agent/config.rs:267-315`; `apps/rustora-agent/src/main.rs:74-80,123-135`; tests `default_runtime_config_validates`, `empty_socket_path_is_rejected`, `unbounded_concurrency_is_rejected` |
| CRI connectivity | Lazy `tonic` channel over a Unix socket, bounded connect retry, invalidate-and-reconnect; `UnsupportedPlatform` off Unix | Socket type/owner checks; single-flight connect; reconnect test | `client.rs:388-404,492-580`; test `missing_socket_is_reported_honestly` |
| Runtime discovery | `Version`, `Status`, handler names, two feature flags | Use of `StatusResponse.features`, `info` and `RuntimeConfig` RPC; reporting to the control plane | `client.rs:71-151,451-481`; `agent/heartbeat.rs:170-179` sends `"unreported"` |
| Version compatibility | A check exists but does not enforce the lock (D-11) | Strict check on `runtime_api_version`; negative tests | `client.rs:411-449`; no test |
| Sandbox lifecycle | None. RPCs are only generated from the proto | Everything | `runtime.rs:3-5`; `api/proto/cri/v1/api.proto:37-57` |
| Container lifecycle | None. RPCs are only generated from the proto | Everything | `api/proto/cri/v1/api.proto:60-78` |
| Image management | List, inspect, pull, remove, filesystem info, reference validation | Digest enforcement, pull confirmation, real removal authorization | `client.rs:153-287,296-335`; `image.rs:19-120`; four `cri::image::tests`; mock round trip (Unix only) |
| Status inspection | Runtime and image status only | Sandbox and container status; repeated runtime probing | `client.rs:93-138,173-206` |
| Error handling | 16 typed variants, retryable flag, mapping to `RustoraError` | Fix misclassification (D-07, D-08, D-16); variants for `AlreadyExists` and generic not-found | `error.rs:7-107`; `error_map.rs:18-89`; tests `maps_deadline_and_auth_failures`, `maps_missing_socket` |
| Cancellation | A shutdown flag rejects operations that have not started | Cancelling in-flight RPCs, permit waits and backoff sleeps | `client.rs:289-294,347-357`; test `shutdown_cancels_later_operations` |
| Security | Local socket only, redacted `RegistryAuth` `Debug`, message sanitizer, no shell use | Socket trust, a sound sanitizer, secret wrapper type, digest verification | `runtime.rs:37-54`; `error.rs:119-141`; test `redacts_auth_debug_output` |
| Integration testing | 5 ignored tests plus start/stop scripts | A recorded run, restart test, permission fixture, CI job | `tests/tests/gate2e_containerd.rs`; `deploy/phase2-linux-test/` |
| Node agent integration | `WorkerRuntime`, one probe at startup, shutdown at exit | Periodic probe, non-blocking startup, `RuntimeReady` in heartbeats | `agent/runtime.rs:14-93`; `agent/daemon.rs:162,271,348` |
| Observability | CRI metric families with bounded labels | Per-operation metrics; error and reconnect counters that are actually driven | `crates/rustora-observability/src/metrics.rs:107-153,716-749`; only caller is `agent/runtime.rs:45-85` |

## 3. Defects and weaknesses

### 3.1 High

**D-01. `ImageSpec.digest` is validated and then ignored.** `image.rs:21-29,46`; `client.rs:209,213`.
If the reference has no `@sha256:`, the separate `digest` field is checked for syntax only. The pull is sent by tag and succeeds even when the content does not match the requested digest. The caller believes the image is pinned when it is not. No test covers this case; `rejects_mismatched_digest_fields` covers only references that already contain a digest.

**D-02. The runtime message sanitizer can panic and can leak.** `error.rs:119-141`. **Reproduced** in `audit-sanitize-check.log`.

- `truncate(512)` panics when byte 512 is inside a multi-byte character. The text comes from containerd or a registry, so remote input can trigger a panic in library code.
- The loop stops at the first needle in *list* order, not text order. `token=SECRET1 then password=SECRET2` keeps `SECRET1`.
- `Bearer <token>`, `https://user:pass@host`, `PASSWORD=` and JSON `"password":"..."` pass through unchanged.
- The result is embedded in errors, which are logged at `agent/runtime.rs:72-76`.
- There are no tests for this function.

**D-03. Runtime state is probed once, so the gauges go stale.** `agent/daemon.rs:271` is the only caller of `probe`.
If containerd dies after startup, `worker_cri_connected` and `worker_cri_ready` stay at 1 until the agent exits. This is a false "ready" report. If containerd starts after the agent, they stay at 0. The returned `RuntimeReadiness` is discarded.

**D-04. A slow runtime delays the whole agent at startup.** `agent/daemon.rs:271` awaits the probe before diagnostics are served (`:312`), liveness starts (`:331`) and the shutdown future is polled (`:300`).
With a socket that accepts but never answers, `Version` waits the 30 s operation timeout. If `Version` answers slowly and `Status` then hangs, the wait can approach 60 s. During that time:

- there is no registration or heartbeat, and `/healthz` does not answer;
- signal handlers are not installed yet, because `await_shutdown_signal` installs them on first poll (`main.rs:199-206`), so SIGTERM ends the process without a graceful shutdown.

These durations are derived from the code, not measured.

**D-05. The existing CI job will fail once these tests are committed.** `.github/workflows/ci.yml:90` runs `cargo test --locked -p rustora-integration-tests -- --include-ignored`. The Gate 2E tests return an error without `RUSTORA_CRI_INTEGRATION=1` (`gate2e_containerd.rs:20-26`), and that job does not set it or provide containerd.

**D-06. The harness can take over a host containerd socket.** `start-isolated-containerd.sh:6,40,57`.
The script reads `RUSTORA_CRI_SOCKET`, the same variable that configures the production agent (`main.rs:77`). If it is set to `/run/containerd/containerd.sock`, the script points its own daemon at that path and then runs `chmod 666` on it. **Upstream**: containerd removes an existing socket file before listening, which would displace the host daemon. Nothing rejects a non-test path. The integration test reads the same variable and would pull and delete images on that runtime.

### 3.2 Medium

**D-07. Client-side timeouts can surface as `Cancelled`.** `client.rs:79,361`; `error_map.rs:40-42`.
Each RPC has two timers of the same length: the outer `tokio` timeout and the `grpc-timeout` value enforced inside `tonic`. `tonic` 0.14.9 maps its own expiry to `Status::cancelled("Timeout expired")` (`src/status.rs:669-671`). Which one wins is a race. The `Cancelled` result is not retryable, does not invalidate the connection, and looks like a shutdown. The timeout tests accept either result, which hides the problem.

**D-08. The pull branch hides runtime failures.** `error_map.rs:65-76` returns before the `Unavailable` (`:77`) and `InvalidArgument` (`:80`) checks.
For a pull, containerd being down becomes `ImagePullFailed`, or `RegistryUnavailable` if the text contains "connection refused". An invalid reference becomes `ImagePullFailed`. `execute` therefore does not invalidate the connection (`client.rs:365-370`), although the `tonic` channel has its own reconnect layer.

**D-09. Shutdown does not cancel work.** `client.rs:289-294`.
It sets a flag and drops one handle. In-flight RPCs hold cloned channels and continue until they finish or time out. The semaphore is never closed, so queued operations wait for a permit before they see the flag. Backoff sleeps are not interrupted. A connect that finishes after shutdown stores a new connection (`:395-397`).

**D-10. Deadlines exclude queueing, and pulls can starve probes.** `client.rs:350-361`.
The timeout starts only after the permit and the connection are obtained. All operations share one semaphore, so eight slow pulls can block `Version` and `Status` for the length of a pull. This conflicts with the intent of ADR-024 line 66.

**D-11. The CRI version check does not enforce the lock.** `client.rs:411-416,439-449`.
The first `if` has an empty body. The check passes if *either* field is `v1`, `runtime.v1`, `0.1.0`, `1.*` or `v1.*`. The `version` field is normally `0.1.0`, as the code's own comment says, so an unsupported `runtime_api_version` is accepted. `v1alpha2` or `v2` would pass. The lock requires `v1` or `runtime.v1` and fail-closed otherwise.

**D-12. The socket is not verified.** `client.rs:535-550`.
Only `path.exists()` is checked. There is no socket-type, owner, mode or absolute-path check. A local user who can create that path can impersonate the runtime and receive registry credentials. `exists()` also returns false when a parent directory is not searchable, so a permission problem is reported as `SocketMissing`.

**D-13. Image removal authorization is only a marker.** `runtime.rs:76-89`; `client.rs:227-259`.
Any caller can construct `ImageRemovalAuthorization::explicit()`. It carries no principal, reason or audit record. The validator also accepts `sha256:<hex>` and bare hex strings as names, so removal by image ID is possible without being an explicit choice. There is no in-use check. **Upstream**: CRI removal resolves to an image ID and deletes all of its references, not only the named tag.

**D-14. CRI error and reconnect metrics are mostly dead.** `client.rs:131-136`; `agent/runtime.rs:47-71`; `metrics.rs:724`.
`readiness()` turns every `Version` failure into `Ok(connected: false)`, so a missing socket or denied permission never increments `worker_cri_errors_total`. `record_cri_reconnect` has no caller. The probe is recorded as `status` even when `Version` failed. An unsupported version is reported as "not connected".

**D-15. Pull success is not confirmed.** `client.rs:326-331`.
Any non-empty `image_ref` counts as success. There is no follow-up `ImageStatus` and no comparison with a requested digest.

**D-16. Pull errors are classified by English message text.** `error_map.rs:46-53,66-71`.
"pull access denied" is reported as an authentication failure although registries also use it for missing repositories. "no such host" is retried even when the hostname is simply wrong. The authentication match applies to every operation, not only pulls. Rewording by containerd or a registry silently changes retry behaviour.

**D-17. Retry amplifies long failures.** `client.rs:208-225,492-507`; `error.rs:68-77`; `rustora-core/src/retry.rs:68-75`.
`DeadlineExceeded` is retryable, so a 300 s pull timeout can run four times, about 20 minutes. Pull retry wraps connect retry, giving up to 16 connection attempts. Backoff has no jitter, so many nodes retry in step. Only `PullImage` and connection setup are retried today; `RemoveImage` is not. No non-idempotent RPC is retried, but the lifecycle work must not reuse this loop for `RunPodSandbox` or `CreateContainer` unchanged.

**D-18. Most runtime settings are silently defaulted.** `main.rs:123-135`.
Only `--cri-socket` is exposed. CRI timeouts, concurrency and retry policy always come from `local_default`. `--preflight` prints the socket path but does not check it, and does not say the platform is unsupported on Windows.

**D-19. Registry secrets are plain serializable strings.** `runtime.rs:22-35,56-63`.
`RegistryAuth` and `ImageSpec` derive `Serialize`, so serializing either one writes the credentials. The workspace rule requires `rustora_security::Redacted<T>`, but the lock limits `rustora-adapters` to depending on `rustora-core`. That tension needs a decision.

**D-20. Registry trust is undefined.** `client.rs:308-315`.
The adapter has no TLS or registry policy and relies entirely on containerd's configuration. An empty `server_address` is accepted and never compared with the image's registry. **Upstream**: containerd then offers the credentials to whichever registry the reference names.

**D-21. Response size is bounded only by a library default.** `client.rs:578-579`.
`tonic` limits a decoded message to 4 MiB. A larger `ListImages` reply fails as `Internal`. ADR-024 asks for bounded sizes, but the limit is neither explicit nor tested.

**D-22. A runtime with CRI disabled is reported as `Internal`.** `error_map.rs:89`.
`Unimplemented` has no mapping, although a disabled CRI plugin is a common misconfiguration.

### 3.3 Low

| ID | Finding | Location |
|---|---|---|
| D-23 | `path.exists()` is a blocking filesystem call in async code; an extra probe connection is opened on every connect, outside `connect_timeout` | `client.rs:536,541` |
| D-24 | Concurrent first callers each open a connection; a late failure can invalidate a newer, healthy one | `client.rs:388-404` |
| D-25 | Dead code: `CriOpKind::Connect` is never passed to `execute`, and both remaining branches return the same error | `client.rs:375-383` |
| D-26 | Condition `reason` and handler names are not sanitized; `message` is | `client.rs:463-479` |
| D-27 | Generated protobuf types are public (`pub mod proto`) and server stubs are compiled into the production crate | `cri/mod.rs:15`; `build.rs:16` |
| D-28 | Configuration errors use `RuntimeError::Internal`, and the doc comment describing this is garbled | `config.rs:50-54` |
| D-29 | `ImageNotFound.image` holds the server message, not the image, on `NotFound` | `error_map.rs:59-60` |
| D-30 | `is_valid_name` allows `:` anywhere in a name; "canonical" references do not add a default registry | `image.rs:132-140` |
| D-31 | `tracing` is declared but unused, so the adapter emits no logs or spans | `crates/rustora-adapters/Cargo.toml:23` |

### 3.4 Direct answers to the audit questions

- **Is config validated at startup?** Yes, bounds are. Most values cannot be set by an operator (D-18).
- **Can readiness be falsely true?** A single `Status` reply is handled safely: missing conditions mean not ready (`client.rs:451-455`). It becomes false through staleness (D-03) or an impersonated socket (D-12).
- **Does a runtime failure affect heartbeats?** Not in content: conditions are always empty and the runtime fields say `unreported` (`agent/heartbeat.rs:170-202`). It does delay the first heartbeat (D-04). `/readyz` ignores the runtime by design (lock line 112).
- **What is `executor.rs`?** A generic bounded task supervisor with a semaphore, timeouts and drain. It does not overlap with the CRI client. Its `spawn` methods have no production caller, only tests. It would suit a Gate 2F reconciler, where its limit would stack with the CRI semaphore.

## 4. Test inventory

### 4.1 Results of this audit (Windows)

| Command | Exit | Result |
|---|---|---|
| `cargo test --offline -p rustora-adapters` | 0 | 9 unit + 4 contract passed; mock-server suite ran **0 tests** |
| `cargo test --offline -p rustora-node-agent` | 0 | 22 passed |

The Gate 2E integration tests were not run.

### 4.2 CRI-related tests

| Test | Category | Runs on | Note |
|---|---|---|---|
| `config::tests` (3) | Unit | All | Timeout bounds are not tested |
| `error_map::tests` (2) | Unit | All | Three assertions for the whole mapping |
| `image::tests` (4) | Unit | All | The redaction test does not check the `auth` value |
| `invalid_image_reference_is_rejected_before_rpc` | Unit | All | Sound |
| `missing_socket_is_reported_honestly` | Unit | All | On Windows it checks only `UnsupportedPlatform` |
| `shutdown_cancels_later_operations` | Unit | All | Checks the flag only, with nothing in flight |
| `remove_image_requires_explicit_authorization_type` | Unit | All | **Vacuous**: no assertion |
| `mock_cri_supports_version_status_and_image_round_trip` | Scripted mock | Unix only | Not containerd evidence |
| `mock_cri_maps_auth_failure_and_timeout` | Scripted mock | Unix only | Accepts `Cancelled` as a timeout (D-07) |
| `worker_daemon_starts_...` and `worker_daemon_rejects_...` | Unit | All | Neither asserts anything about CRI. On Linux the first sends `Version`/`Status` to the default host socket if it is accessible |
| `worker_metrics_enforce_bounded_cardinality_under_arbitrary_inputs` | Unit | All | Read, not run here; covers CRI operation labels only |
| `real_containerd_version_status_and_image_lifecycle` | Real containerd | Linux, ignored | The only broad real-runtime test |
| `real_containerd_concurrent_pulls_and_shutdown_in_flight` | Real containerd | Linux, ignored | **The shutdown part is vacuous.** The pull future is created at line 188 but not polled until after `shutdown()`, so nothing is in flight. The result is printed, not asserted |
| `real_containerd_permission_denied_when_socket_unreadable` | Real socket | Unix, ignored | Needs a fixture that does not exist in `deploy/` |
| `real_containerd_unavailable_socket_is_typed` | Missing path | All, ignored | Never contacts containerd, despite the name |
| `real_containerd_rpc_timeout_against_silent_socket` | Test listener | Unix, ignored | Never contacts containerd; accepts four different errors |

### 4.3 Not tested anywhere

Message sanitizing, version rejection, retry and backoff in the client, semaphore limits, reconnect after restart, digest pinning, oversized responses, agent CRI bounds, and the CRI gauges and error counter.

## 5. Stale, unsupported or contradictory document claims

| Document | Claim | Finding |
|---|---|---|
| `PHASE2_IMPLEMENTATION_PLAN.md:45` | "See `GATE_2E_FINAL_IMPLEMENTATION_REPORT.md`" | The file does not exist |
| `PHASE2_IMPLEMENTATION_PLAN.md:45`, `PHASE2_ACCEPTANCE_MATRIX.md:12` | Real containerd evidence was used/recorded | `GATE_2E_TEST_EVIDENCE.md:11` says the raw logs are gone and these are "session claims that still require a successful re-run" |
| `GATE_2E_TEST_EVIDENCE.md:23`, `GATE_2E_SECURITY_REVIEW.md:18` | Restart and reconnect verified | No test or script in the repository does this |
| `GATE_2E_SECURITY_REVIEW.md:17` | "in-flight pull returned `Cancelled`" | The test has no in-flight pull (section 4.2), and the code does not cancel one (D-09) |
| `GATE_2E_ARCHITECTURE_DECISION_LOCK.md:156` | Shutdown aborts waiting and in-flight RPCs | Contradicted by the code (D-09) |
| Lock line 43 | Other CRI versions fail closed | Contradicted by the code (D-11) |
| Lock line 110 | "Settings are configurable" | Only the socket is configurable by an operator (D-18) |
| Lock line 137, `GATE_2E_CRI_CLIENT_DESIGN.md:52`, `GATE_2E_SECURITY_REVIEW.md:14` | Credentials are never included in errors; diagnostics are sanitized | Disproved for several formats (D-02) |
| `GATE_2E_CRI_CLIENT_DESIGN.md:47` | Timeouts invalidate the channel | Not when `tonic` reports the timeout first (D-07) |
| `GATE_2E_CRI_INTEGRATION_REPORT.md:14` | No CRI client or harness was added | True on 2026-12-22, superseded since. `GATE_2E_RISK_AND_LIMITATIONS.md:15` keeps it deliberately |
| `PHASE2_KNOWN_LIMITATIONS.md:12,14` | "Phase 2 executes real `containerd` pod sandboxes and containers" | No such code exists |
| `PHASE2_KNOWN_LIMITATIONS.md:18` | Gated by `#[cfg(target_os = "linux")]` | The code uses `cfg(unix)`, so macOS would attempt a connection |
| `PHASE2_ACCEPTANCE_MATRIX.md:10` | Gate 2C "NOT STARTED" | HEAD's commit message is Gate 2C.6 work, and `PHASE2_KNOWN_LIMITATIONS.md:10` lists 2C.6 as accepted with limitations |
| ADR-022 Review R1, lines 82-85 | `client.rs` absent; Gates 2D-2H not started in source | Superseded: `client.rs`, `heartbeat.rs` and `runtime.rs` now exist. `reconciler.rs` and `resources.rs` are still absent |
| ADR-024 line 35 | Variants `Timeout`, `NotFound`, `AlreadyExists`, `InvalidSpec` | The code follows the lock's different list. The last three have no lifecycle equivalent |
| ADR-024 line 36 and `PHASE2_API_AND_PROTOCOL_CONTRACTS.md:66` | Generation label | The names differ: `io.rustora.generation` and `io.rustora.workload.generation` |

Some claims do hold. The Windows test counts in the evidence document match this audit, and `GATE_2E_RISK_AND_LIMITATIONS.md:17-18` openly discloses the unused reconnect counter and the startup-only probe metrics.

The proto header says only `gogo` content was removed from `cri-api` v0.32.0. That was not checked against upstream.

## 6. Scope: sandbox and container lifecycle

### 6.1 What the accepted documents say

**ADR-024**, line 33 and line 34, define the trait without assigning a gate:

> **Pod Sandbox Lifecycle:** `run_pod_sandbox(&PodSandboxSpec)`, `stop_pod_sandbox(sandbox_id)`, `remove_pod_sandbox(sandbox_id)`, `pod_sandbox_status(sandbox_id)`, `list_pod_sandboxes(filter)`.

> **Container Lifecycle:** `create_container(sandbox_id, &ContainerSpec)`, `start_container(container_id)`, `stop_container(container_id, grace_secs)`, `remove_container(container_id)`, `container_status(container_id)`, `list_containers(filter)`.

Lines 70-71 assign the evidence:

> Gate 2E: Real Linux `containerd` connectivity, `Version` / `Status` capability discovery, image pull & inspect.

> Gate 2F: Real Linux `containerd` pod sandbox + container create/start/inspect/stop/restart/delete, idempotency, and post-kill recovery tests.

**`GATE_2E_ARCHITECTURE_DECISION_LOCK.md`**, line 60:

> Future lifecycle | Trait methods for sandbox/container lifecycle are **not** added in Gate 2E

Lines 82-85:

> ### Deferred to Gate 2F
>
> - Pod sandbox create/stop/remove/status/list
> - Container create/start/stop/remove/status/list

Line 172:

> Does not create sandboxes or containers in Gate 2E

**`PHASE2_IMPLEMENTATION_PLAN.md`**, line 45 (Gate 2E):

> Sandbox/container lifecycle remains Gate 2F.

Line 48 (Gate 2F):

> worker `reconciler.rs` (bounded per-workload pool, sandbox + container `create`/`start`/`stop`/`restart`/`delete`/inspect, deterministic RUSTORA CRI labels, idempotent restart recovery)

**`PHASE2_ACCEPTANCE_MATRIX.md`**, line 12 (Gate 2E required evidence):

> Real Linux `containerd` `Version`/`Status`, image pull & inspect, timeouts, typed errors

Line 13 (Gate 2F required evidence):

> Real Linux `containerd` create/start/stop/restart/delete/inspect, idempotency, zero duplicates/orphans after restart

### 6.2 The conflict

The new Gate 2E execution request asks for `RunPodSandbox`, `StopPodSandbox`, `RemovePodSandbox`, sandbox status and list, and `CreateContainer`, `StartContainer`, `StopContainer`, `RemoveContainer`, container status and list inside Gate 2E. It also says to follow the existing lock and not to implement Gate 2F.

These instructions cannot all be met. The lock and the plan assign exactly those operations to Gate 2F. This audit does not resolve the conflict. Under the governance rules it belongs to the Principal Architect, through a lock amendment or an ADR.

### 6.3 What lifecycle work needs that is not yet defined

| Topic | What exists | What is undefined |
|---|---|---|
| Mounts and host paths | `ContainerSpec` has no mount field and rejects unknown fields (`rustora-core/src/node.rs:777-801`) | Whether any mount is allowed, host-path policy, propagation, handling of `/etc/hosts` and `resolv.conf` |
| Security context | Non-privileged by default "with read-only/bounded options" (ADR-024 line 65; `PHASE2_SECURITY_DESIGN.md:24`) | Exact defaults for user, capabilities, seccomp, AppArmor, `no_new_privs`, read-only root and masked paths |
| Networking without CNI | "host/default sandbox networking" (ADR-024 line 61) | Whether host networking is accepted as a security trade-off. **Upstream**: containerd refuses non-host-network sandboxes when CNI is not configured |
| Logs | Nothing | Log directory, ownership, rotation, size limit, cleanup |
| Identity labels | Two label sets with different generation keys (section 5) | Which set is authoritative; how names, `uid` and `attempt` in sandbox metadata are derived |
| Sandbox spec | Named in ADR-024 only | `PodSandboxSpec` fields, DNS, hostname, cgroup parent, runtime handler, sandbox image |
| Resources | CPU and memory limits exist | Mapping to CFS quota and shares, default limits, OOM score, cgroup driver |
| Error semantics | Image-oriented variants | `AlreadyExists`, not-found for sandboxes and containers, invalid spec |
| Retry and idempotency | Assignment-level rules (`PHASE2_API_AND_PROTOCOL_CONTRACTS.md:69-72`) | What to do when a create or run call times out with an unknown outcome |
| Stop behaviour | `grace_secs` parameter in ADR-024 | Default and maximum grace, and its relation to the 120 s operation-timeout limit |
| Removal safety | Orphan removal rule for the reconciler | How the adapter guarantees it only removes RUSTORA-labelled objects |

## 7. What a real containerd run needs

| Need | Detail |
|---|---|
| Root | The start script writes to `/var/lib` and `/run` and runs containerd, which needs root for mounts. It does not call `sudo` or check for root |
| Platform | x86_64 Linux only (`ARCH="amd64"`) |
| Packages | `bash`, `curl`, `tar`, coreutils, and a Rust toolchain for the test binary. containerd, `ctr`, the shim and `runc` are downloaded |
| Downloads | GitHub releases: containerd 1.7.24 and runc 1.2.4, **without checksum verification** |
| Images | `docker.io/library/busybox:1.36.1`, by tag. `registry.k8s.io/pause:3.10` is configured but only needed for sandboxes |
| Network | HTTPS and DNS to GitHub, Docker Hub and its CDN. Docker Hub rate limits can fail the pull |
| Variables | `RUSTORA_CRI_INTEGRATION=1`, `RUSTORA_CRI_SOCKET`; also `RUSTORA_CRI_PERMISSION_TEST=1` for a separate permission run |
| Order | Run single-threaded. The image tests share one tag, and one test deletes it. The permission test needs an unreadable socket, so it cannot share a run with the others |

**State of the local Ubuntu host**, from the coordinator's `ubuntu-env.log`, not checked by this audit: containerd, runc and `crictl` are not on the PATH; `sudo` needs a password; `/sys/fs/cgroup` is `tmpfs`, which indicates cgroup v1 or hybrid rather than the cgroup v2 baseline in ADR-024. `/var/lib/rustora-g2e-containerd` exists. That suggests the harness was used before, but proves nothing about test results.

**Cleanup.** The stop script kills the daemon and removes the PID file. It leaves the binaries, image data, config, log and socket behind, and does not handle leftover shims. The tests delete the busybox image, but one test ignores cleanup errors.

**Could it touch things the test did not create?** With default settings the data, state and socket paths are separate, so the image tests should stay isolated. The exceptions are:

1. A redirected `RUSTORA_CRI_SOCKET` can affect a host runtime (D-06).
2. The image test deletes `busybox:1.36.1` even if it was there beforehand. `images_before` is printed but never used.
3. The stop script sends `kill`, then `kill -9`, to whatever PID is in the file, without checking that it is containerd. After a reboot or PID reuse, that could be an unrelated process, killed as root.
4. `chmod 666` on the socket gives every local user control of a root daemon while it runs.
5. `RUSTORA_G2E_ROOT` is used without validation.
6. **Upstream**, relevant to future lifecycle tests: shims and runc keep state under `/run/containerd`, and CNI defaults to `/etc/cni/net.d` and `/opt/cni/bin`. Those paths are shared with a host containerd and are not isolated by this config.

The "ready" message prints the requested version, not the version of the binary. An existing binary is reused without a check, so version evidence must come from CRI `Version`.
