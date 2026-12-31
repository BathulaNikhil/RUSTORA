# Gate 2E Architecture Decision Lock

- **Date:** 2026-12-23
- **Branch:** `main`
- **HEAD:** `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Status:** Locked for Gate 2E implementation
- **Depends on:** Gate 2D `GATE_2D_ACCEPTED_WITH_LIMITATIONS`
- **Does not rewrite:** ADR-013, ADR-022, ADR-024, ADR-025, ADR-031–ADR-037, Gate 2D reports, or Phase 3 reports

This lock resolves Gate 2E decisions from accepted architecture. It does not invent incompatible contracts.

---

## Baseline recorded before source changes

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |
| Toolchain | `rustc 1.100.1` / `cargo 1.100.1` |
| Working tree | Dirty; all pre-existing Phase 3 / Gate 2D changes preserved |
| `ContainerRuntimeAdapter` before Gate 2E | Minimal `version` + `pull_image` stub in `crates/rustora-adapters/src/runtime.rs` |
| Gate 2D runtime-code change | None. Gate 2D added node registration/heartbeat only |
| CRI proto before Gate 2E | Absent |
| Ubuntu 24.04.1 host `containerd` / CRI socket | Absent |
| Docker Desktop | Available (`29.10.1`, Linux engine). Docker Desktop's own `containerd v2.4.2` is **not** the Gate 2E test target |

---

## G2E-DEC-01 — CRI transport

**Decision:** Use Kubernetes CRI **v1** (`package runtime.v1`) over a local Unix domain socket with `tonic` gRPC.

| Topic | Lock |
|---|---|
| Protocol | `runtime.v1.RuntimeService` and `runtime.v1.ImageService` |
| Source | Vendored `api/proto/cri/v1/api.proto` from `kubernetes/cri-api` `v0.32.0` |
| Adaptation | Remove `gogo` imports/options only. RPC names and field numbers stay identical |
| Codegen | `tonic-prost-build` + `protoc-bin-vendored`, matching `crates/rustora-api/build.rs` |
| Transport | `#[cfg(unix)]`: `tonic::transport::Endpoint::connect_with_connector` + `tokio::net::UnixStream` + `hyper_util::rt::TokioIo` |
| Non-Unix | `RuntimeError::UnsupportedPlatform`. No fake runtime |
| Forbidden | Hand-crafted protobuf, Docker Engine API, `ctr`/`crictl`/shell, `containerd.services.*` internal APIs |
| Compatibility assumption | CRI API version string must be `v1` or `runtime.v1`. Other versions fail closed as `UnsupportedCriVersion` |
| Target runtime | `containerd` exposing CRI v1. CRI-O remains a later replaceable adapter behind the same trait |

Business logic MUST NOT depend on generated protobuf types. Generated types stay inside `rustora-adapters` CRI modules.

---

## G2E-DEC-02 — Runtime adapter boundary

| Component | Responsibility |
|---|---|
| `ContainerRuntimeAdapter` | Stable replaceable trait. Typed RUSTORA inputs/outputs. No protobuf, no tonic types |
| `ContainerdRuntimeAdapter` | Production adapter implementing the trait via the CRI client |
| CRI client | Connection, deadlines, RuntimeService/ImageService RPCs, reconnect, shutdown |
| Runtime configuration | Socket path, connect/operation/pull timeouts, max concurrency, retry bounds |
| Runtime health/status | `runtime_status()` and `readiness()` returning typed conditions |
| Image operations | Validate, list, inspect, pull, remove |
| Future lifecycle | Trait methods for sandbox/container lifecycle are **not** added in Gate 2E |

`apps/rustora-agent` remains a thin CLI. Worker runtime usage belongs in `rustora-node-agent`, which may depend on `rustora-adapters` per ADR-022. `rustora-adapters` continues to depend only on `rustora-core` among workspace crates.

---

## G2E-DEC-03 — Supported operations

### Gate 2E delivers

- Runtime version (`Version`)
- Runtime status (`Status`)
- Runtime readiness (`RuntimeReady` condition)
- CRI connectivity and bounded reconnect
- Image listing (`ListImages`)
- Image inspection (`ImageStatus`)
- Image pull (`PullImage`)
- Image removal (`RemoveImage`) with explicit authorization
- Image reference validation
- Image filesystem info (`ImageFsInfo`) as ADR-024 image operation
- Runtime capability discovery from Version + Status handlers/features

### Deferred to Gate 2F

- Pod sandbox create/stop/remove/status/list
- Container create/start/stop/remove/status/list
- Workload reconciliation, restart recovery, orphan handling
- Live probes, ConfigMap/Secret mounts
- CNI/CSI
- Node `Ready`/`NotReady` mapping from runtime health

ADR-024 lists the full lifecycle trait. Gate 2E implements the Gate 2E-compatible discovery and image subset only. Lifecycle methods are not stubbed as successful no-ops.

ADR-024 Gate 2E validation evidence remains: real Linux `containerd` connectivity, `Version`/`Status`, image pull and inspect.

---

## G2E-DEC-04 — Runtime configuration

| Setting | Default | Bounds |
|---|---|---|
| Socket path | `/run/containerd/containerd.sock` (`--cri-socket` / `RUSTORA_CRI_SOCKET`) | Non-empty path |
| Connect timeout | 5s | 1..=30s |
| Operation timeout | 30s | 1..=120s |
| Pull timeout | 300s | 1..=900s |
| Max concurrent runtime operations | 8 | 1..=64 |
| Reconnect attempts | 4 | Bounded `RetryPolicy` |
| Linux support | Unix domain sockets | Required for real CRI |
| Unsupported platform | Windows and other non-Unix | Typed `UnsupportedPlatform` |

Settings are configurable. Production values are not silently hardcoded beyond documented defaults already used by the agent CLI.

Daemon startup validates configuration. Missing runtime is reported honestly. Gate 2D process `/readyz` remains daemon lifecycle + local checkpoint so accepted Gate 2D behavior is preserved. CRI readiness is a separate typed signal and metric. Node `Ready`/`NotReady` stays deferred.

---

## G2E-DEC-05 — Error model

`RuntimeError` distinguishes:

- `RuntimeUnavailable`
- `SocketMissing`
- `PermissionDenied`
- `ConnectionTimeout`
- `DeadlineExceeded`
- `UnsupportedCriVersion`
- `RuntimeNotReady`
- `ImageNotFound`
- `InvalidImageReference`
- `ImagePullFailed`
- `AuthenticationFailed`
- `RegistryUnavailable`
- `ResourceExhausted`
- `UnsupportedPlatform`
- `Cancelled`
- `Internal`

Each variant maps to `RustoraError` with a stable `runtime.category` detail. Underlying diagnostics are sanitized. Credentials, tokens, and auth headers are never included.

CRI failures are never converted into success or empty success payloads.

---

## G2E-DEC-06 — Image pull and registry authentication

- Image references are normalized and validated before any RPC.
- Accepted forms: `name`, `name:tag`, `name@sha256:<digest>`, `registry[:port]/name[:tag|@digest]`.
- Reject empty values, whitespace, control characters, URL schemes, embedded `user:password@`, and malformed digests.
- Registry authentication is optional in-memory `RegistryAuth` on the pull request.
- Supported credential fields: username/password, auth string, identity token, registry token, server address.
- Secrets use redacted `Debug` and are never logged or persisted.
- No new secrets-management architecture and no plaintext credential files.
- Anonymous pull is used when auth is absent.
- Unsupported: docker config persistence, cloud IAM helpers, and credential rotation. Those cases fail closed or pull anonymously; they are documented limitations.
- Pull timeout is independent of the default operation timeout.
- Transient registry unavailability may retry within bounded `RetryPolicy`. Authentication failure does not retry.
- Cancellation/shutdown aborts waiting and in-flight RPCs by dropping the future / applying the deadline.

---

## G2E-DEC-07 — Runtime ownership and safety

The adapter:

- Talks only to the local CRI socket
- Never accesses etcd or PostgreSQL
- Never mutates control-plane state
- Never shells out to manage containers
- Never manipulates containerd internal storage
- Never deletes images or runtime resources during initialization
- Removes an image only through an explicit `ImageRemovalAuthorization`
- Uses bounded timeouts and a concurrency semaphore
- Does not create sandboxes or containers in Gate 2E

---

## Integration constraints preserved

1. Worker logic in `rustora-node-agent`
2. Thin `apps/rustora-agent`
3. No worker dependency on `rustora-state`, `etcd-client`, PostgreSQL, or `rustora-api`
4. Worker-to-control-plane HTTPS+mTLS
5. `--grpc-bind` remains loopback-only
6. CRI is local to the worker host
7. Gate 2D heartbeat/registration semantics unchanged
8. Phase 3 contracts unchanged
9. Gate 2F–2H unimplemented

---

## Real-runtime test environment

Ubuntu 24.04.1 WSL currently has no host `containerd`. Gate 2E will use an isolated disposable `containerd` process or privileged container with a dedicated socket and data directory. Docker Desktop's production/engine `containerd` will not be used as the test target. Pre-existing images and containers will not be deleted.

---

# Addendum 2026-12-28

- **Authority:** Owner decision of 2026-12-28, recorded in ADR-038
- **Input:** `GATE_2E_EXISTING_CRI_IMPLEMENTATION_AUDIT.md` (defects `D-01` to `D-31`, section 6.3)
- **Status:** Locked. Not implemented and not validated at the time of writing
- **Rule:** The text above this line is unchanged. Where it conflicts with this addendum, the addendum applies

Statements marked **Upstream** describe containerd behaviour from general knowledge. They were not checked against containerd source or a running daemon while writing this. Each one needs a real test before it is relied on.

## What this addendum supersedes

| Earlier text | Status |
|---|---|
| DEC-01: "CRI API version string must be `v1` or `runtime.v1`" | **Superseded** by DEC-10: only `v1`. "Other versions fail closed as `UnsupportedCriVersion`" stands |
| DEC-02: "Trait methods for sandbox/container lifecycle are **not** added in Gate 2E" | **Superseded** by DEC-08 |
| DEC-03, "Deferred to Gate 2F", first two bullets (pod sandbox and container create/start/stop/remove/status/list) | **Superseded** by DEC-08. The other four bullets stand |
| DEC-03: "Gate 2E implements the Gate 2E-compatible discovery and image subset only" | **Superseded** by DEC-08. "Lifecycle methods are not stubbed as successful no-ops" stands |
| DEC-03: "ADR-024 Gate 2E validation evidence remains: real Linux `containerd` connectivity, `Version`/`Status`, image pull and inspect" | **Extended** by DEC-25 with lifecycle evidence |
| DEC-03: "Runtime readiness (`RuntimeReady` condition)" | **Superseded** by DEC-09: `Ready` also needs `NetworkReady` |
| DEC-04, socket path bound "Non-empty path" | **Superseded** by DEC-11 |
| DEC-04, "Max concurrent runtime operations", default 8 | **Narrowed** by DEC-22: pulls and probes have their own limits |
| DEC-04, "Reconnect attempts", 4, "Bounded `RetryPolicy`" | **Narrowed** by DEC-21: a CRI-specific limit of 1 to 10 |
| DEC-05, the list of variants | **Extended** by DEC-20. No variant is removed |
| DEC-06, "Accepted forms" | **Extended** by DEC-18 with `name:tag@sha256:<digest>` |
| DEC-06: "Secrets use redacted `Debug`" | **Strengthened** by DEC-19: secret types are also not serializable |
| DEC-06: "Cancellation/shutdown aborts waiting and in-flight RPCs by dropping the future / applying the deadline" | **Superseded** by DEC-21: an explicit cancellation signal |
| DEC-07: "Removes an image only through an explicit `ImageRemovalAuthorization`" | **Strengthened** by DEC-19: the marker alone is not enough |
| DEC-07: "Uses bounded timeouts and a concurrency semaphore" | **Superseded** by DEC-22: three separate limits |
| DEC-07: "Does not create sandboxes or containers in Gate 2E" | **Superseded** by DEC-08 for explicit adapter calls. Nothing is created during initialization or by the agent |
| Integration constraint 9: "Gate 2F–2H unimplemented" | **Narrowed**: stands for everything except the operations moved by DEC-08 |
| Test environment: "or privileged container" | **Superseded** by DEC-25: an isolated process only |

Everything else in DEC-01 to DEC-07 stands. In particular, `rustora-adapters` depends only on `rustora-core` among workspace crates, `/readyz` keeps its Gate 2D meaning, and Node `Ready`/`NotReady` stays deferred.

---

## G2E-DEC-08 — Lifecycle scope and surface

- **Context:** The request and the lock disagreed about where sandbox and container operations belong (audit 6.2).
- **Options:** (a) keep them in Gate 2F; (b) move operations and reconciler; (c) move only the adapter operations.
- **Selected:** (c), by owner decision. `ContainerRuntimeAdapter` gains run/stop/remove/status/list for sandboxes and create/start/stop/remove/status/list for containers. No REST, gRPC, heartbeat, CLI or agent code calls them in Gate 2E. Non-Unix returns `UnsupportedPlatform`.
- **Rationale:** The operations can be proven alone, before a reconciler depends on them.
- **Consequences:** Gate 2F keeps reconciliation, assignment execution, restart recovery, adoption, orphans, restart policy, probes, ConfigMap/Secret injection and mounts.
- **Security impact:** There is no remote way to start a container in this gate.
- **Testing:** A source-level test fails if `rustora-node-agent`, `rustora-api` or `apps/` calls a mutating lifecycle method. A Windows test checks `UnsupportedPlatform` for every method.
- **Compatibility:** Additive trait methods. No public API or wire change.

## G2E-DEC-09 — Runtime state model

- **Context:** The current `connected` and `runtime_ready` flags go stale and hide the reason (D-03, D-14).
- **Options:** (a) keep two booleans; (b) treat `RuntimeReady` alone as ready and show the network elsewhere; (c) one typed state with separate network readiness.
- **Selected:** (c), with exactly these states:

| State | Meaning |
|---|---|
| `Pending` | Not probed yet |
| `Unavailable` | No usable answer: socket missing, denied or untrusted, connect failure, timeout, or RPC failure. Carries the error category |
| `Unsupported` | Non-Unix platform, `runtime_api_version` other than `v1`, runtime name other than `containerd`, or CRI service not implemented |
| `Degraded` | Connected and supported, but not fully ready. Carries a non-empty set of reasons: `RuntimeNotReady`, `NetworkNotReady` |
| `Ready` | `Version` and `Status` both succeeded in the same probe, and `RuntimeReady` and `NetworkReady` are both true |

  `runtime_ready` and `network_ready` are also separate fields next to the state. A runtime without CNI is `Degraded{NetworkNotReady}` with `runtime_ready=true` and `network_ready=false`. A missing condition counts as false.
- **Rationale:** CRI defines `RuntimeReady` as enough for host-network containers only. Calling that `Ready` would hide the missing network.
- **Consequences:** The isolated test daemon has no CNI, so it is never `Ready`. Image operations still work in that state.
- **Security impact:** A stale or impersonated socket cannot keep a "ready" report alive.
- **Testing:** One test for each state and for both `Degraded` reasons, alone and together. A real run without CNI must give `Degraded{NetworkNotReady}`.
- **Compatibility:** Replaces the internal `RuntimeReadiness` type. No wire change.

## G2E-DEC-10 — Version and capability check

- **Context:** The current check accepts almost any version (D-11).
- **Options:** (a) accept either version field; (b) require an exact API version and refuse untested containerd versions; (c) require the exact API version and report untested containerd versions.
- **Selected:** (c).
  - `runtime_api_version` must equal `v1` exactly. The `version` field, normally `0.1.0`, is recorded and never judged. Anything else is `UnsupportedCriVersion`.
  - `runtime_name` must equal `containerd`. Anything else is `UnsupportedRuntime`.
  - The baseline is `1.7.x` and `2.0.x` (ADR-024). Other, unparsable or pre-release versions still work, but `version_support` is `OutsideBaseline`, and each new connection logs one warning. Versions in range are `WithinBaseline`. That is not a claim that the exact version was tested. The evidence document lists exact versions.
  - Capabilities come only from RPC results: `Status` handlers, `Status` features, and `Unimplemented` replies. The version string never enables a feature.
- **Rationale:** Refusing every new patch or minor release would break upgrades. Accepting them silently would be dishonest.
- **Consequences:** An operator can run an untested version, and it is visible.
- **Security impact:** Unknown protocol versions fail closed.
- **Testing:** Reject `v1alpha2`, `v2`, `runtime.v1`, `1.0` and empty, each with `version=0.1.0`. Check both `version_support` values and `Unimplemented`.
- **Compatibility:** `runtime.v1` is no longer accepted. CRI-O needs its own adapter behind the same trait.

## G2E-DEC-11 — Socket trust

- **Context:** Only the existence of the path is checked, so a local user could impersonate the runtime and receive registry credentials (D-12).
- **Options:** (a) path checks only; (b) peer credentials only; (c) both, on every connection.
- **Selected:** (c). The checks run inside the connector, so they also cover reconnects made by `tonic`.
  1. The path is absolute and has no `..` or `.` component. This is checked at startup.
  2. The parent directory is resolved to its real path, so `/var/run` linking to `/run` works. The final component must not be a symlink.
  3. Every directory on the resolved path is owned by root or by the agent's own uid. None is world-writable, or writable by a group other than gid 0, unless it is sticky.
  4. The target is a socket, owned by root or by the agent's uid, and not world-writable.
  5. After connecting, `UnixStream::peer_cred` must report uid 0 or the agent's uid. The channel is used only if this passes.

  The agent learns its own uid from `peer_cred` on a local `UnixStream::pair`. This needs no `unsafe` and no new dependency. An invalid configured path is an error. There is never a fallback to the default path. File checks run in `spawn_blocking` within the connect timeout.
- **Rationale:** Path checks alone leave a gap between check and use. The peer check applies to the connection that is actually used.
- **Consequences:** A socket with mode `0666` is refused, including the one the old harness created. An agent in a user namespace may see an unmapped peer uid and be refused.
- **Security impact:** Closes local impersonation by any user other than root or the agent's own uid. It does not protect against root.
- **Testing:** Each rule has a negative test in a temporary directory, plus a symlinked parent that passes. The wrong-peer test needs root. A missing parent permission must give `PermissionDenied`, not `SocketMissing`.
- **Compatibility:** containerd's usual `0660 root` socket passes. Stricter than before for custom sockets.

## G2E-DEC-12 — Pod sandbox specification and identity

- **Context:** ADR-024 names `PodSandboxSpec` but defines no fields, and two label sets exist (audit 6.3).
- **Options:** (a) pass CRI fields through; (b) reuse public workload types; (c) a separate typed spec.
- **Selected:** (c).
  - **Identity:** namespace (DNS label), name (DNS subdomain), uid (canonical UUID) and attempt, sent as CRI metadata.
  - **Labels:** `io.rustora.managed`, `io.rustora.node`, `io.rustora.namespace`, `io.rustora.workload.name`, `io.rustora.workload.uid` and `io.rustora.workload.generation`, from `PHASE2_API_AND_PROTOCOL_CONTRACTS.md` §4. ADR-024's `io.rustora.generation` is the older, shorter name for the same value and is not written. Containers also carry `io.rustora.container.name`. The adapter sets these labels. A caller cannot supply or override them.
  - **State:** only `Ready` and `NotReady` exist.
  - **Runtime handler:** empty by default. Any other value must be one that `Status` reports. **Upstream**: containerd 1.7 may report no handlers, and then only the default works.
  - **Network:** `PodNetwork` is the default. If `Status` reports `NetworkReady=false`, it fails with `NetworkNotReady` before any create. `HostNetwork` must be chosen explicitly.
  - **Other namespaces:** IPC is per pod, PID is per container. Host PID and host IPC are not representable. User namespaces are not used.
  - **Hostname:** a DNS label of at most 63 bytes, required with `PodNetwork`. It is empty with `HostNetwork`, as CRI allows only there.
  - **DNS:** at most 3 IP servers, 32 search domains and 16 options, all validated. If absent, **Upstream**: containerd uses the host's `resolv.conf`.
  - **Logs:** the root directory comes from the operator (DEC-23). The sandbox directory is `<root>/<uid>/<attempt>`, created by the adapter with mode `0750`. Existing directories must be real directories, owned by root or the agent's uid, and not world-writable. The container log path is always the relative name `<container>_<attempt>.log`.
  - **Not available:** port mappings, sysctls, cgroup parent and caller annotations.
  - **Sandbox security context:** `privileged=false`, seccomp `RuntimeDefault`, read-only root.
- **Rationale:** The uid keeps directory names within the 255-byte limit. Namespace plus name plus uid could exceed it.
- **Consequences:** Without CNI, the default sandbox cannot start. RUSTORA does not rotate or delete logs in this gate, so they can fill the disk.
- **Security impact:** Host networking shares the host's network stack, including loopback services such as the agent's diagnostics port. It is logged as a warning every time.
- **Testing:** Validation of every field, exact labels on the real object, `NetworkNotReady` without CNI, a real `HostNetwork` sandbox, log path traversal attempts, and directory modes.
- **Compatibility:** Internal type. Public workload contracts are unchanged. The label contract lists seven labels for "every sandbox and container". A sandbox has no container name, so it carries six.

## G2E-DEC-13 — Container specification and security defaults

- **Context:** The security defaults were undefined (audit 6.3). The public `ContainerSpec` has no user, capability or mount fields and rejects unknown fields.
- **Options:** (a) extend the public spec; (b) pass security options through; (c) a separate adapter type with safe defaults and no unsafe fields.
- **Selected:** (c). Mounts, devices, CDI devices and privileged mode have no field. Every row below is sent explicitly:

| Setting | Value |
|---|---|
| Privileged | `false` |
| Capabilities | Drop `ALL`. The typed allow-list contains only `NET_BIND_SERVICE` and is empty by default. No ambient capabilities |
| `no_new_privs` | `true` |
| Seccomp | `RuntimeDefault`, always set. **Upstream**: an unset profile can mean unconfined |
| AppArmor | `RuntimeDefault` only when `/sys/module/apparmor/parameters/enabled` is `Y`. Otherwise unset and reported as not applied. **Upstream**: containerd rejects an explicit profile when AppArmor is unavailable, and applies its default when the field is unset and AppArmor is on |
| Root filesystem | Read-only. Typed opt-out `Writable` |
| Namespaces | PID `CONTAINER`, IPC `POD`, network copied from the sandbox's reported mode |
| Masked paths | `/proc/acpi`, `/proc/asound`, `/proc/kcore`, `/proc/keys`, `/proc/latency_stats`, `/proc/timer_list`, `/proc/timer_stats`, `/proc/sched_debug`, `/proc/scsi`, `/sys/firmware`, `/sys/devices/virtual/powercap` |
| Read-only paths | `/proc/bus`, `/proc/fs`, `/proc/irq`, `/proc/sys`, `/proc/sysrq-trigger` |
| Supplemental groups | None. `Strict` policy when `Status` reports support for it. Otherwise the image's `/etc/group` can still add groups, and this is logged |
| Interactive | `stdin`, `stdin_once` and `tty` are `false` |

  - **User:** image default, or a numeric uid and gid, both at least 1. The public spec has no user field, so most containers will use the image's user, often root. That root is uid 0 on the host too, limited by the settings above. The adapter does not refuse root in this gate.
  - **Image:** referenced by a confirmed image ID (`sha256:<64 hex>`), not by tag, so a moved tag cannot change what runs.
  - **Environment:** values are treated as secrets. `Debug` shows names only. Command and arguments are not logged. Unresolved ConfigMap references and probes have no field.
- **Rationale:** A field that does not exist cannot be misused. Explicit lists remove any doubt about what an empty list means. Accounts of containerd differ on that point, and this decision does not depend on it.
- **Consequences:** Many common images will not run with these defaults. Gate 2F must decide how public workloads request an opt-out.
- **Security impact:** This is the main container hardening control. Residual risks are host uid 0 without a user namespace, no AppArmor on hosts that lack it, and no process-count limit, because CRI has no field for one.
- **Testing:** Read from inside a running container: `CapEff` and `CapBnd` are zero, `NoNewPrivs` is 1, `Seccomp` is 2, `/proc/kcore` is masked, `/proc/sys` is read-only, writing to `/` fails, and PID 1 is the container's own process. Repeat with each opt-out.
- **Compatibility:** The public `ContainerSpec` and its wire format do not change.

## G2E-DEC-14 — Resource limits

- **Context:** The public spec has optional CPU and memory limits, and their mapping was undefined.
- **Options:** (a) invent default limits; (b) clamp values that are out of range; (c) map what is given, reject what cannot be honoured, and document absence.
- **Selected:** (c). CPU period is 100,000 µs and quota is `millicores × 100` µs, for 10 to 1,024,000 millicores. Memory is at least 4 MiB and fits in a signed 64-bit integer. Out-of-range values are `InvalidSpec`. CPU shares, cpusets, huge pages, swap and OOM score are not set.
- **Rationale:** The kernel's minimum quota is 1,000 µs, which is 10 millicores. A silent clamp would apply a limit nobody asked for.
- **Consequences:** The public contract accepts 1 to 9 millicores, but the adapter rejects them. Gate 2F must report this clearly. Swap behaviour is containerd's own.
- **Security impact:** A container without limits can exhaust the node. Each such create logs a warning.
- **Testing:** Boundary values, and the real cgroup files for both limits.
- **Compatibility:** Verified on cgroup v1 only until a cgroup v2 host is available.

## G2E-DEC-15 — State mapping

- **Context:** The protobuf default for a container state is `CREATED`, so a missing or unknown value could be misread.
- **Options:** (a) pass CRI values through; (b) add derived states such as healthy; (c) map strictly.
- **Selected:** (c). Container states are `Created`, `Running`, `Exited` and `Unknown`. An unrecognized number is `Unknown`. A reply without a status message is an error. Timestamps of zero or less are `None`. `finished_at` is set only for `Exited`. `exit_code` is set only for `Exited` with a non-zero `finished_at`, as the proto comments define. `reason` and `message` are sanitized.
- **Rationale:** Consumers must be able to tell "exited with 0" from "not known".
- **Consequences:** The adapter makes no health or readiness claim about a workload.
- **Security impact:** Container-controlled text is sanitized and bounded.
- **Testing:** A table test for every state, unknown numbers, zero timestamps, a missing status, and real exit codes 0 and 7.
- **Compatibility:** Internal types. Mapping to public `NodeWorkloadStatus` belongs to Gate 2F.

## G2E-DEC-16 — Idempotency and unknown outcomes

- **Context:** The existing retry loop must not be reused for creates (D-17).
- **Options:** (a) retry creates and rely on containerd's name check; (b) never retry and return a plain timeout; (c) never retry, look up first, and report unknown outcomes explicitly.
- **Selected:** (c).
  - **Before a create:** list by identity labels, then compare the metadata exactly. If a match exists, return `AlreadyExists` with its ID. Creates for the same identity do not run concurrently inside the adapter. The second caller gets `FailedPrecondition`.
  - **No automatic retry** of `RunPodSandbox`, `CreateContainer` or `StartContainer` once the request may have been sent. A failure in the adapter's own connect step is a definite "not sent".
  - **Unknown outcome:** a timeout, cancellation, `Unavailable`, `Cancelled`, or any status with a transport error as its source returns `OutcomeUnknown` with the operation and identity. The caller resolves it by listing with the identity labels, or by container status for a start. If the caller drops the future, there is no error to return and the same lookup applies.
  - **Failed `RunPodSandbox` with a definite error:** the adapter looks up the identity once. It stops and removes the object only if there is exactly one match on all labels and metadata, and it is `NotReady`. A cleanup failure is logged and never replaces the original error. After `OutcomeUnknown` there is no automatic cleanup.
  - **Start:** requires state `Created`, otherwise `FailedPrecondition`. An exited container is never started again. A restart is a new attempt.
  - **Stop and remove:** not found is success.
- **Rationale:** A duplicate container is worse than an error that the caller can resolve.
- **Consequences:** Gate 2F must handle `OutcomeUnknown`. **Upstream**: containerd also reserves names built from the metadata, which backs up the lookup. Its container names do not include the sandbox attempt, so old containers must be removed before a replacement sandbox reuses a container attempt.
- **Security impact:** Cleanup cannot remove an object that is not proven to be ours.
- **Testing:** Repeat each create and expect the same ID in `AlreadyExists`. Use a mock that commits and then drops the connection, one that times out, and one that fails and leaves a partial sandbox. Count requests to prove there was no retry.
- **Compatibility:** New error variants (DEC-20).

## G2E-DEC-17 — Ownership and stop order

- **Context:** ADR-024 relies on labels, but nothing makes the adapter check them.
- **Options:** (a) trust the caller; (b) check in the reconciler; (c) check in the adapter on every change.
- **Selected:** (c).
  - Stop, start, remove and create-in first read the object's status. They continue only if `io.rustora.managed=true` and `io.rustora.node` equals this node. Otherwise they return `NotManaged`.
  - IDs must be 64 lowercase hex characters, and the returned ID must be equal. **Upstream**: containerd accepts shortened IDs, which could match another object.
  - Create-in also requires a `Ready` sandbox whose identity matches the given sandbox spec. CRI does not return DNS settings, so a mismatch there cannot be detected.
  - Lists always filter on managed and node labels, and the result is checked again.
  - **Stop order:** stop each container with its grace period, stop the sandbox, remove the containers, remove the sandbox.
  - Stopping or removing a sandbox is refused with `FailedPrecondition` while any of its containers is `Running` or `Unknown`, or is not ours. **Upstream**: both calls kill running containers without grace.
  - Grace is an explicit argument from 0 to the configured maximum. The RPC deadline is the grace period plus the operation timeout.
- **Rationale:** The check belongs where the damage would happen, so every future caller gets it.
- **Consequences:** Each change costs one or two extra reads. A container started by another client between check and call can still be killed.
- **Security impact:** Foreign containers on the same daemon are not touched. Labels can be forged by anyone with socket access.
- **Testing:** Objects without labels, with another node's name, and foreign containers inside our sandbox must survive every call. Test short IDs, stop order, and grace with a process that ignores SIGTERM.
- **Compatibility:** Requires the node name in the adapter configuration.

## G2E-DEC-18 — Image pull integrity and registry trust

- **Context:** A requested digest is ignored and a pull is not confirmed (D-01, D-15, D-20).
- **Options:** (a) trust the pull response; (b) verify after pulling by tag; (c) pull by digest and confirm.
- **Selected:** (c).
  - `ImageSpec.digest` is combined into the reference. If the reference already has a digest, the two must be equal. Digests are `sha256:` plus 64 lowercase hex characters.
  - For `name:tag@digest`, the adapter sends `name@digest`. The tag is kept for display and is never verified.
  - A pull succeeds only when `ImageStatus` finds the image by the requested reference and by the returned ID, and both give the same ID. With a digest, `repo_digests` must contain it. Otherwise the result is `ImagePullFailed`.
  - Concurrent pulls of the same reference are allowed, within the pull limit. They are not merged, because a caller without credentials must not share another caller's authenticated pull.
  - Registry TLS and mirrors are containerd's configuration. RUSTORA has no option to disable TLS. `server_address` is required when credentials are given, and must equal the registry of the reference. An unqualified name means `docker.io`.
  - A colon is valid in a name only as the port of the first component.
- **Rationale:** The digest is the only proof of content. A tag is not.
- **Consequences:** Pulling by tag gives no integrity guarantee, and the result says which kind it was. An image already on the node can be used without credentials. Policy for that belongs to Gate 2F.
- **Security impact:** Closes silent digest bypass and sending credentials to the wrong registry.
- **Testing:** Correct, wrong and mismatched digests, `name:tag@digest`, a mock that returns success without an image, and a mismatched registry. Real pulls by tag and by digest.
- **Compatibility:** Uppercase digests and credentials without a server address are now rejected.

## G2E-DEC-19 — Image removal and credentials

- **Context:** Any caller can build the removal marker (D-13), and credentials can be serialized (D-19).
- **Options for removal:** (a) keep the marker; (b) disallow removal; (c) require proof of what is removed.
- **Options for secrets:** (a) depend on `rustora-security`; (b) move `Redacted` to `rustora-core`; (c) a small local type.
- **Selected:** (c) for both.
  - `ImageRemovalAuthorization` carries the expected image ID, an actor and a reason. It has no default or constant constructor.
  - Removal is refused if the ID behind the reference differs, the image is pinned, any container on the runtime uses it, or it has other references and the caller did not accept losing them. If the container list cannot be read, removal is refused. An absent image is success.
  - Credentials and environment values use a local `SecretString` with redacted `Debug` and `Display` and no `Serialize`. `RegistryAuth` and `ImageSpec` lose `Serialize` and `Deserialize`.
- **Rationale:** A local type keeps the crate boundary of DEC-02 and ADR-022. The workspace rule names `rustora_security::Redacted<T>`. This is a recorded deviation with the same effect.
- **Consequences:** **Upstream**: removal deletes every reference to the image ID. A container created between check and removal is not covered. Memory is not wiped, because the generated request types hold plain copies.
- **Security impact:** Prevents accidental removal and accidental credential output.
- **Testing:** One test for each refusal, and a real image in use. Serialization of secrets must not compile. `Debug` output must contain no secret, including `auth`.
- **Compatibility:** Breaking inside the workspace only. The current users are the adapter, the agent and tests.

## G2E-DEC-20 — Error model and sanitizer

- **Context:** Errors are classified by English text, and the sanitizer can panic and leak (D-02, D-07, D-08, D-16, D-22).
- **Options:** (a) extend the text matching; (b) use gRPC codes only; (c) codes first, with text only where containerd gives nothing better.
- **Selected:** (c).
  - **New variants:** `NotFound`, `AlreadyExists`, `InvalidSpec`, `NotManaged`, `OutcomeUnknown`, `FailedPrecondition`, `NetworkNotReady`, `UntrustedSocket`, `UnsupportedRuntime` and `InvalidConfiguration`.
  - `Unavailable` during a pull is `RuntimeUnavailable`. Registry errors need registry text in a status that the server sent.
  - `Cancelled` is returned only after the adapter's own cancellation signal. The adapter's deadline is `DeadlineExceeded`, including when `tonic` reports it as "Timeout expired".
  - `Unimplemented` is `UnsupportedRuntime`, which gives the state `Unsupported`. `OutOfRange` from an oversized reply is `ResourceExhausted`.
  - Text rules live in one table. Each rule names the containerd version where the real message was captured. "Pull access denied" is ambiguous, so it is `ImagePullFailed` and not retried. `AuthenticationFailed` needs an explicit 401 or authentication message.
  - **Sanitizer:** redacts every match, without regard to case: `Bearer` and `Basic` values, key-value and JSON forms of password, secret, token, auth, key and cookie, URL userinfo, and all URL query strings. It also removes the exact credentials used for that call. It replaces control characters and truncates to 512 bytes on a character boundary, after redaction. It applies to every string from the runtime.
- **Rationale:** Codes are stable and messages are not.
- **Consequences:** Some registry failures stay generic. The exact text rules cannot be fixed until real messages are captured.
- **Security impact:** Removes a remotely triggered panic and known credential leaks.
- **Testing:** A table test for every gRPC code and operation, captured real messages, and sanitizer tests with multi-byte text at every offset near the limit. The existing assertion that "pull access denied" is `AuthenticationFailed` must change.
- **Compatibility:** Each variant maps to an existing `ErrorCode`. `OutcomeUnknown` maps to `Unavailable` and is marked as not safe to retry.

## G2E-DEC-21 — Deadlines, cancellation and retry

- **Context:** Deadlines exclude queueing, shutdown does not stop work, and retries multiply long timeouts (D-09, D-10, D-17).
- **Options for cancellation:** (a) `tokio_util::sync::CancellationToken`; (b) `tokio::sync::watch`.
- **Selected:** (b). `tokio` is already a dependency of the adapter with the `sync` feature. `tokio-util` is in `Cargo.lock` only indirectly, so using it would add a direct dependency without need.
  - One deadline covers queue wait, connect, all attempts, backoff and the RPC. The `grpc-timeout` header is set slightly longer, so the adapter's timer decides.
  - Shutdown sets the signal and closes the queues. Queued work, backoff and in-flight calls end promptly. Creates already sent return `OutcomeUnknown`. New calls return `Cancelled`. Shutdown never stops containers.
  - **Retry:** connect failures, and read-only RPCs on `RuntimeUnavailable`. Pulls retry only on `RuntimeUnavailable` and `RegistryUnavailable`. Deadlines, local overload, removals and all lifecycle changes are not retried.
  - **Backoff:** exponential, with a random delay between half and all of the computed value. The randomness comes from the standard library's `RandomState`, which is enough to spread load and is not used for security.
- **Rationale:** A caller's timeout should mean what it says.
- **Consequences:** After a dropped RPC, containerd is told to cancel but may already have done the work. **Upstream**: a cancelled pull can leave partial content until garbage collection. A cancelled stop may have sent SIGTERM without the later SIGKILL.
- **Security impact:** Bounds the time that a slow runtime or registry can hold resources.
- **Testing:** Cancel while queued, in backoff and in flight, each with a time limit and a polled future. Prove that total time never exceeds the deadline. Check that jitter stays in range.
- **Compatibility:** `Cargo.lock` gains no package.

## G2E-DEC-22 — Concurrency and size limits

- **Context:** Eight slow pulls can block all probes (D-10), and response size is limited only by a library default (D-21).
- **Options:** (a) one shared limit; (b) one for pulls and one for the rest; (c) three classes.
- **Selected:** (c). Probes have 1 permit, pulls have 2 by default, and everything else has 8 by default. Waiting for a permit is limited by the queue timeout and then returns `ResourceExhausted`. Connecting is single-flight. A late failure does not discard a newer connection. The largest reply is 16 MiB and the largest request is 4 MiB. Both are fixed constants.
- **Rationale:** With only two classes, eight long container stops could still block probes.
- **Consequences:** The total number of concurrent RPCs is the sum of the three limits.
- **Security impact:** One slow registry or container cannot hide a runtime outage.
- **Testing:** Saturate pulls and lifecycle calls while a probe still succeeds. Test queue timeout, oversized replies, and one connection for many first callers.
- **Compatibility:** The existing setting keeps its name and default, but no longer covers pulls.

## G2E-DEC-23 — Node agent integration and configuration

- **Context:** One startup probe delays the agent and then goes stale (D-03, D-04), and only the socket is configurable (D-18).
- **Options for reporting:** (a) local only; (b) a new contract field; (c) the existing `conditions` field.
- **Selected:** (c), with a background probe task.
  - The task starts with the daemon and is never awaited by startup, diagnostics, heartbeats or signal handling. Probes do not overlap. Each result updates the state and metrics, including the change to not ready. One failed probe is enough.
  - Heartbeats read the latest state without waiting and send one `RuntimeReady` condition: `Unknown` for `Pending`, `True` when `runtime_ready` is true, otherwise `False`. The reason names the state and says when the network is not ready.
  - `NetworkReady` is not in the approved list of node conditions, so it is not sent as its own type. `systemInfo` runtime fields stay `unreported` until Gate 2G.
  - The control plane stores conditions as untrusted observations (G2D-PRE-05). The node phase does not change. `/readyz` and node connectivity ignore the runtime.
  - Shutdown cancels runtime work as soon as the signal arrives.

| Setting (`--cri-…` / `RUSTORA_CRI_…`) | Default | Bounds |
|---|---|---|
| `socket` | `/run/containerd/containerd.sock` | Absolute, DEC-11 |
| `connect-timeout-secs` | 5 | 1 to 30, not above the operation timeout |
| `operation-timeout-secs` | 30 | 1 to 120 |
| `pull-timeout-secs` | 300 | 1 to 900 |
| `queue-timeout-secs` | 10 | 1 to 60, not above the operation timeout |
| `max-concurrent-operations` | 8 | 1 to 64 |
| `max-concurrent-pulls` | 2 | 1 to 16 |
| `retry-max-attempts` | 4 | 1 to 10 |
| `probe-interval-secs` | 10 | 1 to 300 |
| `probe-timeout-secs` | 5 | 1 to 30 |
| `max-stop-grace-secs` | 120 | 0 to 600 |
| `log-dir` | `/var/log/rustora/pods` | Absolute, created on first sandbox |

- **Rationale:** The field and its handling are already approved, so an operator can see a runtime outage without a contract change.
- **Consequences:** A report can be stale by one probe interval, one probe timeout and one heartbeat interval. Invalid values stop startup with `InvalidConfiguration`.
- **Security impact:** The reason uses fixed words and no runtime text.
- **Testing:** A silent socket must not delay `/healthz`, the first heartbeat or SIGTERM. Stop and restart real containerd and observe the state, gauges and condition change both ways. The phase stays `Pending`.
- **Compatibility:** No schema change. Heartbeats that sent an empty list now send one entry.

## G2E-DEC-24 — Audit and metrics

- **Context:** The adapter emits no logs (D-31), and several CRI metrics are never driven (D-14). The agent has no audit pipeline.
- **Options:** (a) wait for Gate 2G; (b) a new audit path now; (c) structured local logs and existing metrics.
- **Selected:** (c).
  - Every mutating call logs start and result with target `rustora::cri::audit`: operation, outcome, category, sandbox, container and image IDs, namespace, name, uid, attempt, network mode, opt-outs and duration. Image removal adds actor and reason. Environment, command, arguments and credentials are never logged.
  - Existing families used: `worker_cri_operations_total`, `worker_cri_operation_duration_seconds`, `worker_cri_connected`, `worker_cri_ready`, `worker_cri_reconnects_total` and `worker_cri_errors_total`. `worker_cri_ready` keeps its meaning, `RuntimeReady` only.
  - One new gauge, `worker_cri_network_ready`, so a missing network is not hidden. New error categories are added to the closed label list.
- **Rationale:** `worker_cri_ready=1` without a network signal would mislead an operator.
- **Consequences:** In Gate 2E only `version` and `status` are recorded in production, because nothing calls the rest. Full telemetry stays in Gate 2G.
- **Security impact:** Logs are local and not tamper-proof. Central audit of runtime operations is open.
- **Testing:** Capture logs for every mutating call with secret markers in every input, and find none. Check gauges after an outage, and that label values stay bounded.
- **Compatibility:** Additive.

## G2E-DEC-25 — Test environment and evidence

- **Context:** The harness can take over a host socket, opens it to everyone, skips checksums and can kill the wrong process (D-06, audit 7).
- **Options:** (a) Docker Desktop's containerd; (b) a privileged container; (c) an isolated process as root in Ubuntu 24.04 WSL2.
- **Selected:** (c). The harness must:
  1. use only `/run/rustora-g2e/containerd.sock` and `/var/lib/rustora-g2e-containerd`, and refuse any other value;
  2. ignore `RUSTORA_CRI_SOCKET`. Tests read `RUSTORA_TEST_CRI_SOCKET`, so the production setting can never select a test target;
  3. check every download, and every reused binary, against a SHA-256 value pinned in the repository;
  4. keep the socket `root` and `0660`, never `0666`, and run the tests as root;
  5. run containerd in a private mount namespace with its own `/run/containerd`, because shims use that path;
  6. check the executable path and start time of a PID before it sends a signal;
  7. remove only what it created. Images that existed before a test stay.

  The files left from 2026-12-23 (containerd 1.7.24, runc 1.2.4) are reused only if their checksums match. Evidence is required for one `1.7.x` and one `2.0.x` release.
- **Rationale:** A test tool that runs as root needs the same care as the product.
- **Consequences:** The host uses hybrid cgroup v1 and has no AppArmor and no CNI. cgroup v2, AppArmor and pod networking stay unproven, so Gate 2E can be accepted only with limitations.
- **Security impact:** Removes a local root exposure during test runs.
- **Testing:** The harness's own refusals are tested: wrong path, bad checksum, foreign PID. The suite covers every operation, the in-container checks of DEC-13, daemon restart, and leftovers after cleanup. Raw logs are kept.
- **Compatibility:** Test-only. The old harness variables stop working.

## G2E-DEC-26 — CI

- **Context:** One CI job runs all ignored integration tests without containerd, so it will fail once the Gate 2E tests are committed (D-05).
- **Options:** (a) make the tests pass when containerd is absent; (b) skip them by name in that job; (c) add a containerd job now.
- **Selected:** (b). The etcd job adds `--skip real_containerd_`. Every test that needs real containerd must use that name prefix.
- **Rationale:** It is a one-line change. Option (a) would report success for tests that did not run.
- **Consequences:** CI gives no real containerd evidence. The plan already places that job in Gate 2H. A GitHub `ubuntu-24.04` runner might also supply the missing cgroup v2 and AppArmor evidence, but that was not checked.
- **Security impact:** None.
- **Testing:** A source-level test checks the prefix on every ignored containerd test. The etcd job must still run all its other tests.
- **Compatibility:** `.github/workflows/ci.yml` belongs to the DevOps Engineer. This decision does not edit it.

---

## Open items for the owner

| Item | Why it cannot be decided here |
|---|---|
| How Gate 2F runs workloads without CNI | The default network fails until Phase 5. Host networking for all workloads is a security trade-off |
| How public workloads request a writable root, a user or a capability | It needs a change to a public contract |
| Where cgroup v2, AppArmor and CNI evidence will come from | It needs another host, a CI job, or a global WSL change |
| Whether runtime operations must reach the central audit trail | It needs a new worker-to-control-plane contract |
