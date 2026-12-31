# Gate 2E Implementation Plan

- **Date:** 2026-12-28
- **Status:** Plan only. Nothing in it is implemented or validated yet
- **Decisions:** `GATE_2E_ARCHITECTURE_DECISION_LOCK.md`, Addendum 2026-12-28 (`G2E-DEC-08` to `G2E-DEC-26`), and ADR-038
- **Defects:** `GATE_2E_EXISTING_CRI_IMPLEMENTATION_AUDIT.md` (`D-01` to `D-31`)
- **Rule:** The lock wins over this plan. If they conflict, or a decision turns out to be impossible, stop and report. Do not work around it

New type and function names below are proposals. An implementer may rename them, but must report it, because later packages refer to them.

## 1. Execution order

Packages run strictly one at a time, in this order. The IDs are fixed labels, not positions.

| Position | WP | Needs | Why here |
|---|---|---|---|
| 1 | WP1 CRI transport and connection lifecycle | none | Every RPC uses its connection, errors, deadlines and limits |
| 2 | WP2 Runtime discovery and version compatibility | WP1 | Later code needs runtime features. It also makes the test harness safe before anyone runs it again |
| 3 | WP3 Runtime and image service abstractions | WP1, WP2 | Shared types |
| 4 | WP8 Security and credential handling | WP2, WP3 | Security settings and audit logs must exist before the first mutating call |
| 5 | WP6 Container and sandbox inspection | WP3 | Create, stop and remove all look up and check ownership first |
| 6 | WP7 Image pull/inspect/list/removal | WP3, WP6, WP8 | Removal needs the container list. Container create needs a confirmed image ID |
| 7 | WP4 Sandbox lifecycle | WP6, WP8 | |
| 8 | WP5 Container creation and lifecycle | WP4, WP7 | |
| 9 | WP9 Reliability, metrics and Node Agent integration | all above | |
| 10 | WP10 Integration tests, harness, CI skip and platform validation | WP9 | |
| 11 | WP11 Independent audit | WP10 | |
| 12 | WP12 Final acceptance and documentation | WP11 | |

### Scope moved between packages

| Task | From | To | Reason |
|---|---|---|---|
| Call executor: total deadline, cancellation, permit classes, retry, jitter | WP9 | WP1 | Otherwise every RPC would be written twice |
| Safe harness start/stop, checksums, `RUSTORA_TEST_CRI_SOCKET` | WP10 | WP2 | D-06 is dangerous today, and each package can then test against real containerd instead of finding problems only in WP10 |
| Trait methods for lifecycle operations | WP3 | WP4, WP5, WP6 | A method is added together with its implementation, so no stub ever exists |
| Audit log helper | WP9 | WP8 | WP7, WP4 and WP5 are written after it and use it directly |
| Generic sanitizer | WP8 | WP1 | It is part of the error model and D-02 can panic today |

## 2. Rules for every package

### 2.1 Working rules

1. Read the lock addendum and the audit entries named in your package before you start.
2. Never run `git add`, `commit`, `push`, `stash`, `reset`, `clean` or `checkout`. The tree is dirty on purpose.
3. Change only the files listed in your package. If you need another file, ask the orchestrator first, so that it is saved before you edit it.
4. No new crates. `Cargo.lock` must keep its hash. The only manifest change planned is the `tokio` `test-util` feature as a dev-dependency of `rustora-adapters` (WP1).
5. Workspace lints apply to tests too: no `unwrap`, `expect`, `panic!`, `todo!` or `unsafe`. Tests return `Result`.
6. A helper that no production code calls yet gives a `dead_code` warning, and clippy runs with `-D warnings`. Use `#[cfg_attr(not(test), expect(dead_code, reason = "used from WPx"))]`. When WPx starts using it, the compiler forces the attribute to be removed.
7. Only the orchestrator starts WSL and containerd, unless your instructions say otherwise. Never use Docker Desktop's containerd.
8. New files use LF and UTF-8 without BOM. A shell script with CRLF fails on Ubuntu.
9. Do not claim a test passed on a platform where it did not run. "0 tests" is not a pass.

### 2.2 How code is tested without a Unix socket

**Chosen: the real client over an in-memory connection, plus pure functions.** The client is not made generic.

- `tonic` 0.14.9 accepts any connector in `Endpoint::connect_with_connector`, and its server accepts `tokio::io::DuplexStream` (`src/transport/server/conn.rs:123`). `tokio` already has `io-util`, and `hyper-util`, `tower` and `tokio-stream` are already dependencies. Both sides stay ordinary `tonic` types.
- WP1 therefore puts one seam in the transport: `CriTransport` with a Unix variant, an `UnsupportedPlatform` variant off Unix, and a `#[cfg(test)]` in-memory variant. Everything above the seam is production code.
- The in-memory variant must never be reachable from production, because it skips the socket trust checks. So the mock server and contract tests live **inside** the crate under `#[cfg(test)]`, not in `crates/rustora-adapters/tests/`.
- This has been checked against the `tonic` source but not compiled. If it fails, WP1 stops and reports.

Test tags used below:

| Tag | Meaning |
|---|---|
| **[WU]** | Runs on Windows and Ubuntu: pure function or in-memory connection |
| **[U]** | `cfg(unix)`: real sockets, file modes or peer credentials. No containerd |
| **[R]** | Real isolated containerd, as root. `#[ignore]`, name starts with `real_containerd_`, in `tests/tests/gate2e_containerd.rs` |

Mock tests prove client behaviour only. They are never containerd evidence.

Tests with long timeouts use `#[tokio::test(start_paused = true)]`, only with the in-memory connection. A paused clock with real sockets gives false timeouts.

### 2.3 Build and check commands

Run from `D:\RUSTORA` on Windows, and from `/home/nikhil/rustora-linux-work` on Ubuntu as user `nikhil`:

```text
cargo fmt --all -- --check
cargo clippy --offline --locked -p rustora-adapters -p rustora-node-agent -p rustora-agent -p rustora-integration-tests --all-targets -- -D warnings
cargo test --offline --locked -p rustora-adapters -p rustora-node-agent
cargo test --offline --locked -p rustora-integration-tests --test foundation_contracts --test gate2e_boundaries
```

`gate2e_boundaries` exists from WP3 on. Add `-p rustora-observability` when WP9 changes it.

- **Baseline:** on Windows the audit saw 13 adapter tests and 22 agent tests pass, and the mock suite ran 0 tests. Clippy was not run, so WP1 records its result before changing anything.
- **Ubuntu environment:** `CARGO_TARGET_DIR=/home/nikhil/rustora-linux-target`, `CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=2`, `PROTOC=/usr/bin/protoc`. Windows uses the existing `D:\RUSTORA\target`. Never create another target directory.
- **Disk:** the WSL disk is on `C:`, which had 4.65 GB free when this plan was written, less than the 6 GB assumed. Check before each Ubuntu build. Do not start below 2 GB, and stop below 1.5 GB. Do not delete target directories without the owner's approval.
- **Sync:** copy only `crates`, `apps`, `tests`, `api`, `deploy`, `Cargo.toml` and `Cargo.lock` to Ubuntu, then compare hashes. Skip `dashboard`.
- **[R] tests:** build as `nikhil` with `--no-run`, then run the test binary as root with `--ignored --test-threads=1`. Building as root would leave root-owned files in the shared target directory.

### 2.4 Definition of done

A package is done when all of these hold:

1. The commands in 2.3 exit 0 on Windows and Ubuntu.
2. Every test listed for the package exists and passed on every platform in its tag, with raw logs under `D:\rustora-tmp\g2e-20261228\wpN\`.
3. The package's own acceptance criteria are met.
4. `Cargo.lock` is unchanged, and a hash comparison shows that only listed files changed.
5. The report lists files changed, tests with counts per platform, deviations and open issues.

### 2.5 Rollback

Nothing is committed, so git cannot restore this work. Before package N starts, the orchestrator saves every file that the package may change to `D:\rustora-tmp\g2e-20261228\before-wpN`, with relative paths and a SHA-256 list. N is the WP ID, not the position.

To roll back package N:

1. If later packages have run, roll them back first, in reverse execution order.
2. Copy each saved file back to its path.
3. Delete exactly the files listed as **new** in that package. Delete nothing else.
4. Compare hashes with the saved list, sync Ubuntu, and run the commands in 2.3.

Each package below adds only what is special to it.

## 3. Work packages

### WP1 — CRI transport and connection lifecycle (position 1)

**Covers:** DEC-11, DEC-20, DEC-21, DEC-22; the config fields of DEC-23. D-02, D-07, D-08, D-09, D-10, D-12, D-16, D-17, D-21, D-22, D-23, D-24, D-25, D-27, D-28, D-29.

This is the largest package. Do it in four steps. The crate must build and pass its tests after each one.

**Step A: errors and sanitizer**
- `src/error.rs`: add the ten DEC-20 variants with category, message and `RustoraError` mapping. `AlreadyExists` uses `ErrorCode::AlreadyExists`. `OutcomeUnknown` uses `Unavailable` plus a detail that says it is not safe to retry. Remove `retryable()`; its only two callers are in `client.rs`.
- New `src/cri/sanitize.rs`: `sanitize_runtime_detail` rewritten to DEC-20. Redact first, then truncate on a character boundary.
- New `src/cri/operation.rs`: `RuntimeOperation`, one closed enum for all CRI calls. Its `as_str()` values equal the labels in `normalize_cri_operation` (`rustora-observability/src/metrics.rs:107`). It also gives the permit class, the retry class and whether the call mutates. It replaces `CriOpKind`.
- `src/cri/error_map.rs`: `map_status(operation, subject, &Status)`, gRPC code first. Text rules sit in one table with a source column, marked "not captured" until WP7 and WP10 supply real messages. `subject` fixes D-29.

**Step B: configuration**
- `src/cri/config.rs`: `RuntimeConfig::for_node(node_name)` replaces `Default` and `with_socket`. New fields: `node_name`, `queue_timeout`, `max_concurrent_pulls`, `probe_timeout`, `max_stop_grace`, `log_root`. All DEC-23 bounds are checked, errors are `InvalidConfiguration`, and CRI retry attempts are limited to 1 to 10.
- Path checks are text based: the path starts with `/` and has no `.` or `..` part. `Path::is_absolute()` is false for `/run/...` on Windows and would break the Windows tests.
- `rustora-node-agent/src/config.rs`: `runtime_config()` fills the new fields with DEC-23 defaults and no longer passes the control-plane `retry_policy`. New CLI settings are WP9.

**Step C: socket trust and connector**
- New `src/cri/trust.rs`: pure rules `check_ancestor`, `check_socket` and `check_peer` over a small `PathFacts` struct (kind, uid, gid, mode), so they run on Windows. A `cfg(unix)` part reads the facts in `spawn_blocking` and learns the agent's uid from `UnixStream::pair`.
- New `src/cri/transport.rs`: `CriTransport` as in 2.2. The Unix connector runs all five DEC-11 checks on **every** call, including reconnects made by `tonic`. Its errors are wrapped in a `ConnectFailure(RuntimeError)` type. `tonic` keeps connector errors in the source chain, so `map_status` can downcast and return the exact error. `ConnectFailure` also proves that a request was never sent.

**Step D: connection manager and call executor**
- New `src/cri/connection.rs`: `ConnectionManager` with single-flight connect, a generation number, `invalidate(generation)` that ignores old generations, and a count of established connections for metrics.
- New `src/cri/call.rs`: `CallExecutor::run(operation, deadline, …)`. One deadline covers queue, connect, attempts, backoff and RPC. Three semaphores. `tokio::sync::watch` for cancellation. Retry only as DEC-21 allows. Jitter is a pure function `jittered(base, sample)`; the sample comes from `RandomState`.
- The executor records whether a mutating request may have been sent. After that point, a timeout, cancellation or transport error becomes `OutcomeUnknown`.
- `src/cri/client.rs`: existing methods use the executor. Reply limit 16 MiB, request limit 4 MiB, set on both generated clients.
- `build.rs`: `server_mod_attribute("runtime.v1", "#[cfg(test)]")`, so server stubs are compiled only for unit tests. `src/cri/mod.rs`: `proto` becomes `pub(crate)`. Add `dead_code` to its existing `allow` list, because unused generated types will otherwise warn.
- New `src/cri/testing.rs` (`#[cfg(test)]`): `MockCri`, moved from `tests/cri_mock_server.rs`. It needs request counters, delays, chosen errors, and a way to complete a call and then drop the connection.

**Files:** `crates/rustora-adapters/{Cargo.toml,build.rs}`; `src/{lib.rs,error.rs,containerd.rs}`; `src/cri/{mod.rs,config.rs,client.rs,error_map.rs}`; new `src/cri/{sanitize,operation,trust,transport,connection,call,testing}.rs`; new `src/cri/contract_tests/{mod,connection}.rs`; new `tests/cri_unix_socket.rs`; `tests/cri_contract.rs`; `tests/cri_mock_server.rs` (deleted after its tests are moved); `crates/rustora-node-agent/src/config.rs`; `tests/tests/gate2e_containerd.rs` (only to compile).

**APIs affected:** `RuntimeConfig`, `RuntimeError`, `ContainerdRuntimeAdapter::client()` (removed), and `cri::proto` and `CriClient` (no longer public). All inside the workspace.

**Tests**
- [WU] `sanitizer_never_panics_at_any_multibyte_offset`, `sanitizer_redacts_every_known_secret_form`, `status_mapping_table_covers_every_code_and_operation`
- [WU] `config_bounds_table`, `socket_path_must_be_absolute_and_clean`, `trust_rules_table` (each DEC-11 rule), `jitter_stays_between_half_and_full`
- [WU] `deadline_covers_queue_connect_retry_and_rpc`, `deadline_is_never_reported_as_cancelled`, `cancel_while_queued`, `cancel_in_backoff`, `cancel_in_flight`, `shutdown_rejects_new_calls`
- [WU] `many_first_callers_open_one_connection`, `late_failure_keeps_newer_connection`, `client_reconnects_after_server_restart`, `read_only_retry_is_bounded`, `connector_error_survives_tonic`
- [WU] `reply_above_4_mib_is_accepted`, `reply_above_16_mib_is_resource_exhausted`, `saturated_pulls_and_calls_do_not_block_probe`, `queue_timeout_is_resource_exhausted`
- [WU] `malformed_bytes_are_an_error`, `runtime_service_missing_is_unsupported_runtime`, `image_service_missing_is_unsupported_runtime`, `runtime_service_unavailable`, `image_service_unavailable`
- [U] `missing_socket`, `refused_socket`, `regular_file_is_untrusted`, `world_writable_socket_is_untrusted`, `symlinked_socket_is_untrusted`, `symlinked_parent_is_accepted`, `world_writable_parent_is_untrusted`, `unreadable_parent_is_permission_denied`, `unreadable_socket_is_permission_denied`, `silent_socket_hits_deadline`, `trust_is_checked_again_on_reconnect`. The two permission tests must fail with a clear message if run as root, because root bypasses file modes.
- Off Unix: `every_method_returns_unsupported_platform`. Every later package extends it.

**Acceptance criteria**
1. No text-based classification outside the one table.
2. The timeout tests accept only `DeadlineExceeded`. The old mock test also accepted `Cancelled`.
3. No production build of the crate contains server stubs, and `rustora_adapters::cri::proto` does not resolve from another crate.
4. The contract suite runs more than 0 tests on Windows.

**Rollback:** also restores the deleted `tests/cri_mock_server.rs`.

**Out of scope:** new RPCs, version rules, agent behaviour, CLI settings.

### WP2 — Runtime discovery and version compatibility (position 2)

**Covers:** DEC-09, DEC-10; harness rules of DEC-25. D-06, D-11, D-26.

**Tasks**
- New `src/cri/discovery.rs`: pure `map_version`, `map_status_response` and `evaluate_state`. Strict `runtime_api_version == "v1"`, `runtime_name == "containerd"`, `VersionSupport::{WithinBaseline, OutsideBaseline}`. Condition reasons and handler names are sanitized.
- `src/runtime.rs`: `RuntimeState` with the five DEC-09 states and `DegradedReason`. `RuntimeProbe` replaces `RuntimeReadiness` and holds the state, `runtime_ready`, `network_ready`, version, features, the outcome and duration of each RPC, and the connection count. `RuntimeCapabilities` gains `supplemental_groups_policy` from `StatusResponse.features`.
- `ContainerRuntimeAdapter::probe()` replaces `readiness()`. It runs `Version` and `Status` under one probe deadline and the probe permit.
- One warning per new connection when the version is `OutsideBaseline`.
- `rustora-node-agent/src/runtime.rs`: adapt to the new type only. Behaviour changes are WP9.
- **Harness:** rewrite `start-isolated-containerd.sh` and `stop-isolated-containerd.sh` to DEC-25 rules 1 to 7.
  - Take the containerd version as an argument, with separate `bin` and `data` directories per version.
  - Pin hashes in new `deploy/phase2-linux-test/checksums.sha256`, taken from the upstream release checksum files. Record where each came from.
  - Store PID, start time and executable path. Check all three before any signal.
  - Mounting over `/run/containerd` needs that directory on the host. Remove it afterwards only if the harness created it and it is empty.
  - Stop leftover shims only when their executable is inside the harness directory.
  - Refuse to start if a host `/run/containerd/containerd.sock` exists.
- `tests/tests/gate2e_containerd.rs`: add `#![cfg(unix)]`. Read `RUSTORA_TEST_CRI_SOCKET`, accept only `/run/rustora-g2e/containerd.sock`, and ignore `RUSTORA_CRI_SOCKET`. Remove the three tests that never contacted containerd or needed a missing fixture; WP1 covers them.

**Files:** `src/{runtime.rs,lib.rs,containerd.rs}`, `src/cri/{mod.rs,client.rs,testing.rs}`, new `src/cri/discovery.rs`, new `src/cri/contract_tests/discovery.rs`, `src/cri/contract_tests/mod.rs`, `tests/cri_contract.rs`, `crates/rustora-node-agent/src/runtime.rs`, `tests/tests/gate2e_containerd.rs`, both harness scripts, new `deploy/phase2-linux-test/{checksums.sha256,test-harness-refusals.sh}`.

**APIs affected:** `readiness()` and `RuntimeReadiness` are replaced. `runtime.v1` is no longer accepted.

**Tests**
- [WU] `api_version_rejection_table` (`v1alpha2`, `v2`, `runtime.v1`, `1.0`, empty, each with `version=0.1.0`), `other_runtime_name_is_unsupported`, `version_support_table` (including pre-release and unparsable), `each_state_and_degraded_reason`, `missing_condition_is_false`, `status_failure_is_unavailable_with_category`, `outside_baseline_warns_once_per_connection`
- [U] `test-harness-refusals.sh` as root: wrong path, bad checksum, foreign PID. Shell script, no containerd needed
- [R] `real_containerd_discovery_reports_version_and_degraded_network`

**Acceptance criteria**
1. Every harness refusal exits non-zero and changes nothing.
2. While running, the socket is `root` and `0660`.
3. Real containerd 1.7.24 gives `Degraded{NetworkNotReady}` with `runtime_ready=true`.
4. After stop, no process from the harness directory remains.

**Rollback:** stop the harness first. The old scripts are unsafe, so do not run them after a rollback.

**Out of scope:** periodic probing, metrics, the 2.0.x run (WP10).

### WP3 — Runtime and image service abstractions (position 3)

**Covers:** DEC-08; typed parts of DEC-12, DEC-13 and DEC-19. D-19.

**Tasks**
- New `src/secret.rs`: `SecretString` with redacted `Debug` and `Display`, no serde traits, and one explicit access method.
- `src/runtime.rs`: `RegistryAuth` secret fields become `SecretString`. `RegistryAuth` and `ImageSpec` lose `Serialize` and `Deserialize`.
- New `src/spec.rs`: `SandboxId` and `ContainerId` (64 lowercase hex), `ImageId` (`sha256:` plus 64 hex), `SandboxIdentity`, `PodSandboxSpec`, `SandboxNetwork::{PodNetwork, HostNetwork}`, `DnsConfig`, `ContainerSpec` for the adapter, `RootFilesystem::{ReadOnly, Writable}`, `AddedCapability::NetBindService`, `RunAsUser`, `ResourceLimits`. Each has a `validate()` that returns `InvalidSpec`.
- Use `rustora_core::validate_dns_label` and `validate_dns_subdomain`. Validate the UUID by hand; the adapter has no `uuid` dependency.
- No field exists for mounts, devices, privileged mode, host PID, host IPC, sysctls, ports, annotations or caller labels.
- Lifecycle trait methods are **not** added here (section 1).
- New `tests/tests/gate2e_boundaries.rs`: reads source text and fails if `rustora-node-agent`, `rustora-api` or `apps/` names a mutating lifecycle method. The list includes the methods that WP4 and WP5 will add.

**Files:** `src/{runtime.rs,lib.rs}`, new `src/{secret,spec}.rs`, `src/cri/{client.rs,image.rs}`, new `tests/tests/gate2e_boundaries.rs`.

**APIs affected:** `RegistryAuth` and `ImageSpec` (breaking inside the workspace). New public types.

**Tests**
- [WU] `secret_debug_and_display_are_redacted`, `registry_auth_debug_hides_every_secret_field` (including `auth`), `container_spec_debug_shows_env_names_only`, `sandbox_spec_validation_table`, `container_spec_validation_table`, `ids_reject_short_and_uppercase`
- [WU] a `compile_fail` doc test that shows `SecretString` cannot be serialized
- [WU] `agent_api_and_apps_never_call_mutating_runtime_methods`

**Acceptance criteria**
1. Every DEC-12 and DEC-13 field limit has at least one accepted and one rejected value.
2. `rustora-adapters/Cargo.toml` has no new dependency.

**Rollback:** standard.

**Out of scope:** conversion to CRI messages, any RPC.

### WP8 — Security and credential handling (position 4)

**Covers:** DEC-13; credential parts of DEC-18 and DEC-20; audit helper of DEC-24. D-20, D-31.

**Tasks**
- New `src/cri/security.rs`: pure `sandbox_security_context` and `container_security_context` that set **every** row of the DEC-13 table explicitly. Inputs are the spec, the sandbox's network mode, whether the runtime supports the strict group policy, and whether AppArmor is enabled.
- `apparmor_enabled()` reads `/sys/module/apparmor/parameters/enabled` in `spawn_blocking`. Missing file means no.
- New `src/cri/credentials.rs`: `bind_auth(&ImageReference, &RegistryAuth)`. `server_address` is required and must equal the registry of the reference. An unqualified name means `docker.io`.
- `src/cri/sanitize.rs`: `Redactor`, which also removes the exact credentials used in one call.
- New `src/cri/audit.rs`: `AuditRecord`, target `rustora::cri::audit`, one start and one result event with the DEC-24 fields. It has no field for environment, command, arguments or credentials.
- `src/cri/testing.rs`: a small capturing `tracing` subscriber written by hand, so `Cargo.lock` stays unchanged.

**Files:** new `src/cri/{security,credentials,audit}.rs`; `src/cri/{mod.rs,sanitize.rs,image.rs,client.rs,testing.rs}`.

**APIs affected:** credentials without a server address are rejected.

**Tests**
- [WU] `container_security_context_sets_every_field`, `only_net_bind_service_can_be_added`, `sandbox_security_context_sets_every_field`, `apparmor_is_sent_only_when_enabled`, `strict_groups_only_when_supported`
- [WU] `credentials_need_matching_registry`, `unqualified_image_uses_docker_io`, `exact_credentials_are_redacted_from_errors`, `audit_record_has_no_secret_fields`

**Acceptance criteria**
1. The two "every field" tests compare the whole generated message, so a dropped setting fails.
2. No credential given to the mock appears in any returned error, `Debug` text or captured log.

**Rollback:** standard.

**Out of scope:** registry TLS configuration, user namespaces, public opt-out fields.

### WP6 — Container and sandbox inspection (position 5)

**Covers:** DEC-15, DEC-17 (ownership checks). No audit defect; this is new code.

**Tasks**
- New `src/cri/inspect.rs`: pure mapping of sandbox and container status and list entries to `SandboxStatus`, `SandboxState`, `ContainerStatus` and `ContainerState`, following DEC-15 exactly.
- Trait methods `pod_sandbox_status`, `list_pod_sandboxes`, `container_status`, `list_containers`.
- New `src/cri/ownership.rs`: label constants, `labels_for_sandbox`, `labels_for_container`, `require_managed(&labels, node)`, and `find_by_identity`, which lists by labels and then compares the metadata exactly.
- Public lists always filter on managed and node labels and check the result again. One internal, unfiltered container list exists only for the image in-use check (WP7) and for sandbox stop and remove (WP4), which must see foreign containers.
- The returned ID must equal the requested ID.

**Files:** new `src/cri/{inspect,ownership}.rs`, new `src/cri/contract_tests/inspect.rs`; `src/{runtime.rs,lib.rs,containerd.rs}`, `src/cri/{mod.rs,client.rs,testing.rs,contract_tests/mod.rs}`, `tests/cri_contract.rs`, `tests/tests/gate2e_containerd.rs`.

**APIs affected:** four new read-only trait methods.

**Tests**
- [WU] `container_state_table`, `sandbox_state_table`, `unknown_state_number_is_unknown`, `missing_status_message_is_an_error`, `zero_timestamps_are_none`, `exit_code_only_when_exited`, `runtime_text_is_sanitized`
- [WU] `foreign_node_label_is_not_managed`, `lists_drop_foreign_objects_even_if_runtime_returns_them`, `returned_id_must_match`, `identity_lookup_ignores_near_matches`, `absent_object_is_not_found`
- [R] `real_containerd_lists_are_empty_and_unknown_id_is_not_found`

**Acceptance criteria:** the state tables cover every enum value in the vendored proto plus one unknown number.

**Rollback:** standard.

**Out of scope:** any mutation, health or readiness of workloads.

### WP7 — Image pull, inspect, list and removal (position 6)

**Covers:** DEC-18, DEC-19. D-01, D-13, D-15, D-30.

**Tasks**
- `src/cri/image.rs`: `ImageReference` with registry, name, tag and digest. Accept `name:tag@digest`. Lowercase digests only. A colon in the name is valid only as the port of the first component.
- New `src/cri/image_ops.rs`, moved out of `client.rs`:
  - Pull sends `name@digest` when a digest is known, then confirms with `ImageStatus` by reference **and** by returned ID. The result type states whether the digest or only the tag was verified.
  - Removal follows DEC-19: expected ID, pinned, in use, other references, unreadable list. Each refusal is a typed error.
  - `confirm_image(&ImageId)` for WP5.
- `src/runtime.rs`: `ImageRemovalAuthorization { expected_id, actor, reason, accept_other_references }`; `explicit()` is removed. `ImageInfo` gains `pinned`. `pull_image` returns `PulledImage`.
- Pull and removal use `AuditRecord`.
- Capture real pull error messages from containerd for the WP1 text table: missing repository, wrong tag, unknown host. Record the version for each.

**Files:** `src/{runtime.rs,lib.rs,containerd.rs}`, `src/cri/{mod.rs,client.rs,image.rs,error_map.rs,testing.rs}`, new `src/cri/image_ops.rs`, new `src/cri/contract_tests/images.rs`, `src/cri/contract_tests/mod.rs`, `tests/cri_contract.rs`, `tests/tests/gate2e_containerd.rs`.

**APIs affected:** `pull_image`, `remove_image`, `ImageRemovalAuthorization`, `ImageInfo`.

**Tests**
- [WU] `digest_field_is_sent_and_verified`, `tag_and_digest_reference_sends_digest`, `conflicting_digests_are_rejected`, `wrong_repo_digest_fails_the_pull`, `pull_success_without_image_fails`, `reference_and_id_must_agree`, `reference_parsing_table`
- [WU] one test per removal refusal, `removing_an_absent_image_succeeds`, `pull_retries_only_when_runtime_or_registry_is_unavailable`, `pull_deadline_is_not_retried`, `concurrent_pulls_are_not_merged`
- [R] `real_containerd_pull_by_tag_inspect_list_remove`, `real_containerd_pull_by_digest`, `real_containerd_wrong_digest_fails`, `real_containerd_cancel_pull_in_flight`. The cancel test must first prove that the pull was running

**Acceptance criteria**
1. No path returns success for a requested digest without checking `repo_digests`.
2. The real tests leave images that existed before the run untouched.
3. The old test with no assertion (`remove_image_requires_explicit_authorization_type`) is gone.

**Rollback:** standard. Images pulled into the harness data directory can stay.

**Out of scope:** pull policy, garbage collection, registry mirrors, private registry evidence.

### WP4 — Sandbox lifecycle (position 7)

**Covers:** DEC-12; sandbox parts of DEC-16 and DEC-17. No audit defect; this is new code.

**Tasks**
- New `src/cri/sandbox.rs`: pure `pod_sandbox_config(spec, node, features)`, and trait methods `run_pod_sandbox`, `stop_pod_sandbox`, `remove_pod_sandbox`.
- Order in `run_pod_sandbox`: validate, check the runtime handler, check `NetworkReady` for `PodNetwork`, look up the identity, prepare the log directory, send.
- An in-adapter set of identities being created rejects a second concurrent create with `FailedPrecondition`. The entry must be released if the future is dropped.
- New `src/cri/logs.rs`: a pure path builder, and a `cfg(unix)` part that creates `<root>/<uid>/<attempt>`. Set mode `0750` explicitly after creation, because the umask can change it. Reject symlinks and wrong owners.
- Cleanup after a definite failure follows DEC-16: one lookup, exactly one match, state `NotReady`. Never after `OutcomeUnknown`.
- Stop and remove first list the sandbox's containers **without** the managed filter, so foreign containers are seen. They refuse while any is `Running`, `Unknown` or foreign.
- Log a warning for every `HostNetwork` sandbox.

**Files:** new `src/cri/{sandbox,logs}.rs`, new `src/cri/contract_tests/sandbox.rs`; `src/{runtime.rs,lib.rs,containerd.rs}`, `src/cri/{mod.rs,client.rs,inspect.rs,ownership.rs,testing.rs,contract_tests/mod.rs}`, `tests/{cri_contract.rs,cri_unix_socket.rs}`, `tests/tests/gate2e_containerd.rs`.

**APIs affected:** three new trait methods.

**Tests**
- [WU] `sandbox_config_matches_expected_message`, `pod_network_without_cni_is_network_not_ready_before_create`, `unknown_runtime_handler_is_rejected`, `existing_identity_returns_already_exists_with_id`, `concurrent_create_of_same_identity_is_refused`, `dropped_create_releases_the_identity`
- [WU] `commit_then_disconnect_is_outcome_unknown`, `timeout_after_send_is_outcome_unknown`, `connect_failure_is_not_outcome_unknown`, `create_is_sent_exactly_once`, `partial_sandbox_is_cleaned_after_definite_error`, `ready_or_ambiguous_sandbox_is_not_cleaned`
- [WU] `stop_refused_while_container_runs`, `stop_refused_for_foreign_container`, `unmanaged_sandbox_is_never_touched`, `absent_sandbox_stop_and_remove_succeed`, `log_path_cannot_leave_the_root`
- [U] `log_directory_modes_and_symlink_refusal`
- [R] `real_containerd_host_network_sandbox_lifecycle` (create, status, list, exact labels, stop, remove, remove again), `real_containerd_pod_network_fails_without_cni`, `real_containerd_duplicate_sandbox_is_already_exists`

**Acceptance criteria**
1. The mock counts exactly one `RunPodSandbox` in every failure test.
2. After the real tests, no sandbox with our labels is left.

**Rollback:** first remove test sandboxes on the harness.

**Out of scope:** containers, CNI, log rotation, reconciliation.

### WP5 — Container creation and lifecycle (position 8)

**Covers:** DEC-14, DEC-16; stop order of DEC-17. No audit defect; this is new code.

**Tasks**
- New `src/cri/resources.rs`: pure `linux_resources(&ResourceLimits)` following DEC-14.
- New `src/cri/container.rs`: pure `container_config`, and trait methods `create_container`, `start_container`, `stop_container`, `remove_container`.
- `create_container(sandbox_id, sandbox_spec, spec)`: ownership, `Ready` state, identity match and network mode of the sandbox; `confirm_image`; identity lookup; then one send. It uses WP8's security context unchanged.
- `start_container` requires state `Created`.
- `stop_container(id, grace)`: `grace` is at most `max_stop_grace`. The RPC deadline is grace plus the operation timeout.
- `remove_container` refuses a running container with `FailedPrecondition`. The lock requires this order but does not name this refusal, so it is an addition by this plan.
- Every mutating call checks ownership first and uses `AuditRecord`. A container without limits logs a warning.

**Files:** new `src/cri/{resources,container}.rs`, new `src/cri/contract_tests/container.rs`; `src/{runtime.rs,lib.rs,containerd.rs}`, `src/cri/{mod.rs,client.rs,call.rs,inspect.rs,ownership.rs,security.rs,image_ops.rs,testing.rs,contract_tests/mod.rs}`, `tests/cri_contract.rs`, `tests/tests/gate2e_containerd.rs`.

**APIs affected:** four new trait methods. The trait's lifecycle surface is now complete.

**Tests**
- [WU] `container_config_matches_expected_message`, `cpu_and_memory_limit_table` (9, 10, 1,024,000, 1,024,001 millicores; just below and at 4 MiB), `unconfirmed_image_is_refused`, `sandbox_must_be_ready_and_match`
- [WU] the DEC-16 set from WP4 repeated for create and start, `exited_container_is_never_started_again`, `grace_above_maximum_is_rejected`, `stop_deadline_is_grace_plus_operation_timeout`, `remove_refused_while_running`, `unmanaged_container_is_never_touched`, `absent_container_stop_and_remove_succeed`
- [R] `real_containerd_container_lifecycle` (create, start, status, stop, remove, in the DEC-17 order), `real_containerd_exit_codes_zero_and_seven`, `real_containerd_stop_grace_with_ignored_sigterm`, `real_containerd_cgroup_limits_are_applied`, `real_containerd_foreign_container_survives`
- [R] `real_containerd_security_defaults_inside_container` and `real_containerd_security_opt_outs`, checking every item in DEC-13 "Testing"

`ExecSync` is not part of this gate. The security tests run a shell command as the container's main process and read its output from the container log file. Each CRI log line starts with a time, a stream name and a tag. The foreign container is created with the harness's own `ctr`, never by product code.

**Acceptance criteria**
1. Every DEC-13 in-container check passes with real values in the raw log.
2. The mock counts exactly one create or start in every failure test.
3. After the real tests, no container, sandbox or task is left.

**Rollback:** first remove test containers, then sandboxes, on the harness.

**Out of scope:** exec, attach, port forwarding, stats, restart policy, mounts, ConfigMap and Secret injection.

### WP9 — Reliability, metrics, audit logs and Node Agent integration (position 9)

**Covers:** DEC-23, DEC-24. D-03, D-04, D-14, D-18.

**Tasks**
- `rustora-node-agent/src/runtime.rs`: `WorkerRuntime` holds `Arc<dyn ContainerRuntimeAdapter>`, so tests can use a `#[cfg(test)]` fake. A background task probes at the configured interval without overlap and publishes to a `tokio::sync::watch` channel.
- `src/daemon.rs`: start the task instead of awaiting `probe` (`:271`). The coordinator tells the runtime to shut down as soon as the signal arrives, not after the drain (`:348`).
- `src/heartbeat.rs`: `runtime_condition(&RuntimeState)` with fixed reason words. `last_transition_time` changes only when the status changes. Add `run_liveness_loop_with_runtime`, and keep `run_liveness_loop` as a wrapper that sends no condition, so three Gate 2D call sites stay unchanged.
- `src/config.rs` and `apps/rustora-agent/src/main.rs`: all DEC-23 settings with flags and environment variables. `AgentConfig` is deserialized, so new fields need serde defaults. `--preflight` also prints the CRI settings and whether the platform is supported. It must still exit 0 without a runtime, because CI runs it.
- `rustora-observability/src/metrics.rs`: gauge `worker_cri_network_ready` and the new error categories. Record `version` and `status` separately, every probe error, and each reconnect. `worker_cri_connected` is 1 only for `Degraded` and `Ready`.
- The existing daemon test must use a missing temporary socket. On Linux it currently contacts the default host socket.

**Files:** `crates/rustora-node-agent/src/{runtime,daemon,heartbeat,config,lib}.rs`, `apps/rustora-agent/src/main.rs`, `crates/rustora-observability/src/metrics.rs`, new `crates/rustora-adapters/src/cri/contract_tests/reliability.rs`, `src/cri/contract_tests/mod.rs`, new `tests/tests/gate2e_node_agent_runtime.rs`, `tests/tests/gate2e_containerd.rs`.

**APIs affected:** new CLI flags and variables, one new metric, one condition in heartbeats. No schema change.

**Tests**
- [WU] `probe_updates_state_and_gauges_both_ways`, `probes_never_overlap`, `reconnect_and_error_metrics_are_driven`, `error_categories_stay_bounded`, `condition_mapping_table`, `heartbeat_carries_one_runtime_condition`, `transition_time_changes_only_with_status`, `cri_settings_bounds_table`
- [WU] `runtime_condition_does_not_change_node_phase`, using `rustora_core::apply_node_heartbeat`
- [WU] `audit_logs_cover_every_mutating_call_without_secrets`, with a marker in every input
- [WU] `cancellation_of_each_mutating_call`: before sending gives `Cancelled`, after sending gives `OutcomeUnknown`
- [U] `silent_socket_does_not_delay_healthz_or_shutdown`, `silent_socket_does_not_delay_first_heartbeat`
- [R] `real_containerd_outage_and_recovery_updates_agent_state`, `real_containerd_shutdown_leaves_containers_running`

**Acceptance criteria**
1. With a silent socket, `/healthz` answers within 1 second and shutdown stays inside the drain timeout.
2. After an outage, the gauges change within one probe interval plus one probe timeout.
3. All Gate 2D test files pass unchanged.

**Rollback:** standard.

**Out of scope:** `systemInfo` runtime fields, node `Ready`/`NotReady`, `/readyz` changes, any lifecycle call from the agent, central audit.

### WP10 — Integration tests, harness, CI skip and platform validation (position 10)

**Covers:** DEC-25, DEC-26. D-05.

**Tasks**
- Add containerd 2.0.x to the harness: exact version, hashes, and its configuration format. **Upstream**: 2.x names the sandbox image setting differently. Check against the release documentation.
- Run the whole [R] suite on 1.7.24 and on the chosen 2.0.x, three times each.
- Root-only fixture `root_peer_with_other_uid_is_untrusted` in `tests/cri_unix_socket.rs`: a root process binds the socket, changes to another uid and then listens. This depends on Linux recording peer credentials at `listen`. Confirm it, or use another method.
- Complete the captured text rules in `error_map.rs` for both versions.
- `.github/workflows/ci.yml:90`: add `--skip real_containerd_` after `--include-ignored`. Nothing else in that file changes. It belongs to the DevOps Engineer role.
- `tests/tests/gate2e_boundaries.rs`: check that every ignored test in the containerd test file has the prefix, and that the etcd job has the skip.
- Real agent check on Ubuntu, in the style of the existing Gate 2B job: start `rustora-agent` against a silent socket and against the harness, read the endpoints, send SIGTERM, check exit code 0.
- Full regression on Windows and Ubuntu: `cargo test --workspace --locked --offline` and workspace clippy. The etcd job's command, including the new skip, runs against the orchestrator's etcd.
- Leftover check: processes, mounts, `/run/containerd`, containers and sandboxes.

**Files:** `tests/tests/{gate2e_containerd,gate2e_boundaries}.rs`, `crates/rustora-adapters/tests/cri_unix_socket.rs`, `crates/rustora-adapters/src/cri/error_map.rs`, `deploy/phase2-linux-test/*`, `.github/workflows/ci.yml`. Product defects found here go back to the orchestrator as a separate fix with its own saved copies.

**APIs affected:** none.

**Tests:** the full suites above, plus [WU] `ignored_containerd_tests_use_the_prefix` and `etcd_job_skips_containerd_tests`.

**Acceptance criteria**
1. All [R] tests pass in all six runs, with raw logs and exact versions from CRI `Version`.
2. The etcd job command runs all its other tests and no `real_containerd_` test.
3. Windows and Ubuntu regressions pass, with counts recorded.
4. Anything not tested is listed: cgroup v2, AppArmor, pod networking, private registries.

**Rollback:** stop the harness first.

**Out of scope:** a containerd CI job (Gate 2H), changing WSL's cgroup settings, other distributions.

### WP11 — Independent security and architecture audit (position 11)

**Covers:** no decision or defect of its own. It checks all of them.

**Tasks**
- The auditor must not have implemented any package. Read-only except for the report.
- Check each of DEC-08 to DEC-26 and D-01 to D-31 against code and raw logs. Do not rely on package reports.
- Try to break: socket trust and reconnect, sanitizer and logs, digest checks, ownership checks, retry of creates, image removal, the harness as root, and any path from production to the in-memory transport.
- Break at least five safety checks in a scratch copy, one at a time, and confirm that a test fails each time. Use the existing target directory.
- Check crate boundaries, unchanged public contracts, and that `Cargo.lock` is unchanged.

**Files:** new `docs/phase-2/GATE_2E_INDEPENDENT_AUDIT_REPORT.md`.

**APIs affected:** none. **Tests required:** the auditor reruns the 2.3 commands and one full [R] run.

**Acceptance criteria:** every decision and defect has a verdict with a file and line or a log. No Critical or High finding is open. Fixes go to the package that owns the code, with new saved copies, and the auditor checks them again.

**Rollback:** delete the report. **Out of scope:** fixing findings, giving the gate verdict.

### WP12 — Final acceptance and documentation (position 12)

**Covers:** no decision or defect. It corrects the document claims in audit section 5.

**Tasks**
- New `docs/phase-2/GATE_2E_FINAL_IMPLEMENTATION_REPORT.md`. The plan already refers to it, but it does not exist.
- Dated additions, without rewriting history, to: `GATE_2E_TEST_EVIDENCE.md`, `GATE_2E_SECURITY_REVIEW.md`, `GATE_2E_RISK_AND_LIMITATIONS.md`, `GATE_2E_RUNTIME_COMPATIBILITY_MATRIX.md`, `GATE_2E_CRI_CLIENT_DESIGN.md`, `GATE_2E_CONTAINERD_ADAPTER_DESIGN.md`, `GATE_2E_IMAGE_OPERATIONS_AND_SECURITY.md`, `PHASE2_IMPLEMENTATION_PLAN.md`, `PHASE2_ACCEPTANCE_MATRIX.md` and `PHASE2_KNOWN_LIMITATIONS.md`.
- Compatibility matrix: exact versions tested, and "not tested" for everything else.
- State the open owner questions from the lock.

**Files:** the documents above. **APIs affected:** none. **Tests required:** none new.

**Acceptance criteria**
1. Every "passed" claim points to a raw log.
2. Existing documents contain only added lines.
3. The verdict is at most "accepted with limitations", because of DEC-25. It is recorded as proposed until the owner confirms.

**Rollback:** standard. **Out of scope:** code, Gate 2F planning.

## 4. Traceability

"Owner" is the one package accountable for the whole item. "Parts" are packages that deliver a piece of it. Real evidence for every item is repeated in WP10.

### 4.1 Decisions

| Decision | Owner | Parts |
|---|---|---|
| DEC-08 Scope and surface | WP3 | WP4, WP5, WP6 |
| DEC-09 Runtime state | WP2 | WP9 |
| DEC-10 Version check | WP2 | none |
| DEC-11 Socket trust | WP1 | WP10 |
| DEC-12 Sandbox spec | WP4 | WP3, WP6, WP8 |
| DEC-13 Container security | WP8 | WP3, WP5 |
| DEC-14 Resource limits | WP5 | WP3 |
| DEC-15 State mapping | WP6 | none |
| DEC-16 Unknown outcomes | WP5 | WP1, WP4, WP6 |
| DEC-17 Ownership, stop order | WP6 | WP4, WP5 |
| DEC-18 Pull integrity | WP7 | WP8 |
| DEC-19 Removal, credentials | WP7 | WP3 |
| DEC-20 Errors, sanitizer | WP1 | WP7, WP8, WP10 |
| DEC-21 Deadlines, cancellation, retry | WP1 | WP9 |
| DEC-22 Concurrency, size limits | WP1 | none |
| DEC-23 Agent integration, settings | WP9 | WP1 |
| DEC-24 Audit, metrics | WP9 | WP4, WP5, WP7, WP8 |
| DEC-25 Test environment | WP10 | WP2 |
| DEC-26 CI | WP10 | none |

### 4.2 Defects

| Owner | Defects |
|---|---|
| WP1 | D-02, D-07, D-08, D-09, D-10, D-12, D-16, D-17, D-21, D-22, D-23, D-24, D-25, D-27, D-28, D-29 |
| WP2 | D-06, D-11, D-26 |
| WP3 | D-19 |
| WP7 | D-01, D-13, D-15, D-30 |
| WP8 | D-20, D-31 |
| WP9 | D-03, D-04, D-14, D-18 |
| WP10 | D-05 |

No defect is left without an owner. These **parts** are not fixed in Gate 2E:

| Defect | Not fixed in 2E | Reason |
|---|---|---|
| D-13 | A container created between the in-use check and the removal | CRI has no conditional removal |
| D-16 | Some registry failures still depend on message text | containerd gives no better code for them (DEC-20) |
| D-19 | Secrets are not wiped from memory | Generated request types hold plain copies (DEC-19) |
| D-20 | Registry TLS and mirror policy | It is containerd's configuration (DEC-18) |
| D-30 | References are not rewritten to a full `docker.io` form | Only the credential check needs the default registry |
| D-31 | Logs do not reach the central audit trail | Open owner decision |

### 4.3 Required contract tests

| Required test | WP | Platform |
|---|---|---|
| Missing socket | WP1 `missing_socket` | [U]. Windows checks `UnsupportedPlatform` |
| Refusal | WP1 `refused_socket` | [U] |
| Deadline | WP1 `deadline_covers_queue_connect_retry_and_rpc`, `silent_socket_hits_deadline` | [WU], [U] |
| Permission | WP1 `unreadable_socket_is_permission_denied`, `unreadable_parent_is_permission_denied` | [U], not as root |
| Malformed response | WP1 `malformed_bytes_are_an_error`; WP6 `missing_status_message_is_an_error` | [WU] |
| Runtime service unavailable | WP1 `runtime_service_unavailable`, `runtime_service_missing_is_unsupported_runtime` | [WU] |
| Image service unavailable | WP1 `image_service_unavailable`, `image_service_missing_is_unsupported_runtime` | [WU] |
| Cancellation | WP1 three `cancel_…` tests; WP9 `cancellation_of_each_mutating_call` | [WU] |
| Shutdown | WP1 `shutdown_rejects_new_calls`; WP9 `silent_socket_does_not_delay_healthz_or_shutdown` | [WU], [U] |

### 4.4 Required real containerd tests

All are [R], first run in the package shown, then repeated on both versions in WP10. Names omit the `real_containerd_` prefix.

| Required test | WP and test |
|---|---|
| Discovery, version | WP2 `discovery_reports_version_and_degraded_network` |
| Sandbox create, inspect, stop, remove | WP4 `host_network_sandbox_lifecycle` |
| Container create, start, status, stop, remove | WP5 `container_lifecycle` |
| Image pull, inspect, remove | WP7 `pull_by_tag_inspect_list_remove`, `pull_by_digest` |
| Outage, recovery | WP9 `outage_and_recovery_updates_agent_state` |
| Cancellation | WP7 `cancel_pull_in_flight` |
| Graceful shutdown | WP9 `shutdown_leaves_containers_running`; WP10 agent SIGTERM check |

## 5. Risks

| Risk | Effect | Handling |
|---|---|---|
| WP1 is large and everything depends on it | A mistake spreads to every later package | Four steps, each green. Review WP1 before WP2 starts |
| Low space on `C:` | Ubuntu builds fail or fill the system disk | Limits in 2.3. The owner may need to approve cleaning old target directories |
| containerd behaves differently from the **Upstream** notes | A decision may need to change | Real tests start in WP2, not in WP10. Report, do not adapt silently |
| No CNI, AppArmor or cgroup v2 on the host | Three areas stay unproven | Listed as limitations. The verdict stays limited |
| Docker Hub rate limits | Real tests fail for outside reasons | Reuse pulled images. Report such failures as "not run", not as passed |
| containerd 2.0.x is not on the machine | WP10 needs a download and disk space | Check space first. Pin the hash before use |
| Uncommitted work | A wrong command loses it | No git commands that change the tree. Saved copies before every package |
