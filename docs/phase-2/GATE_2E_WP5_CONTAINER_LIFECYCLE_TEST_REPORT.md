# Gate 2E WP5 — Container Lifecycle Test Report

- **Date:** 2026-12-29
- **Result:** All final runs passed
- **Logs:** Relative paths below are under `D:\rustora-tmp\g2e-20261228\wp5\`
- **Implementation:** `GATE_2E_WP5_CONTAINER_LIFECYCLE_IMPLEMENTATION_REPORT.md`

Unit tests check pure functions. Contract tests run the production `CriClient` over an in-memory connection against a scripted CRI server. They prove client behaviour only. Runtime behaviour is proven by the real containerd section.

## 1. Build and test commands

| Platform | Command | Exit | Log |
|---|---|---|---|
| Windows | `cargo fmt --all -- --check` | 0 | `accepted\win-fmt-check.log` |
| Windows | `cargo clippy --offline --locked -p rustora-adapters -p rustora-node-agent -p rustora-agent -p rustora-integration-tests --all-targets -- -D warnings` | 0 | `accepted\win-clippy-all.log` |
| Windows | `cargo test --offline --locked --no-fail-fast -p rustora-adapters -p rustora-node-agent` | 0 | `accepted\win-tests.log` |
| Windows | `cargo test --offline --locked -p rustora-integration-tests --test foundation_contracts --test gate2e_boundaries --test gate2e_containerd` | 0 | `accepted\win-integration.log` |
| Ubuntu | `cargo clippy --offline --locked -p rustora-adapters -p rustora-node-agent -p rustora-observability -p rustora-agent -p rustora-integration-tests --all-targets -- -D warnings` | 0 | `validated\ubuntu-clippy.log` |
| Ubuntu | `cargo test --offline --locked --no-fail-fast -p rustora-adapters -p rustora-node-agent -p rustora-observability` | 0 | `validated\ubuntu-tests.log` |
| Ubuntu | `cargo test --offline --locked -p rustora-integration-tests --test foundation_contracts --test gate2e_boundaries` | 0 | `validated\ubuntu-integration.log` |
| Ubuntu | `cargo fmt --all -- --check` and `cargo clippy --offline --locked -p rustora-adapters -p rustora-integration-tests --all-targets -- -D warnings` | 0, 0 | `accepted\ubuntu-delta-final.log` |

After the runs in `validated\`, only one assertion in `tests/tests/gate2e_containerd.rs` changed. `accepted\ubuntu-delta-final.log` checks that final state. The file has SHA-256 `41bead7c0441440059d5d86518b8e35380320d1e2259c58b0aa1791690a80a27` on Windows and Ubuntu.

## 2. Unit and contract results

| Suite | Windows | Ubuntu |
|---|---|---|
| WP5 unit (`container`, `resources`) | 5 passed | 5 passed |
| WP5 contract (`contract_tests::container`) | 32 passed | 33 passed |
| WP4 unit (`sandbox`, `logs`) | 3 passed | 4 passed |
| WP4 contract (`contract_tests::sandbox`) | 16 passed | 16 passed |
| Inspection unit (`inspect`) | 17 passed | 17 passed |
| Inspection contract (`contract_tests::inspect`) | 12 passed | 12 passed |
| `rustora-adapters` library, total | 237 passed | 240 passed |
| `crates/rustora-adapters/tests/cri_contract.rs` | 5 passed | 4 passed |
| `crates/rustora-adapters/tests/cri_unix_socket.rs` | 0, Unix only | 11 passed |
| `rustora-node-agent` | 23 passed | 26 passed |
| `rustora-observability` | not run | 3 passed |
| Doctests | 6 passed | 6 passed |
| `foundation_contracts` | 8 passed | 8 passed |
| `gate2e_boundaries` | 6 passed | 6 passed |

`gate2e_containerd` ran 0 tests on Windows because it is Linux only. That is not counted as evidence. `log_path_must_be_a_plain_file` runs on Ubuntu only.

### Coverage of the required cases

| Case | Tests |
|---|---|
| Valid creation | `create_sends_the_full_configuration`, `container_config_matches_expected_message`, `cpu_and_memory_limit_table`, `named_runtime_handler_and_pod_network_are_kept` |
| Invalid sandbox ID or spec | `invalid_sandbox_id_or_spec_sends_nothing`, `invalid_container_spec_builds_no_config`, `invalid_container_changes_are_rejected_before_rpc` |
| Missing or foreign sandbox | `missing_or_foreign_sandbox_is_refused`, `sandbox_must_be_ready_and_match` |
| Invalid image | `unconfirmed_image_is_refused` |
| Duplicate creation | `duplicate_create_returns_the_existing_id`, `concurrent_container_create_is_refused`, `concurrent_lookup_cannot_create_twice` |
| Start, stop, removal and their repeats | `container_lifecycle_on_the_mock`, `exited_container_is_never_started_again` |
| Stop grace | `grace_is_whole_seconds_within_the_maximum`, `grace_above_maximum_is_rejected`, `stop_deadline_is_grace_plus_operation_timeout` |
| Missing container removal | `absent_container_stop_and_remove_succeed` |
| Running container removal | `remove_refused_while_running` |
| Ownership | `unmanaged_container_is_never_touched` |
| Listing and status | `list_is_filtered_by_sandbox_and_owner`, `container_lifecycle_on_the_mock`, `container_image_id_prefers_its_own_field`, WP6 inspection tests |
| Runtime unavailable | `runtime_that_goes_away_is_unavailable`, `connect_failure_is_not_outcome_unknown`, `runtime_that_is_not_ready_creates_nothing` |
| Deadline exceeded | `timeout_before_send_is_deadline_exceeded`, `timeout_after_send_is_outcome_unknown` |
| No retry after sending | `create_is_sent_exactly_once`, `commit_then_disconnect_is_outcome_unknown` |
| Cancellation | `dropped_call_frees_the_container` |
| Shutdown | `shutdown_ends_changes_and_keeps_containers` |
| Concurrency | `changes_of_one_container_do_not_overlap`, `changes_respect_the_concurrency_limit` |
| Malformed replies | `malformed_runtime_replies_are_errors` |
| Error mapping | `runtime_errors_are_mapped` |
| Secrets and audit | `environment_stays_out_of_errors_and_logs`, `many_environment_values_hide_the_whole_message`, `every_change_is_audited` |
| Log path | `log_path_must_be_a_plain_file` (Ubuntu) |
| Non-Unix | `every_method_returns_unsupported_platform` (Windows) |

## 3. Real containerd validation

**Environment:** Ubuntu 24.04.1 on WSL2, hybrid cgroup v1, no AppArmor, no CNI. Isolated harness from `deploy/phase2-linux-test/`, socket `/run/rustora-g2e/containerd.sock`. Test node `gate2e-wp5`, image `docker.io/library/busybox:1.36.1`, log root `/tmp/rustora-g2e-wp5-logs`.

**Final run:** `accepted\root-real.log`, 2026-12-29T03:58:24Z to 04:00:39Z, wrapper exit 0.

```text
root.ps1 wp5/accepted

# as nikhil
cargo test --offline --locked -p rustora-integration-tests --test gate2e_containerd --no-run

# as root
bash deploy/phase2-linux-test/test-harness-refusals.sh
bash deploy/phase2-linux-test/start-isolated-containerd.sh <version>
RUSTORA_G2E_HARNESS=/home/nikhil/rustora-linux-work/deploy/phase2-linux-test \
RUSTORA_G2E_VERSION=<version> \
RUSTORA_TEST_CRI_SOCKET=/run/rustora-g2e/containerd.sock \
gate2e_containerd-edd0518bea4328b2 real_containerd_ --ignored --nocapture --test-threads=1
bash deploy/phase2-linux-test/stop-isolated-containerd.sh
```

Test binary SHA-256: `57042297a5f01937840fda88b239fa1fee196585a4ab8e3e4df94c4d8cf77614`. The harness refusal checks passed, 70 of 70, exit 0.

| Runtime | Passed | WP5 | Earlier Gate 2E | Duration | Test exit |
|---|---|---|---|---|---|
| containerd v1.7.24, runc 1.2.4, CRI v1 | 22/22 | 10/10 | 12/12 | 60.09 s | 0 |
| containerd v2.0.15, runc 1.3.6, CRI v1 | 22/22 | 10/10 | 12/12 | 69.70 s | 0 |

### WP5 tests

| `real_containerd_` test | Observed on both versions |
|---|---|
| `container_lifecycle` | `RuntimeReady`; sandbox from WP4; create, `Created`, exactly seven labels; one list entry with the sandbox ID and image ID; duplicate create `AlreadyExists` with the same ID; `Running` with `started_at`; remove while running `FailedPrecondition`; image removal `InUse`; `Exited` with exit code 0 and `finished_at`; removal; sandbox removal; no leftovers |
| `exit_codes_zero_and_seven` | Exit codes 0 (`Completed`) and 7 (`Error`), both with start and finish times |
| `stop_grace_with_ignored_sigterm` | Grace 3 s took 3.08 s on 1.7.24 and 3.11 s on 2.0.15, exit code 137. Grace 0 took 66 ms and 80 ms |
| `cgroup_limits_are_applied` | cgroup values: period 100000, quota 25000, memory 67108864; quota 1000, memory 16777216. The OCI spec of a 4 MiB, 10 millicore container held quota 1000 and 4194304 |
| `security_defaults_inside_container` | PID 1, all capabilities zero, `NoNewPrivs` 1, `Seccomp` 2, `/proc/kcore` masked, `/proc/sys` read-only, root write refused, for the image user and for a non-root user |
| `security_opt_outs` | Writable root permits the root write. `NET_BIND_SERVICE` gives `0x400` for root and stays in the bounding set for a non-root user. The other defaults remain |
| `foreign_container_survives` | Another node's container and sandbox refused with `NotManaged`, and the container stayed `Running`. A raw `ctr` container is not visible to CRI and survived |
| `container_refusals_and_partial_failure` | Invalid configuration refused; missing sandbox `NotFound`; missing image `ImageNotFound`; two concurrent creates gave one ID and one `FailedPrecondition`; a missing executable failed to start and left `Exited` 128 `StartError`, which stop and remove cleaned up |
| `container_outage_timeout_and_cancellation` | Six calls to a dead socket gave `RuntimeUnavailable`. A paused daemon before sending gave `DeadlineExceeded`. Pausing or shutting down during a stop gave `OutcomeUnknown`. A dropped stop freed the container for cleanup |
| `zz_container_cleanup` | No containers or tasks; test image and temporary directories removed |

The only version differences were the runtime handlers: 2.0.15 reports `runc` and the empty default, and a container was created in a sandbox with the named handler. 1.7.24 reports none. Strict supplemental groups were exercised on 2.0.15.

### Earlier attempts

| Log | 1.7.24 | 2.0.15 | Finding and change |
|---|---|---|---|
| `try1\` | 7/10, exit 101 | 7/10, exit 101 | runc failed to apply 4 MiB; status had no separate `image_id`; the outage test reused a container that had already ended |
| `try2\` | 8/10, exit 101 | 8/10, exit 101 | Status still reports a digest instead of an image ID. Each interrupted stop now uses its own container |
| `final\` | 21/22, exit 101 | 22/22, exit 0 | 4 MiB failed once more with "cannot start a stopped process". The test now checks the OCI spec at 4 MiB and runs 16 MiB |
| `validated\` | 21/22, exit 101 | 22/22, exit 0 | An instant exit had `finished_at` before `started_at`. The test requires both times after creation, and the adapter keeps the runtime's values |

`image_id` falls back to `image_ref` only when that value is itself an image ID.

## 4. Regression

| Area | Result | Log |
|---|---|---|
| WP4 unit and contract | Windows 19/19, Ubuntu 20/20 | section 2 |
| WP4 and earlier real tests | 12/12 on each runtime. `host_network_sandbox_lifecycle` again matched the six sandbox labels exactly | `accepted\root-real.log` |
| `gate2d_node_registration` | 17/17 | `validated\ubuntu-extra.log` |
| `gate2d_worker_reconnect` | 7/7 | same |
| `phase3_cross_namespace_list_authorization` | 68/68 | same |
| `gate2c5_wp4_worker_authorization` | 13/13 | same |

The last four used a temporary etcd 3.5.17 on Ubuntu with `cargo test --offline --locked --no-fail-fast -p rustora-integration-tests --test gate2d_node_registration --test gate2d_worker_reconnect --test phase3_cross_namespace_list_authorization --test gate2c5_wp4_worker_authorization -- --include-ignored --test-threads=1`, exit 0. That etcd was stopped afterwards.

## 5. Cleanup

- Each WP5 test ended with `ctr containers=[] tasks=[]` on both runtimes.
- `stop-isolated-containerd.sh` exited 0 for both versions.
- Final host state: no containerd or runc process, no `/run/containerd`, no `/run/rustora-g2e`, 0 containerd mounts, no `k8s.io` cgroups, files of 2026-12-23 unchanged.
- Lowest free space on `C:` during the run was 3.87 GB.

Not tested on real hardware: cgroup v2, AppArmor and pod networking.
