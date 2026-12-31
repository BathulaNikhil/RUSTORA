# Gate 2E Acceptance Matrix

- **Date:** 2026-12-29
- **Gate status:** `IN VALIDATION`. This is an interim matrix written with WP5. WP12 completes it
- **Evidence:** Relative log paths are under `D:\rustora-tmp\g2e-20261228\wp5\`
- **Statuses:** `PASS`, `PARTIAL`, `BLOCKED`, `NOT_RUN`

Abbreviations: **M** is the production client with the mock CRI server, **R** is real containerd 1.7.24 and 2.0.15, **W** is Windows and **U** is Ubuntu. `W+U` evidence is in `accepted\win-tests.log` and `validated\ubuntu-tests.log`. `R` evidence is in `accepted\root-real.log`.

## Package status

| Package | Status |
|---|---|
| WP1, WP2, WP3, WP8, WP6, WP7 | Implemented. See `GATE_2E_IMPLEMENTATION_REPORT.md` |
| WP4 — Sandbox lifecycle | Accepted |
| WP5 — Container lifecycle | `ACCEPTED` |
| WP6 completion (2026-12-29) | `NOT_ACCEPTED`: Windows tests blocked by low disk space on `D:` |
| WP6 closure (2026-12-31) | `NOT_ACCEPTED`: Windows checks passed. Ubuntu and real containerd were not rerun because `C:` is below 3 GB |
| WP9, WP10, WP11, WP12 | Not started |

## Criteria

| ID | Category | Criterion | Status | Test | Evidence | Platform | Remaining limitation |
|---|---|---|---|---|---|---|---|
| G2E-01 | Runtime connectivity | Connection, socket trust and shutdown | PASS | `contract_tests::connection`, `cri_unix_socket`, `real_containerd_discovery_reports_version_and_degraded_network` | W+U, R | M, U, R | None |
| G2E-02 | Compatibility | containerd 1.7 and 2.0 | PASS | `real_containerd_version_status_and_image_lifecycle` and the full suite | R | R | 1.7.24 reports no runtime handlers |
| G2E-03 | Runtime health | `Version` and `Status` | PASS | `contract_tests::discovery`, `real_containerd_discovery_reports_version_and_degraded_network` | W+U, R | M, R | No CNI on the host |
| G2E-04 | Sandbox | Run, status, list, stop, remove and exact labels | PASS | `contract_tests::sandbox`, `real_containerd_host_network_sandbox_lifecycle`, `real_containerd_duplicate_sandbox_is_already_exists` | W+U, R | M, R | Pod network exercised only as a refusal |
| G2E-05 | Container | Create with validated spec, ready owned sandbox and confirmed image | PASS | `create_sends_the_full_configuration`, `sandbox_must_be_ready_and_match`, `real_containerd_container_lifecycle` | W+U, R | M, R | DNS mismatch cannot be detected |
| G2E-06 | Container | Start from `Created` only | PASS | `exited_container_is_never_started_again`, `real_containerd_container_lifecycle` | W+U, R | M, R | None |
| G2E-07 | Container | Stop with bounded grace | PASS | `stop_deadline_is_grace_plus_operation_timeout`, `real_containerd_stop_grace_with_ignored_sigterm` | W+U, R | M, R | An interrupted stop may leave the container running |
| G2E-08 | Container | Idempotent removal that refuses running containers | PASS | `remove_refused_while_running`, `absent_container_stop_and_remove_succeed`, `real_containerd_container_lifecycle` | W+U, R | M, R | None |
| G2E-09 | Container | List, status, timestamps and exit codes | PASS | `list_is_filtered_by_sandbox_and_owner`, `real_containerd_exit_codes_zero_and_seven` | W+U, R | M, R | Status has no `image_id` on these runtimes; list has it |
| G2E-10 | Container | Duplicate and concurrent creation | PASS | `concurrent_lookup_cannot_create_twice`, `real_containerd_container_refusals_and_partial_failure` | W+U, R | M, R | Serialization holds inside one adapter |
| G2E-11 | Container | CPU and memory limits | PARTIAL | `cpu_and_memory_limit_table`, `real_containerd_cgroup_limits_are_applied` | W+U, R | M, R | cgroup v2 not tested. runc could not start 4 MiB on this cgroup v1 host |
| G2E-12 | Image | Pull, inspect, list and remove | PASS | `contract_tests::images`, `real_containerd_pull_*` | W+U, R | M, R | See `G2E-DEC-18` and `G2E-DEC-19` |
| G2E-13 | Security | Hardening defaults and opt-outs inside a container | PARTIAL | `real_containerd_security_defaults_inside_container`, `real_containerd_security_opt_outs` | R | R | AppArmor and pod networking not tested |
| G2E-14 | Security | Ownership of containers | PASS | `unmanaged_container_is_never_touched`, `real_containerd_foreign_container_survives` | W+U, R | M, R | Labels can be forged with socket access |
| G2E-15 | Security | No secrets in create errors or audit logs | PASS | `environment_stays_out_of_errors_and_logs`, `every_change_is_audited` | W+U | M | A start error can contain the executable path |
| G2E-16 | Security | No lifecycle caller in agent, API or apps | PASS | `gate2e_boundaries` | `accepted\win-integration.log`, `validated\ubuntu-integration.log` | W, U | None |
| G2E-17 | Reliability | Deadlines, cancellation and shutdown of container calls | PASS | `timeout_after_send_is_outcome_unknown`, `shutdown_ends_changes_and_keeps_containers`, `real_containerd_container_outage_timeout_and_cancellation` | W+U, R | M, R | None |
| G2E-18 | Reliability | Remaining failure tests, including a daemon restart | NOT_RUN | WP9 and WP10 | None | R | Planned |
| G2E-19 | Node Agent | Runtime integration of `G2E-DEC-23` | NOT_RUN | WP9 | None | W, U, R | Planned |
| G2E-20 | Observability | Runtime metrics | NOT_RUN | WP9 | None | W, U | Planned |
| G2E-21 | Windows | `UnsupportedPlatform`, fmt, clippy and tests | PASS | `every_method_returns_unsupported_platform`, `cargo test` | `accepted\win-*.log` | W | No runtime on Windows |
| G2E-22 | Ubuntu | fmt, clippy, tests and real suite | PASS | `cargo test`, `gate2e_containerd` | `validated\ubuntu-*.log`, `accepted\root-real.log` | U, R | CI skip is WP10 |
| G2E-23 | Regression | Gate 2D and Phase 3 authorization | PASS | `gate2d_node_registration`, `gate2d_worker_reconnect`, `phase3_cross_namespace_list_authorization`, `gate2c5_wp4_worker_authorization` | `validated\ubuntu-extra.log` | U | Full workspace run is WP12 |
| G2E-24 | Security | Independent security and architecture audit | NOT_RUN | WP11 | None | None | WP5 had an implementation review only |
| G2E-25 | Inspection | Detailed inspection and filtered lists of WP6 | PARTIAL | `contract_tests::details`, `real_containerd_inspection_lifecycle`, `real_containerd_inspection_ownership_and_handlers` | `..\wp6b\run4\`, `D:\rustora-tmp\g2e-20261231\wp6c\` | W, U, R | Windows unit and contract tests passed on 2026-12-31. Ubuntu and both real runtimes were not rerun for that source because `C:` is below 3 GB. No CNI, so real addresses stay empty. 1.7.24 reports no runtime handlers |

G2E-11 and G2E-13 are `PARTIAL` for the gate because of the host and runtime limits named there. For WP5 itself, the mapping and the checks that the host supports passed.
