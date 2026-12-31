# Gate 2E WP6 — Inspection Test Report

- **Date:** 2026-12-29
- **Logs:** `D:\rustora-tmp\g2e-20261228\wp6b\run4\`

## Unit and contract tests

The contract tests use the production client against the mock CRI server.

| Suite | Ubuntu | Windows |
|---|---|---|
| WP6 unit (`inspect`, `ownership`, `inspection`) | 25/25 | not run |
| WP6 contract (`contract_tests::inspect`, `contract_tests::details`) | 22/22 | not run |
| WP4 unit and contract | 20/20 | not run |
| WP5 unit and contract | 38/38 | not run |
| `rustora-adapters` library | 251/251 | not run |
| `cri_contract` | 4/4 | not run |
| `cri_unix_socket` | 11/11 | Unix only |
| `foundation_contracts`, `gate2e_boundaries` | 14/14 | not run |
| fmt and clippy `-D warnings` | exit 0 | not run |

`cargo test --offline --locked -p rustora-adapters` on Windows exited 101 with "There is not enough space on the disk" (`win-tests.log`).

New tests: `filter_validation_table`, `sandbox_details_report_handler_and_network`, `container_details_in_every_state`, `container_details_take_the_image_id_from_real_fields`, `details_refuse_missing_and_foreign_objects`, `cross_sandbox_references_are_refused`, `sandbox_filters_combine_and_keep_a_stable_order`, `container_filters_combine_and_keep_a_stable_order`, `malformed_filters_send_nothing`, `details_of_an_unavailable_runtime_are_errors`, `malformed_details_are_refused`.

## Real containerd

`root.ps1 wp6b/run4` ran `gate2e_containerd-edd0518bea4328b2 real_containerd_ --ignored --nocapture --test-threads=1` from 2026-12-29T04:14:49Z to 04:16:59Z. Binary SHA-256 `b3cc56c1fb2929772eaaec461e306c5b33faf883dcad7dc9f6368d69ab8c3ded`.

| Runtime | Result | Exit | Duration |
|---|---|---|---|
| containerd 1.7.24, runc 1.2.4 | 24/24 | 0 | 62.91 s |
| containerd 2.0.15, runc 1.3.6 | 24/24 | 0 | 61.90 s |

Each run has two new WP6 tests and the 22 earlier ones from WP4, WP5 and before.

- `real_containerd_inspection_lifecycle`: sandbox inspection and listing, then container inspection and filtered listing when created, running and exited with code 3, then removal of both objects.
- `real_containerd_inspection_ownership_and_handlers`: another node's objects give `NotManaged`, a missing sandbox filter gives `NotFound`, invalid filters are refused, and 2.0.15 reports the `runc` handler.

## Cleanup

No containers or tasks remained after the tests. containerd was stopped after each version. No containerd or runc process remained, and the files of 2026-12-23 were unchanged.

## Windows validation on 2026-12-31

Logs: `D:\rustora-tmp\g2e-20261231\wp6c\`. These are Windows results. They are not the Ubuntu results above.

| Command | Exit | Result |
|---|---|---|
| `cargo fmt --all -- --check` | 0 | `win-fmt4.log` |
| `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings` | 0 | `win-clippy8.log` |
| `cargo test --workspace --all-features --offline --no-run` | 0 | `win-build5.log` |
| WP6 unit: `cri::inspect` 17, `cri::ownership` 7, `inspection::` 1 | 0 | 25/25 |
| WP6 contract: `contract_tests::inspect` 12, `contract_tests::details` 11 | 0 | 23/23 |
| `cargo test --offline --locked --all-features -p rustora-adapters --lib` | 0 | 249/249, `win-lib4.log` |
| `cri_contract` | 0 | 5/5 |
| `cri_unix_socket` | 0 | 0 tests on Windows |
| `contract_tests::sandbox` | 0 | 16/16 |
| `contract_tests::container` | 0 | 32/32, three repeats |
| Gate 2D registration, reconnect, Phase 3 cross-namespace, worker authorization, boundaries, foundation | 0 | 17, 7, 68, 13, 6, 8. `win-reg2.log` |

The Gate 2D run used temporary etcd 3.5.17 on `127.0.0.1:2379` and the existing docker shim. The stop test stopped and started only that recorded etcd. The etcd process was stopped afterwards. No etcd process remained.

`ubuntu.ps1` and `root.ps1` refuse to start when `C:` has less than 3 GB free. After the Windows build, `C:` had 2.958 GB free. Ubuntu tests and real containerd were not rerun. The 2026-12-29 real results remain the last real evidence, and they are for the earlier source.
