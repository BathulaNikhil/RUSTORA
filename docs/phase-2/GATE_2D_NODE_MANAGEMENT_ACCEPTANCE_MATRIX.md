# Gate 2D Node Management Acceptance Matrix

- **Updated:** 2026-12-28, final validation
- **Branch / HEAD:** `main` / `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` (Gate 2D source is uncommitted)
- **Commit / push:** not performed
- **Verdict:** `GATE_2D_ACCEPTED_WITH_LIMITATIONS`
- **Report:** `GATE_2D_FINAL_VALIDATION_AND_ACCEPTANCE_REPORT.md`

Unless a row says otherwise:

- **Platform:** Windows and Ubuntu 24.04.1.
- **Executed:** 2026-12-28, against live etcd 3.5.17 and the final source.
- **Evidence:** `win-workspace.log` and `ubuntu-workspace.log` in `D:\rustora-tmp\g2d-final-20261228`.

Short test names:

- **lifecycle:** `gate2d_register_heartbeat_lifecycle_and_security`
- **operator:** `gate2d_operator_reads_revocation_and_health`
- **races:** `gate2d_concurrent_races_revocation_and_reenrollment`
- **failover:** `gate2d_leader_failover_and_compaction_relist`
- **recovery:** `gate2d_revoked_recovery_requires_later_enrollment`
- **outage:** `gate2d_node_routes_fail_closed_during_etcd_outage`
- **stopped:** `gate2d_node_routes_fail_closed_when_etcd_process_is_stopped`
- **hang:** `gate2d_node_routes_never_succeed_when_etcd_hangs`
- **owned:** `gate2d_worker_routes_reject_oidc_and_ignore_server_owned_fields`
- **token:** `gate2d_operator_list_rejects_tokens_outside_the_node_collection`

| ID | Criterion | Was | Now | Tests | Remaining limitation |
| :--- | :--- | :---: | :---: | :--- | :--- |
| G2D-01 | Canonical Node identity and persistence contract | PASS | PASS | lifecycle; `rustora-core` unit tests | None |
| G2D-02 | mTLS certificate identity binding | PASS | PASS | lifecycle; `gate2c5_*` suites | None |
| G2D-03 | Authenticated registration | PASS | PASS | lifecycle | None |
| G2D-04 | Unauthorized registration rejection | PASS | PASS | lifecycle; owned | Expired and wrong-CA certificates are tested on other mTLS routes, not on a Node route. A revoked certificate is tested on heartbeat, not on register |
| G2D-05 | Duplicate registration policy | PASS | PASS | lifecycle | None |
| G2D-06 | Re-registration and revocation lifecycle | PASS | PASS | recovery; `gate2d_admin_http_revoke_marks_registered_node` | The later enrollment is seeded in the store, not created through the API |
| G2D-07 | Authenticated heartbeat | PASS | PASS | lifecycle | None |
| G2D-08 | Heartbeat identity immutability | PASS | PASS | lifecycle; owned | None |
| G2D-09 | Server-authoritative timestamp | PASS | PASS | lifecycle; owned | None |
| G2D-10 | Deterministic NodeHealth transitions | PASS | PASS | operator; unit tests | `Ready` and `NotReady` are unreachable by design |
| G2D-11 | Stale heartbeat detection | PASS | PASS | operator; races; unit tests | No clock-skew tolerance between replicas, per the lock |
| G2D-12 | Health recovery after valid heartbeat | PASS | PASS | operator; unit tests | None |
| G2D-13 | Durable etcd persistence through StateStore | PASS | PASS | stopped (Node unchanged after an etcd restart) | None |
| G2D-14 | Safe concurrent updates | PASS | PASS | races | None |
| G2D-15 | CAS and fencing guarantees | PASS | PASS | races; failover; `leader_only_fenced_reconcile_failover_restart_and_compaction` | The 409 after 8 failed CAS attempts has no server-side test |
| G2D-16 | Safe StateStore failure handling | PARTIAL | PASS | outage; stopped; hang | The stopped-etcd test uses 2 store attempts instead of the default 4. A request that outlives the router timeout gets an empty 504 where the lock lists 503 |
| G2D-17 | Worker cannot access etcd directly | PASS | PASS | `worker_agent_crate_cannot_depend_on_etcd` | None |
| G2D-18 | Complete typed APIs and OpenAPI | PARTIAL | PARTIAL | operator (live 200 list, two pages, get); token; `operator_node_list_validates_pagination_after_authorization` | The API works. OpenAPI omits 504, 413 and some limits, and lists `conditions` as required although the server treats it as optional |
| G2D-19 | Security regression coverage | PARTIAL | PASS | owned; token; lifecycle; operator; `gate2c5_*`; `gate2c6_*` | No test captures production logs to prove that secrets are absent |
| G2D-20 | Phase 3 regression compatibility | PARTIAL | PASS | `phase3_*`: 50/50 on each platform | Shows compatibility only. A separate Phase 3 security defect was found; see report section 13 |
| G2D-21 | Windows compilation and validation | PASS | PASS | fmt, clippy, build, deny, workspace: 398 passed, 0 failed | PostgreSQL audit test skipped |
| G2D-22 | Ubuntu compilation and validation | PASS | PASS | fmt, clippy, build, deny, workspace: 405 passed, 0 failed | An earlier run failed on a nearly full disk; see report section 15 |
| G2D-23 | Real etcd evidence | PARTIAL | PASS | 14 live-etcd tests in `gate2d_node_registration`, passing on each platform | The other ten Gate 2D tests do not use etcd |
| G2D-24 | No unauthorized Gate 2E–2H implementation | PARTIAL | PASS | Source comparison with the starting baseline; workload routes still return 501 | Gate 2E files from separately authorized earlier work remain in the tree, and the worker daemon runs a CRI status probe at startup |
| G2D-25 | Gate 2C.6 behavior unchanged | PARTIAL | PASS | `gate2c6_*`: Windows 39 passed and 1 skipped, Ubuntu 40/40; no Gate 2C.6 source changed in this validation | Earlier uncommitted work changed related files compared with HEAD; see report section 11 |

**Totals:** 24 PASS, 1 PARTIAL, 0 BLOCKED, 0 NOT_RUN.

The lock's worker client requirement (PRE-09) has no row of its own. It is covered by `gate2d_worker_reconnect` (7 tests, scripted server) and by `gate2d_worker_registers_after_network_outage_longer_than_one_burst` (production client, live etcd), passing on both platforms.
