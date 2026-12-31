# WP-P3-10 — DaemonSet Controller Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-10
- **Verdict:** **`WP_P3_10_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete at this package boundary
- **Next WP:** WP-P3-11

---

## 1. Scope and authorization

WP-P3-10 maintains one Workload per eligible node from node-selector matching.

Gate 2D has not delivered real registration/heartbeat inventory. Controller tests therefore write clearly identified fixture `NodeRecord` objects into the isolated etcd keyspace. Those fixtures are not treated as registered workers.

Taints and tolerations remain Phase 4.

## 2. Implementation summary

`DaemonSetController` lists cluster `Node` catalog records, filters eligibility, creates one owned Workload per eligible node, deletes children when a node ceases to be eligible, and writes desired/available child counts. Node catalog APIs remain disabled until Gate 2D.

## 3. Tests

- `daemonset_matches_eligible_fixture_nodes`
- `daemonset_zero_nodes_and_node_removal`
- `daemonset_label_change_and_restart_recovery`
- unit eligibility tests in `daemonset.rs`

Desired child set matched the eligible fixture node set after add, remove, label change, and manager restart.

## 4. Known limitations

- Node inventory used by tests is fixture data until Gate 2D.
- No live worker execution is claimed.

## 5. Final verdict

**`WP_P3_10_ACCEPTED_WITH_EVIDENCE`**
