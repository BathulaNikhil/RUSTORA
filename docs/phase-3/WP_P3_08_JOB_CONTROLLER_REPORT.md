# WP-P3-08 — Job Controller Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-08
- **Verdict:** **`WP_P3_08_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete at this package boundary
- **Next WP:** WP-P3-09

---

## 1. Scope and authorization

WP-P3-08 implements run-to-completion native `Job` reconciliation using the accepted Workload kind and controller runtime.

In scope: typed Job spec/status, `completions`, `parallelism`, `backoffLimit`, restartPolicy `Never`/`OnFailure`, child Workload ownership, completion/failure counting from durable child status, retry, finalizers, restart recovery.

Out of scope: fabricated CRI exit codes, live process execution, `Always` restartPolicy.

## 2. Implementation summary

`crates/rustora-core/src/job.rs` validates Job contracts and rejects `Always`. `crates/rustora-controller/src/job.rs` creates owned Workloads up to `min(parallelism, remaining completions)`, counts Succeeded/Failed child status, retries OnFailure children, and writes Complete/Failed conditions.

Typed Job APIs are mounted by `catalog_named.rs`. Child status in tests is injected through the Workload status subresource.

## 3. Tests

- `job_completes_from_durable_child_status_and_survives_restart`
- `job_parallelism_and_backoff_limit`
- `job_retries_after_injected_failure_and_deletes`
- `job_stale_resource_version_is_conflict`
- `two_job_managers_do_not_double_create`
- `job_reaches_two_completions_from_durable_status`
- unit: `job_rejects_always_restart_policy`

Windows and Ubuntu `phase3_remaining_controllers` plus coverage suites passed on real etcd 3.5.17. Restart preserves the Job UID.

## 4. Known limitations

- Completion and failure counts come from durable Workload status, not CRI exit codes.
- Live Job process execution is not claimed.

## 5. Final verdict

**`WP_P3_08_ACCEPTED_WITH_EVIDENCE`**
