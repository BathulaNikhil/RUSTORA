# WP-P3-09 — CronJob Controller Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-09
- **Verdict:** **`WP_P3_09_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete at this package boundary
- **Next WP:** WP-P3-10

---

## 1. Scope and authorization

WP-P3-09 implements reliable recurring native Job creation from a five-field UTC cron subset.

In scope: typed CronJob, Allow/Forbid/Replace, `lastScheduleTime`, CAS-protected schedule state, history limits, suspend, restart recovery, no duplicate firing for the same tick.

Out of scope: timezone database claims beyond the documented UTC subset.

## 2. Implementation summary

`crates/rustora-core/src/cronjob.rs` parses the UTC subset and rejects invalid expressions. `CronJobController` creates at most one Job per UTC minute tick using a deterministic name, persists `lastScheduleTime` through CAS, applies concurrency policy, prunes history, and honors suspend.

## 3. Tests

- invalid/valid expressions and UTC field matching unit tests
- `cronjob_creates_one_job_per_due_tick_under_forbid`
- `cronjob_allow_creates_a_second_job_on_the_next_tick`
- `two_cronjob_managers_do_not_double_fire`
- `cronjob_suspend_blocks_job_creation`
- `cronjob_restart_does_not_refire_the_same_tick`
- `cronjob_replace_and_history_limit`

Windows and Ubuntu real-etcd suites passed. One due tick did not create duplicate Jobs under Forbid, and two managers did not double-fire.

## 4. Known limitations

- Schedules are UTC only. No timezone database is claimed.
- Created Jobs still complete from injected Workload status, not CRI.

## 5. Final verdict

**`WP_P3_09_ACCEPTED_WITH_EVIDENCE`**
