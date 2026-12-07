# RUSTORA — Gate 2C.4 Linux Verification Report

- **Gate:** Gate 2C.4 — Enrollment Approval Workflow
- **Linux distribution:** Ubuntu 24.04.1 LTS (`VERSION_ID=24.04`)
- **WSL kernel:** `5.15.167.4-microsoft-standard-WSL2`
- **Rust toolchain:** `rustc 1.100.1`, `cargo 1.100.1`, `rustfmt 1.11.0-stable`, `clippy 0.1.100`
- **protoc:** `libprotoc 3.21.12`
- **etcd:** **v3.5.17** (`{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}`) via official `etcd-v3.5.17-linux-amd64` binary
- **Verification window (UTC):** 2026-12-07T06:36:46Z → 2026-12-07T06:42:35Z
- **Timezone context:** IST (UTC+05:30)
- **Worktree:** `/root/rustora-linux-work` (synced from `/mnt/d/RUSTORA`; native ext4)
- **Final verdict:** **`GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`**

Authoritative companion docs: `GATE_2C_4_REPORT.md`, `GATE_2C_4_SECURITY_REVIEW.md`, `GATE_2C_4_RELIABILITY_REVIEW.md`, `GATE_2C_ACCEPTANCE_MATRIX.md`.

---

## 1. Executive status

Ubuntu 24.04.1 under WSL2 successfully executed the full Gate 2C.4 Linux verification sequence against a live `etcd v3.5.17` server. All required commands exited `0`. No Gate 2C.4 application-code defects were observed; **no production source changes were made during this Linux verification pass**.

Windows Gate 2C.4 evidence remains preserved and is complemented by this Linux evidence.

---

## 2. Infrastructure

| Component | Status | Notes |
| :--- | :--- | :--- |
| Ubuntu WSL2 | **UP** | `PRETTY_NAME="Ubuntu 24.04.1 LTS"` |
| Rust 1.100.1 | **UP** | `/root/.cargo` |
| Docker Desktop Linux engine | **DOWN** | `unix:///var/run/docker.sock` missing; client present |
| Real etcd v3.5.17 | **UP** | Official GitHub release binary on `127.0.0.1:2379` (same version as CI `quay.io/coreos/etcd:v3.5.17`) |
| Disk | **OK for Linux** | WSL `/` ~941 GiB free; Windows `C:` ~13 GiB free (avoided C: downloads where possible) |

---

## 3. Expected vs executed commands

| Step | Command | Start (UTC) | End (UTC) | Exit |
| :--- | :--- | :--- | :--- | ---: |
| FMT | `cargo fmt --all -- --check` | 06:36:46 | 06:36:46 | **0** |
| CLIPPY | `cargo clippy --workspace --all-targets --locked -- -D warnings` | 06:36:46 | 06:36:58 | **0** |
| DENY | `cargo deny check` (after installing `cargo-deny 0.22.3` into `/root/.cargo`) | 06:40:29 | 06:40:34 | **0** |
| WORKSPACE | `cargo test --workspace --locked` | 06:40:34 | 06:41:15 | **0** |
| SECURITY | `cargo test --locked -p rustora-security` | 06:41:15 | 06:41:27 | **0** |
| API | `cargo test --locked -p rustora-api` | 06:41:27 | 06:41:49 | **0** |
| G2C4 | `cargo test --locked -p rustora-integration-tests --test gate2c_enrollment_approval -- --include-ignored --test-threads=1` | 06:41:49 | 06:41:59 | **0** |
| G2C3 (preserve) | `cargo test --locked -p rustora-integration-tests --test gate2c_bootstrap_enrollment -- --include-ignored --test-threads=1` | 06:41:59 | 06:42:05 | **0** |
| INTEGRATION | `cargo test --locked -p rustora-integration-tests -- --include-ignored --test-threads=1` | 06:42:05 | 06:42:23 | **0** |
| NODE_AGENT (Linux) | `cargo test --locked -p rustora-node-agent -- --nocapture` | 06:42:23 | 06:42:35 | **0** |

Environment for real-etcd suites:

```bash
export RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:2379
export RUSTORA_ETCD_ENDPOINTS=http://127.0.0.1:2379
```

Raw log: `tmp-g2c4-linux-verify.log` (workspace local artifact). Summary: `tmp-g2c4-linux-summary.txt`.

---

## 4. Test results (from actual execution)

| Test suite | Expected | Passed | Failed | Ignored | Exit code |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Formatting (`fmt --check`) | PASS | n/a | 0 | 0 | **0** |
| Strict Clippy (`-D warnings`) | PASS | n/a | 0 | 0 | **0** |
| Dependency/license (`cargo deny check`) | PASS (`advisories/bans/licenses/sources ok`) | n/a | 0 | 0 | **0** |
| Workspace tests | green | **94** | **0** | **23** | **0** |
| Security crate tests | green | **28** | **0** | **0** | **0** |
| API crate tests | green | **13** | **0** | **0** | **0** |
| Gate 2C.4 enrollment approval (`gate2c_enrollment_approval`) | 6/6 incl. ignored | **6** | **0** | **0** | **0** |
| Gate 2C.3 preserved (`gate2c_bootstrap_enrollment`) | 9/9 | **9** | **0** | **0** | **0** |
| Real etcd integration package (`--include-ignored`) | 34/34 | **34** | **0** | **0** | **0** |
| Linux-specific (`rustora-node-agent`) | Unix perms/symlink/fsync suite | **18** | **0** | **0** | **0** |

### Gate 2C.4 enrollment approval tests (all ok)

1. `etcd_unreachable_endpoint_fails_closed_without_panic`
2. `real_etcd_approval_expiry_and_restart_durability`
3. `real_etcd_concurrent_approval_has_exactly_one_winner`
4. `real_etcd_disconnection_during_approval_fails_closed`
5. `real_etcd_http_approve_poll_reject_and_secret_non_leakage`
6. `real_etcd_http_authn_rbac_denials`

### Full real-etcd integration breakdown

| Binary | Passed |
| :--- | ---: |
| `control_plane_api_security_events` | 8 |
| `etcd_persistence_and_watch` | 6 |
| `foundation_contracts` | 4 |
| `gate2c_bootstrap_enrollment` | 9 |
| `gate2c_enrollment_approval` | 6 |
| `leader_election_multi_instance` | 1 |
| **Total** | **34** |

---

## 5. Defect and remediation log

| Finding ID | Severity | Root cause | Affected files | Fix applied | Regression | Evidence |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| — | — | **No Gate 2C.4 implementation defects observed on Linux** | — | None | N/A | All suites exit 0 |

Environment note (not a product defect): Docker Desktop Linux engine remained unavailable; verification used the official `etcd v3.5.17` Linux binary (identical server version to CI image). No mocks were introduced.

---

## 6. Security acceptance (Linux evidence)

| Requirement | Result | Evidence |
| :--- | :---: | :--- |
| OIDC authentication (missing / unauthorized) | **PASS** | `real_etcd_http_authn_rbac_denials` |
| RBAC authorization (viewer / non-admin) | **PASS** | same |
| Authorized admin approve / reject | **PASS** | `real_etcd_http_approve_poll_reject_and_secret_non_leakage` |
| Approval concurrency (exact one winner) | **PASS** | `real_etcd_concurrent_approval_has_exactly_one_winner` |
| Rejection + approval-after-reject blocked | **PASS** | HTTP approve/reject suite |
| Expiration enforcement | **PASS** | `real_etcd_approval_expiry_and_restart_durability` |
| Certificate issuance via `AuditedNodeCa` | **PASS** | approve + concurrent winner serial registry |
| Serial uniqueness preserved | **PASS** | Gate 2C.3/2C.4 suites + Windows carry-forward |
| Poll-token valid / invalid / post-reject | **PASS** | HTTP poll + reject path |
| Secret non-leakage (audit JSON) | **PASS** | HTTP secret non-leakage assertions |
| Audit-sink / recoverability (unit) | **PASS** | `rustora-api` unit tests incl. `IssuedPendingAudit` recovery |
| etcd disconnection fail-closed | **PASS** | `real_etcd_disconnection_during_approval_fails_closed` |
| Restart / persistence | **PASS** | `real_etcd_approval_expiry_and_restart_durability` |

---

## 7. Remaining limitations

1. **Docker Desktop Linux engine was unavailable** during this run; real etcd was provided by the official `v3.5.17` binary rather than `quay.io/coreos/etcd:v3.5.17` container. Server version matches CI.
2. **Gate 2C.5+ out of scope** (worker mTLS, `ClientCertAuthenticator`, `EtcdRevocationCache`, renew/revoke HTTP, worker cert install) — intentionally not started.
3. Linux builds executed from synced `/root/rustora-linux-work` (ext4), not directly on `/mnt/d` NTFS, matching prior Gate 2C Linux practice.

---

## 8. Final verdict

**`GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`**

All mandatory Linux formatting, clippy, deny, workspace, security, API, Gate 2C.4 enrollment-approval, preserved Gate 2C.3, full real-etcd integration, and Linux node-agent suites passed with exit code 0 against live `etcd v3.5.17`.

**Gate 2C.5 remains NOT AUTHORIZED** until an explicit operator acceptance of this Gate 2C.4 Linux evidence.
