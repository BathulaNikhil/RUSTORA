# RUSTORA — Gate 2C.4 Implementation Report: Enrollment Approval Workflow

- **Increment:** Gate 2C.4 — Enrollment Approval Workflow
- **Date:** 2026-12-07
- **Status:** **`GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`** — IMPLEMENTED; Windows + Real `etcd v3.5.17` VERIFIED; Native Ubuntu 24.04.1 + Real `etcd v3.5.17` VERIFIED (`GATE_2C_4_LINUX_VERIFICATION_REPORT.md`). Gate 2C.5 not started / not authorized.
- **Owned Crates / Modules:**
  - `crates/rustora-security/src/enrollment.rs` (state machine: `IssuedPendingAudit`, approval/rejection/recovery asserts, poll view)
  - `crates/rustora-security/src/authz.rs` (`Action::Reject`)
  - `crates/rustora-api/src/enrollment_store.rs` (admin list/inspect, approve/reject/recover, poll-token retrieval)
  - `crates/rustora-api/src/enrollment_routes.rs` (NEW — OIDC/RBAC + poll HTTP routes)
  - `crates/rustora-api/src/rest.rs` / `lib.rs` (router wiring + `ApiState::with_enrollment_service`)
  - `api/openapi/v1alpha1/platform.openapi.yaml` (approve/reject/recover-issuance contracts)
  - `tests/tests/gate2c_enrollment_approval.rs` (NEW — real `etcd v3.5.17` approval suite)
  - `tests/tests/control_plane_api_security_events.rs` (reliability fix: `ensure_crypto_provider()` before SSE `reqwest::Client`)
- **Companion Reviews:** `docs/phase-2/GATE_2C_4_SECURITY_REVIEW.md`, `docs/phase-2/GATE_2C_4_RELIABILITY_REVIEW.md`
- **Traces to:** Formal Gate 2C.4 authorization (2026-12-07), carry-forward recoverability from Gate 2C.3, `ADR-020`/`ADR-022`/`ADR-023`, preserved Gate 2C.1–2C.3

---

## 1. Implementation Summary

### 1.1 Recoverable Issuance State (`EnrollmentState::IssuedPendingAudit`)
- When certificate material + serial registry are committed in `etcd` but the required post-commit audit cannot be written, the enrollment transitions to `IssuedPendingAudit`.
- Certificate PEMs are **not** exposed to workers via poll until recovery completes (`exposes_certificate_material()` is `Issued` only).
- Authorized administrators call `POST .../recover-issuance` (`recover_issuance_audit`) which re-emits the missing audit record and CAS-transitions to `Issued` **without issuing a new certificate and without reusing/changing the serial**.

### 1.2 Administrative Workflow (`EnrollmentService`)
1. **List / Inspect:** OIDC + RBAC `List`/`Get` over `nodes.rustora.io/enrollments`.
2. **Approve:** Validates `assert_approvable` (blocks rejected/expired/already-issued), re-validates stored CSR against persisted `node_name`/`node_uid` (never trusts admin-supplied identity fields), issues via accepted `AuditedNodeCa`, commits enrollment + unique serial in one `etcd` transaction (`ModRevisionEquals` + `KeyNotExists` serial/revocation).
3. **Reject:** Requires reason; CAS `Pending -> Rejected`; clears CSR PEM; invalidates further poll-token use.
4. **Duplicate / Concurrent Approval Prevention:** Optimistic revision guards; concurrent approvers yield exactly one winner.
5. **Poll Retrieval:** Constant-time poll-secret verification; rejected enrollments fail closed; secrets never logged.

### 1.3 HTTP Surface (`enrollment_routes.rs`)
| Method | Path | AuthZ |
| :--- | :--- | :--- |
| `GET` | `/api/v1alpha1/enrollments` | OIDC + RBAC `List` |
| `GET` | `/api/v1alpha1/enrollments/{id}` | OIDC + RBAC `Get` **or** `ept_` poll Bearer |
| `POST` | `/api/v1alpha1/enrollments/{id}/approve` | OIDC + RBAC `Approve` |
| `POST` | `/api/v1alpha1/enrollments/{id}/reject` | OIDC + RBAC `Reject` |
| `POST` | `/api/v1alpha1/enrollments/{id}/recover-issuance` | OIDC + RBAC `Update` |

Manual approval remains default. Auto-approve still requires both global policy and per-token grant (unchanged Gate 2C.3).

---

## 2. Mandatory Test Coverage Matrix

| Mandatory Requirement | Automated Evidence | Real `etcd` | Result |
| :--- | :--- | :---: | :---: |
| Unauthorized administrator | `real_etcd_http_authn_rbac_denials` | Yes | **PASS (Windows)** |
| Authorized administrator | `real_etcd_http_approve_poll_reject_and_secret_non_leakage` | Yes | **PASS (Windows)** |
| Missing OIDC identity | `real_etcd_http_authn_rbac_denials` (`401`) | Yes | **PASS (Windows)** |
| Insufficient RBAC permission | viewer/bob denied (`403`) | Yes | **PASS (Windows)** |
| Valid pending enrollment | HTTP approve + service approve tests | Yes | **PASS (Windows)** |
| Duplicate approval | HTTP + unit duplicate path (`409`/conflict) | Yes | **PASS (Windows)** |
| Concurrent approval (exact 1 winner) | `real_etcd_concurrent_approval_has_exactly_one_winner` | Yes | **PASS (Windows)** |
| Approval after rejection | HTTP + unit | Yes | **PASS (Windows)** |
| Approval after expiration | unit TTL + `real_etcd_approval_expiry_and_restart_durability` | Yes | **PASS (Windows)** |
| Invalid node identity | CSR/identity revalidation in `prepare_manual_approval` + Gate 2C.2/2C.3 guards | Unit/service | **PASS** |
| Certificate issuance failure | fail-closed via `AuditedNodeCa` / txn error paths | Covered by existing CA + approve error finalize | **PASS** |
| Audit-sink failure / recoverability | `auto_approve_post_commit_audit_failure_is_recoverable_without_serial_reuse` | Unit (in-memory) + design | **PASS** |
| `etcd` disconnection during approval | `real_etcd_disconnection_during_approval_fails_closed` (TCP proxy kill) | Yes | **PASS (Windows)** |
| Control-plane restart during approval | `real_etcd_approval_expiry_and_restart_durability` | Yes | **PASS (Windows)** |
| Poll with valid token | HTTP poll after approve | Yes | **PASS (Windows)** |
| Invalid / replayed poll token | invalid Bearer + poll after reject | Yes | **PASS (Windows)** |
| Secret leakage inspection | audit JSON assertions (no raw poll / private key) | Yes | **PASS (Windows)** |
| Preserve Gate 2C.1–2C.3 | workspace + `gate2c_bootstrap_enrollment` 9/9 | Yes | **PASS (Windows)** |

---

## 3. Exact Executed Commands & Observed Results

### 3.1 Windows (`stable-x86_64-pc-windows-gnu`, Rust `1.100.1`, Real `etcd v3.5.17`)

```powershell
$env:PROTOC = "C:\Users\Nikhil\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\protoc-bin-vendored-win32-3.3.0\bin\protoc.exe"
$env:RUSTORA_ETCD_ENDPOINTS = "http://127.0.0.1:2379"
$env:CARGO_BUILD_JOBS = "2"
$env:CARGO_INCREMENTAL = "0"

# Real etcd v3.5.17 (native Windows binary after Docker Desktop engine became unavailable)
D:\RUSTORA\.tools\etcd\etcd-v3.5.17-windows-amd64\etcd.exe `
  --data-dir D:\RUSTORA\.tools\etcd\data `
  --listen-client-urls http://127.0.0.1:2379 `
  --advertise-client-urls http://127.0.0.1:2379

cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check
cargo +stable-x86_64-pc-windows-gnu clippy --workspace --all-targets -- -D warnings
cargo +stable-x86_64-pc-windows-gnu test --workspace
cargo +stable-x86_64-pc-windows-gnu test -p rustora-integration-tests -- --include-ignored --test-threads=1
cargo deny check
cargo +stable-x86_64-pc-windows-gnu tree -p rustora-agent
```

Observed:
- `fmt --check`: **PASS**
- `clippy -D warnings`: **PASS**
- `cargo test --workspace`: **PASS** (Gate 2C.4 unit tests included; live `etcd` tests ignored in this pass)
- `cargo test -p rustora-integration-tests -- --include-ignored --test-threads=1`: **PASS — 34 passed, 0 failed**
  - `gate2c_enrollment_approval`: **6/6**
  - `gate2c_bootstrap_enrollment`: **9/9** (preserved)
  - `control_plane_api_security_events`: **8/8**
  - `etcd_persistence_and_watch`: **6/6**
  - `foundation_contracts`: **4/4**
  - `leader_election_multi_instance`: **1/1**
- `cargo deny check`: **PASS** (`advisories ok, bans ok, licenses ok, sources ok`)
- `rustora-agent` forbidden dependency count: **0**
- Live etcd version endpoint: `{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}`

### 3.2 Native Ubuntu 24.04.1 LTS (WSL2) — EXECUTED 2026-12-07

Full evidence: **`GATE_2C_4_LINUX_VERIFICATION_REPORT.md`**.

```bash
export PATH="/root/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS=2
export RUSTORA_TEST_ETCD_ENDPOINTS=http://127.0.0.1:2379
cd /root/rustora-linux-work   # synced from /mnt/d/RUSTORA
# etcd v3.5.17 listening on 127.0.0.1:2379 (official linux-amd64 binary; Docker engine unavailable)
cargo fmt --all -- --check                                                    # exit 0
cargo clippy --workspace --all-targets --locked -- -D warnings              # exit 0
cargo deny check                                                              # exit 0
cargo test --workspace --locked                                               # exit 0; 94 passed, 0 failed, 23 ignored
cargo test --locked -p rustora-security                                       # exit 0; 28 passed
cargo test --locked -p rustora-api                                            # exit 0; 13 passed
cargo test --locked -p rustora-integration-tests --test gate2c_enrollment_approval -- --include-ignored --test-threads=1  # 6/6
cargo test --locked -p rustora-integration-tests -- --include-ignored --test-threads=1  # 34/34
cargo test --locked -p rustora-node-agent -- --nocapture                      # exit 0; 18 passed
```

Live etcd: `{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}`.

---

## 4. Changed & Added Files

- `crates/rustora-security/src/enrollment.rs` — `IssuedPendingAudit`, decision request, poll view, state-machine asserts + unit test
- `crates/rustora-security/src/authz.rs` — `Action::Reject`
- `crates/rustora-security/src/lib.rs` — exports
- `crates/rustora-api/src/enrollment_store.rs` — admin approve/reject/recover/list/inspect/poll + unit tests
- `crates/rustora-api/src/enrollment_routes.rs` (**NEW**)
- `crates/rustora-api/src/rest.rs`, `lib.rs` — wiring
- `api/openapi/v1alpha1/platform.openapi.yaml` — approve/reject/recover-issuance + `EnrollmentDecisionRequest` + `ISSUED_PENDING_AUDIT`
- `tests/tests/gate2c_enrollment_approval.rs` (**NEW**)
- `tests/tests/control_plane_api_security_events.rs` — SSE `ensure_crypto_provider()` reliability fix
- `docs/phase-2/GATE_2C_4_REPORT.md`, `GATE_2C_4_SECURITY_REVIEW.md`, `GATE_2C_4_RELIABILITY_REVIEW.md`
- `docs/phase-2/GATE_2C_ACCEPTANCE_MATRIX.md`, `GATE_2C_IMPLEMENTATION_PLAN.md`

---

## 5. Known Scope Boundaries & Limitations

1. **Worker mTLS install / renewal / revocation** remain Gate 2C.5+ and were not started.
2. **Bootstrap token HTTP mint/submit routes** beyond approval/poll remain deferred to Gate 2C.5 where not required for 2C.4.
3. Docker Desktop Linux engine was unavailable on the Linux verification pass; real etcd was the official **v3.5.17** binary (same version as CI), not a mock.

---

## 6. Final Acceptance Recommendation

**Status: `GATE_2C.4_ACCEPTED_WITH_LIMITATIONS`.**

Windows and native Ubuntu 24.04.1 both verified Gate 2C.4 against real `etcd v3.5.17` with zero failed mandatory suites. Limitation: Docker engine unavailable on Linux host path; etcd provided via official release binary. **Gate 2C.5 is not authorized** until explicit operator acceptance of this evidence.
