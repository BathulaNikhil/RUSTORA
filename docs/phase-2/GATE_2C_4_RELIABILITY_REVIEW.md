# RUSTORA — Gate 2C.4 Independent Reliability Review

- **Scope:** Enrollment approval concurrency, durability, disconnect/restart behavior, audit-sink recoverability, and regression preservation of Gates 2C.1–2C.3
- **Date:** 2026-12-07
- **Reviewer Role:** QA / Reliability Engineer (Independent Review)
- **Verdict:** **PASS ON WINDOWS + REAL `etcd v3.5.17` — Ubuntu re-run BLOCKED (host WSL non-responsive)**

---

## 1. Reliability Scenarios Verified

| Scenario | Expected Behavior | Evidence | Result |
| :--- | :--- | :--- | :---: |
| Concurrent approve by two admins | Exactly one winner; one serial registry entry | `real_etcd_concurrent_approval_has_exactly_one_winner` | **PASS (Windows)** |
| Duplicate approve after success | Conflict; no second cert | HTTP + unit | **PASS** |
| Approve after reject | Conflict | HTTP + unit | **PASS** |
| Approve after pending TTL expiry | FailedPrecondition | unit + real-etcd expiry | **PASS** |
| Control-plane restart after approve | Enrollment/`Issued` + serial durable; re-approve denied | `real_etcd_approval_expiry_and_restart_durability` | **PASS** |
| `etcd` TCP disconnect mid-approve | Fail closed; remains `Pending`; no serial | `real_etcd_disconnection_during_approval_fails_closed` | **PASS** |
| Unreachable etcd endpoint | Connect fails closed without panic | `etcd_unreachable_endpoint_fails_closed_without_panic` | **PASS** |
| Post-commit audit failure (auto-approve) | `IssuedPendingAudit`; recover without serial change | unit recoverability test | **PASS** |
| Poll after reject / invalid poll | Fail closed | HTTP suite | **PASS** |
| Gate 2C.3 regression | All bootstrap enrollment real-etcd tests green | `gate2c_bootstrap_enrollment` 9/9 | **PASS** |
| Phase-1 SSE watch under rustls-no-provider | No provider panic | `ensure_crypto_provider` fix; 8/8 | **PASS** |

---

## 2. Second-Pass Reliability Findings

| ID | Severity | Finding | Remediation | Status |
| :--- | :---: | :--- | :--- | :---: |
| **G2C4-REL-F1** | **HIGH** | Auto-approve audit outage lacked recoverable issuance state. | `IssuedPendingAudit` + recover API | **CLOSED** |
| **G2C4-REL-F2** | **HIGH** | Disconnect test originally only probed dead port (connect-time), not mid-session approval. | Killable TCP proxy mid-approval + assert still `Pending` | **CLOSED** |
| **G2C4-REL-F3** | **MEDIUM** | Large integration test functions tripped `clippy::too_many_lines`. | Split Gate 2C.4 HTTP/service tests | **CLOSED** |
| **G2C4-REL-F4** | **MEDIUM** | Host Docker Desktop engine / WSL became unresponsive during verification. | Fell back to official `etcd-v3.5.17-windows-amd64`; Ubuntu still blocked | **OPEN (environment)** |
| **G2C4-REL-F5** | **LOW** | SSE reqwest clients assumed a previously installed rustls crypto provider. | Explicit `ensure_crypto_provider()` | **CLOSED** |

---

## 3. Resource / Environment Notes

- Windows verification hit transient paging-file / C: free-space pressure after a large `target` tree and concurrent WSL sync; recovered via `cargo clean`, temp cleanup, and `CARGO_BUILD_JOBS=2`.
- Real etcd version confirmed: `etcdserver 3.5.17`.

---

## 4. Reliability Sign-Off

Reliability controls for Gate 2C.4 are verified on Windows with real `etcd v3.5.17`. **Do not treat Gate 2C.4 as fully closed until native Ubuntu 24.04.1 suite results are attached.**
