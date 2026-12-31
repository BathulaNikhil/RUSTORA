# RUSTORA — Gate 2C.6 Final Acceptance Review

- **Date:** 2026-12-22
- **Authority:** Evidence review only. No new lifecycle features. No Phase 3.
- **Source:** `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` (`main`)
- **Recommended gate status:** **`GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`**
- **Do not auto-promote** to unconditional acceptance.

This review incorporates:

- WP 2C.6.8 historical close (`GATE_2C_6_FINAL_ACCEPTANCE_REPORT.md`)
- WP 2C.6.9 remediations (ADR-027 / ADR-029 / WP9A / WP9C)
- WP 2C.6.10 L-03 decision (`ADR-030` Option B)
- Windows MSVC workspace gates (`WINDOWS_MSVC_WORKSPACE_VALIDATION_REPORT.md`)
- Ubuntu 24.04.1 workspace gates (`UBUNTU_24_04_WORKSPACE_VALIDATION_REPORT.md`)

---

## 1. Executive recommendation

Gate 2C.6 certificate lifecycle remains **accepted with limitations**.

The previously open L-05 workspace gap is now closed by fresh full-workspace evidence on **both** required platforms:

| Platform | fmt | clippy WS all-targets all-features `-D warnings` | deny | `cargo test --workspace` |
| :--- | :---: | :---: | :---: | :--- |
| Windows MSVC 1.100.1 | PASS (0) | PASS (0) | PASS (0) | **PASS (0)** — 164 / 0 / 71 |
| Ubuntu 24.04.1 WSL 1.100.1 | PASS (0) | PASS (0) | PASS (0) | **PASS (0)** — 168 / 0 / 71 |

Unconditional acceptance is still **not** warranted. L-03 remains **RISK-ACCEPTED** (request-level revoke; idle TLS sockets are not forcibly killed). L-06, L-07, and deferred `UD-2C6-01` remain open by design.

**Explicit non-claims:** not production-ready certification; not Kubernetes conformance; not regulatory/WORM/SIEM audit certification; Phase 3 not started.

---

## 2. Scope of this review

### In scope

- Confirm Windows and Ubuntu four-gate workspace results on current source
- Reconcile L-01 through L-08 against current ADRs and reports
- Recommend whether Gate 2C.6 status can change

### Out of scope / not performed

- Re-running `--include-ignored` lifecycle suites in this pass
- TCP/TLS connection kill (ADR-030 Option A)
- Confirmation RPC / ADR-027 change
- Authz or revoke weakening
- Background renewal controller
- Worker self-revoke (`UD-2C6-01`)
- Phase 3

Ignored workspace tests were **not** counted as passed.

---

## 3. Architecture constraints preserved

| Constraint | Status |
| :--- | :--- |
| ADR-027 timer-only grace; no confirm RPC | Unchanged |
| ADR-028 next-request 401; no TCP kill claim | Unchanged |
| ADR-029 PostgreSQL durable audit (`PgAuditSink`) | Unchanged |
| ADR-030 Option B request-level revoke | Unchanged |
| etcd remains authoritative orchestration store | Unchanged |
| No Phase 3 start | Observed |

No ADR-027/029 edits were made for this validation.

---

## 4. L-05 workspace evidence (current)

### Windows (MSVC)

See `WINDOWS_MSVC_WORKSPACE_VALIDATION_REPORT.md` (2026-12-21).

- Toolchain: `1.100.1-x86_64-pc-windows-msvc`
- Linker: MSVC `link.exe` 14.52.37025
- `PROTOC` required for `etcd-client`
- Four gates exit 0
- Workspace: **164 passed, 0 failed, 71 ignored**

### Ubuntu 24.04.1

See `UBUNTU_24_04_WORKSPACE_VALIDATION_REPORT.md` (2026-12-22).

- Distro: Ubuntu 24.04.1 LTS on WSL2
- Toolchain: `1.100.1-x86_64-unknown-linux-gnu`
- Worktree: `/home/nikhil/rustora-linux-work` with matching `Cargo.lock` / `Cargo.toml` hashes
- Four gates exit 0
- Workspace: **168 passed, 0 failed, 71 ignored**

The Ubuntu +4 pass delta versus Windows is consistent with Unix/Linux-only unit tests.

### L-05 disposition

**CLOSED** for the defined full-workspace commands on Windows and Ubuntu 24.04.1.

This close covers non-ignored `cargo test --workspace` plus fmt / workspace clippy / deny. It does **not** convert ignored etcd/PostgreSQL tests into passes. Prior `--include-ignored` lifecycle evidence remains the authority for those suites.

---

## 5. Limitation register (current)

| ID | Topic | Disposition |
| :--- | :--- | :--- |
| **L-01** | Durable audit | **CLOSED WITH EVIDENCE** — ADR-029 + `PgAuditSink`; Ubuntu WP9A 3/3 historically |
| **L-02** | ADR-027 | **CLOSED WITH CONDITIONS** — Accepted with Conditions; no confirm RPC |
| **L-03** | Revoked-session TCP kill | **RISK-ACCEPTED** — ADR-030 Option B; next request 401; idle sockets not killed |
| **L-04** | Partition / cache failure | **CLOSED WITH EVIDENCE** — WP9C 2/2 Ubuntu historically |
| **L-05** | Full workspace validation | **CLOSED** — Windows MSVC and Ubuntu 24.04.1 four gates PASS on current source |
| **L-06** | Background renewal | **RETAINED** — no automatic renewal scheduler |
| **L-07** | Lost checkpoint / node reassignment | **RETAINED** — admin revoke required before name reassignment where applicable |
| **L-08** | Deferred decisions | **RETAINED** — `UD-2C6-01` worker self-revoke remains deferred. Durable-audit UD-2C6-05 was superseded by ADR-029 for the Phase 2 backend, without regulatory certification |

---

## 6. Remaining risks

1. Idle TLS sockets can remain open after revoke; capability is denied on the next protected request (L-03 / ADR-030).
2. In-flight request may complete (ADR-028).
3. Future long-lived worker streams remain gated by CONN-08; Option A/C would need a new decision.
4. Hosts without `RUSTORA_AUDIT_DATABASE_URL` still warn and run tracing-only audit.
5. Operators must drive renew/rotate; there is no background renewal controller (L-06).
6. Worker self-revoke policy is undecided (`UD-2C6-01`).
7. This Ubuntu pass did not re-run live etcd/PostgreSQL `--include-ignored` suites.

None of these overturn the verified Gate 2C.6 security invariants already accepted with limitations.

---

## 7. Findings from the Ubuntu validation pass

| ID | Severity | Finding |
| :--- | :--- | :--- |
| F-U1 | Info (env) | WSL was hung at the start of this pass and later recovered enough to run Ubuntu 24.04.1 |
| F-U2 | Info (env) | Ubuntu user toolchain 1.100.1 was partially installed and had to be reinstalled before gates |
| F-U3 | Info | `cargo deny check` warnings only; exit 0 |

No Critical or High product defect was opened by the Ubuntu four-gate run. Workspace tests recorded **0 failed**.

---

## 8. Gate decision

**Retain `GATE_2C_6_ACCEPTED_WITH_LIMITATIONS`.**

L-05 is closed. L-03 remains risk-accepted. Unconditional Gate 2C.6 acceptance is not recommended. Phase 3 is not authorized by this review.

```
GATE_2C_6_ACCEPTED_WITH_LIMITATIONS
L-05_CLOSED
L-03_RISK_ACCEPTED
```
