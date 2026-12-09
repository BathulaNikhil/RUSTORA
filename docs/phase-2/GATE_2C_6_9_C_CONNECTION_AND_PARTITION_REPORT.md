# RUSTORA — Gate 2C.6.9-C Connection and Partition Report

- **Date:** 2026-12-08
- **Verdict:** **`WP_2C_6_9_C_ACCEPTED_WITH_LIMITATIONS`**

---

## 1. Design review (connection kill)

| Question | Finding |
| :--- | :--- |
| Does revoke terminate existing TCP/TLS sockets? | **No** — not implemented |
| New connections with revoked leaf? | Denied via mTLS + revocation lookup |
| Subsequent requests on keep-alive after revoke? | Denied when authn/revoke re-checked per request (Gate 2C.6 evidence) |
| Product decision this WP | **Do not** add connection-kill registry (needs separate ADR for multi-instance fan-out, DoS bounds, H2/gRPC abort) |

## 2. Fault-injection evidence (Ubuntu 24.04.1, etcd 3.5.17)

Suite: `tests/tests/gate2c6_wp9c_connection_partition.rs` — **2/2 PASS** (`--include-ignored`)

| ID | Fault | Expected | Actual | Repeats |
| :--- | :--- | :--- | :--- | ---: |
| t_part_01 | Revoke before new lookup | Revoked | PASS | 1 |
| t_part_02 | Multi-cache + stop one instance | Both see revoke; stopped uses point-get Revoked (never NotRevoked) | PASS | 1 |

Privileged netns/tc not used; partition simulated via cache stop / process-level disconnect.

## 3. Limitation disposition

- **L-03:** **OPEN (by design)** — no forced TCP/TLS teardown
- **L-04:** **CLOSED WITH EVIDENCE** for exercised scenarios above

## 4. Changed files (C)

- `tests/tests/gate2c6_wp9c_connection_partition.rs`
- this report
