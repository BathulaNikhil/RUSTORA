# Gate 2D Acceptance Matrix

- **Date:** 2026-12-23
- **Branch:** `main`
- **HEAD:** `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b`
- **Evidence:** `GATE_2D_TEST_EVIDENCE.md`

| ID | Requirement | Status | Evidence |
| :--- | :--- | :---: | :--- |
| G2D-01 | Architecture decision lock resolves PRE-01 through PRE-09 | PASS | `GATE_2D_ARCHITECTURE_DECISION_LOCK.md` |
| G2D-02 | Authoritative Node domain model implemented | PASS | `crates/rustora-core/src/node.rs` |
| G2D-03 | Node persistence envelope implemented | PASS | `node_store.rs`; etcd key `/rustora/v1/nodes.rustora.io/nodes/cluster/{name}` |
| G2D-04 | Node identity bound to mTLS certificate | PASS | Register/heartbeat bind path name and session UID |
| G2D-05 | Enrollment and registration authorization enforced | PASS | Issued mTLS + self-scope; 401/403 tests |
| G2D-06 | Registration lifecycle implemented | PASS | First register 201; reconnect 200 |
| G2D-07 | Duplicate identity conflicts handled | PASS | Same name + different UID returns 409 |
| G2D-08 | Revocation and re-enrollment handled | PASS | Admin HTTP revoke writes `Revoked`; later Issued enrollment required |
| G2D-09 | Heartbeat HTTPS handler implemented | PASS | `POST .../heartbeat` returns 200 |
| G2D-10 | Heartbeat identity cannot be changed by worker | PASS | Heartbeat body UID mismatch returns 403 |
| G2D-11 | Server controls authoritative heartbeat timestamp | PASS | Stored `lastHeartbeatTime` age `<= 30s` after heartbeat |
| G2D-12 | Mutation boundary enforced | PASS | Workers cannot set phase, identity, or timestamps |
| G2D-13 | NodeHealthController implemented | PASS | Leader-elected fenced controller wired in control plane |
| G2D-14 | Ready semantics remain compatible with approved contract | PASS | Gate 2D never writes `Ready`/`NotReady` |
| G2D-15 | Stale heartbeat transition implemented | PASS | Stale or missing timestamp becomes `Unknown` |
| G2D-16 | Heartbeat recovery transition implemented | PASS | Valid heartbeat restores `Pending` |
| G2D-17 | Restart and watch/relist behavior validated | PASS | Restart preserve + compaction relist tests |
| G2D-18 | CAS and fencing behavior implemented | PASS | Bounded CAS; controller fence and `FailedPrecondition` requeue |
| G2D-19 | Concurrent updates tested | PASS | Race suite on real etcd |
| G2D-20 | Typed operator Node list API mounted | PASS | `GET /api/v1alpha1/nodes` with `limit`/`continueToken` |
| G2D-21 | Typed operator Node get API mounted | PASS | `GET /api/v1alpha1/nodes/{name}` |
| G2D-22 | OpenAPI success and error contracts updated | PASS | Body UID 403 and stored UID 409 documented separately |
| G2D-23 | Worker mTLS registration client implemented | PASS | `rustora-node-agent` `client.rs` |
| G2D-24 | Worker heartbeat/reconnect loop implemented | PASS | Live liveness loop persisted a heartbeat and stopped on shutdown |
| G2D-25 | Worker cannot access etcd directly | PASS | Agent crate has no etcd/state dependency |
| G2D-26 | Security/adversarial tests pass | PASS | Gate 2D security cases + Gate 2C.5/2C.6 regression |
| G2D-27 | Real etcd integration evidence exists | PASS | Live etcd suites on Windows and Ubuntu |
| G2D-28 | Gate 2C.5/2C.6 behavior preserved | PASS | Windows 36+39, Ubuntu 36+40 |
| G2D-29 | Phase 3 regression tests pass | PASS | Phase 3 suites 50/50 on both platforms |
| G2D-30 | Windows validation passes | PASS | fmt/clippy/deny/include-ignored 371 passed, 1 persist skipped |
| G2D-31 | Ubuntu validation passes | PASS | fmt/clippy/deny/include-ignored 376 passed |
| G2D-32 | No Gate 2E–2H implementation included | PASS | Workload routes remain 501; no CRI/telemetry/reliability work |
| G2D-33 | Independent acceptance review completed | PASS | Independent reviewer re-ran Windows Gate 2D 10/10 and inspected source |

Limitations that do not fail a criterion are listed in `GATE_2D_RISK_AND_LIMITATIONS.md`.
