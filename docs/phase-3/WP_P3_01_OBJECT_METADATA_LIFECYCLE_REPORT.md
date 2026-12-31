# WP-P3-01 — Object Metadata Lifecycle Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-01 only
- **Verdict:** **`WP_P3_01_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete
- **Next WP:** WP-P3-02 remains unauthorized

---

## 1. Approval and ADR verification

The user explicitly approved, for WP-P3-01 only:

- ADR-035 — Object Metadata Lifecycle
- OD-P3-10 — Status subresource and generation semantics
- OD-P3-11 — Owner references, deletion timestamp, and finalizer metadata
- WP-P3-01 — Object Metadata Lifecycle Implementation

Recorded in `docs/phase-3/WP_P3_01_APPROVAL_RECORD.md`.

| Item | Status after WP-P3-01 |
| :--- | :--- |
| ADR-035 | **Accepted for WP-P3-01** |
| ADR-031 | **Proposed**. Unrelated Proposed decisions were not approved. |
| OD-P3-10 | **APPROVED FOR WP-P3-01**. Core helpers only. |
| OD-P3-11 | **APPROVED FOR WP-P3-01**. Core metadata only. |
| ADR-032..034, ADR-036..037 | Remain **Proposed** |
| OD-P3-01..09, OD-P3-12..20 | Remain **Proposed** |
| WP-P3-02..14 | Remain **unauthorized** |

Preflight read the revised ADR-035 contract and confirmed precise field, validation, and serialization rules. The approved representation matches:

- `OwnerReference { apiVersion, kind, name, uid, controller=false, blockOwnerDeletion=false }`
- camelCase serde
- no namespace field on the owner reference
- same-scope ownership
- max 16 owner references and max 16 finalizers
- at most one controller owner
- `deletionTimestamp: Option<jiff::Timestamp>`
- generation starts at 1; `observedGeneration` valid in `0..=generation`

No replacement contract was invented. Historical ADR decision text was not rewritten. ADR-031 §12 remains the historical Proposed taxonomy; current limited approval is append-only §13.

---

## 2. Starting branch and HEAD

| Item | Value |
| :--- | :--- |
| Branch | `main` |
| HEAD | `59ae98a1430dc8e850cd3aa9822f3ca5214a0c9b` |
| Subject | Phase 2 Gate 2C.6: certificate lifecycle, durable audit, L-03/L-05 dispositions |

---

## 3. Initial working-tree status

The working tree was already dirty before WP-P3-01. Pre-existing modifications and untracked files were preserved.

Modified before WP-P3-01:

- `.gitignore`
- `docs/architecture/05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md`
- `docs/architecture/adrs/ADR-013-rust-workspace-and-crate-boundaries.md`
- `docs/architecture/adrs/ADR-014-api-and-protocol-contract-conventions.md`
- `docs/architecture/adrs/ADR-021-event-engine-delivery-semantics.md`
- `docs/architecture/adrs/ADR-022-phase2-worker-agent-architecture-and-boundaries.md`
- `docs/architecture/adrs/ADR-025-gate-2c5-worker-mtls-authn-authz-decision-lock.md`
- `docs/architecture/adrs/ADR-030-revoked-session-connection-termination.md`
- `docs/architecture/adrs/README.md`
- `docs/phase-2/GATE_2C_6_TEST_ACCEPTANCE_MATRIX.md`
- `docs/phase-2/PHASE2_KNOWN_LIMITATIONS.md`

Untracked before WP-P3-01:

- `docs/architecture/adrs/ADR-031` … `ADR-037`
- `docs/phase-2/GATE_2C_6_FINAL_ACCEPTANCE_REVIEW.md`
- `docs/phase-2/UBUNTU_24_04_WORKSPACE_VALIDATION_REPORT.md`
- `docs/phase-2/WINDOWS_MSVC_WORKSPACE_VALIDATION_REPORT.md`
- `docs/phase-3/`

`crates/rustora-core/src/resource.rs` was unmodified at WP-P3-01 start.

---

## 4. Exact files changed

Source, WP-P3-01 only:

- `crates/rustora-core/src/resource.rs` (types, helpers, and unit tests in the same module)

Documentation created or updated for approval, status, and this report:

- `docs/phase-3/WP_P3_01_APPROVAL_RECORD.md`
- `docs/phase-3/WP_P3_01_OBJECT_METADATA_LIFECYCLE_REPORT.md`
- `docs/architecture/adrs/ADR-035-object-metadata-lifecycle.md` (status/append-only implementation note)
- `docs/architecture/adrs/ADR-031-phase-3-decision-lock.md` (append-only limited approval; remains Proposed)
- `docs/architecture/adrs/README.md` (ADR-035 registry status)
- `docs/phase-3/PHASE3_OPEN_ARCHITECTURE_DECISIONS.md`
- `docs/phase-3/PHASE3_WORK_PACKAGE_PLAN.md`
- `docs/phase-3/PHASE3_ACCEPTANCE_MATRIX.md`
- `docs/phase-3/PHASE3_IMPLEMENTATION_STATUS.md`
- `docs/phase-3/PHASE3_DEPENDENCY_REGISTER.md`
- `docs/phase-3/PHASE3_RISK_REGISTER.md`

No other crate, API route, Cargo file, frontend file, schema, worker route, or Gate 2C.6 source was modified.

`crates/rustora-core/src/lib.rs` was left unchanged by WP-P3-01 scope. New types remain reachable as `rustora_core::resource::*` because `resource` is a public module.

---

## 5. Implementation summary

WP-P3-01 adds native core metadata lifecycle types and validators. It does not implement HTTP deletion, etcd mutation, garbage collection, controllers, or REST status subresources.

Implemented:

- `OwnerReference`
- `MetadataScope`
- `ObjectMeta.owner_references`
- `ObjectMeta.deletion_timestamp`
- write-path validators and generation helpers
- unit tests in `resource.rs`

`ObjectMeta::new` defaults:

- `owner_references = []`
- `deletion_timestamp = None`
- `finalizers = []`
- `generation = 1`

Serde remains camelCase. Empty `ownerReferences` and absent `deletionTimestamp` are omitted on serialize. Missing new fields deserialize as `[]` / `None`.

---

## 6. OwnerReference contract

Representation, as approved:

| Field | Rule |
| :--- | :--- |
| `apiVersion` | `{group}/{version}`; non-empty DNS-subdomain group; lowercase alphanumeric version |
| `kind` | `^[A-Za-z][A-Za-z0-9]{0,62}$` |
| `name` | DNS subdomain, 1..=253 |
| `uid` | UUID; nil rejected; malformed UUID rejected by serde |
| `controller` | default `false` |
| `blockOwnerDeletion` | default `false`; stored only |

List rules:

- empty list valid
- maximum 16
- duplicate `uid` rejected
- duplicate `(apiVersion, kind, name)` rejected
- at most one `controller=true`
- UID immutable for an existing identity
- after deletion starts, owner references are immutable

Scope helpers take explicit dependent/owner scope and namespace because `OwnerReference` has no namespace field and ADR-032 remains Proposed:

- namespaced dependent requires namespaced owner in the same namespace
- cluster dependent requires cluster owner
- cross-namespace and cross-scope rejected

`blockOwnerDeletion` has data-model and default/serde behavior only. Deletion authorization and garbage collection are not implemented.

Core validation is not API actor authorization.

---

## 7. Finalizer contract

Write-path `validate_finalizers`:

- empty string rejected
- identifier must be a DNS subdomain
- maximum identifier length 253
- maximum count 16
- exact duplicates rejected

Deserialize remains lenient so legacy objects with existing finalizers stay readable. `ObjectMeta::validate_write` then rejects legacy-invalid write submissions.

After deletion starts, `validate_finalizer_update` permits removal, including removal of a legacy-invalid finalizer, and forbids adding a new finalizer.

This is metadata validation. HTTP deletion, RBAC, persistence/CAS, and garbage collection are not implemented.

---

## 8. deletionTimestamp contract

- Type: `Option<jiff::Timestamp>`, same family as `createdAt`
- Absent / `None`: not deleting
- Valid timestamp round-trips through JSON
- Legacy JSON without the field deserializes as `None`
- Malformed timestamp is a deserialize error
- `reject_client_deletion_timestamp` rejects client-supplied values
- `validate_deletion_timestamp_transition` keeps a stored timestamp immutable and uncleared

HTTP delete and etcd mutation are not implemented.

---

## 9. Generation and observedGeneration

Core helpers only:

- constructed objects begin at generation 1
- `next_generation(current, spec_changed)` returns `current + 1` only when `spec_changed` is true
- status-only, labels/annotations-only, and resourceVersion-only updates are represented as `spec_changed = false`
- overflow at `u64::MAX` is an error
- `validate_observed_generation` accepts `0..=generation` and rejects `observed > generation`

A core helper cannot inspect historical object bytes. Persistence-level generation rules are not claimed. Generic REST PUT was not changed. REST status subresources were not added.

---

## 10. Legacy compatibility evidence

Fixture JSON omitting `ownerReferences` and `deletionTimestamp` deserializes. Legacy `finalizers: ["LEGACY_INVALID"]` remains readable. `validate_write` then rejects that stored invalid finalizer on the write path. Existing field names and camelCase structure were preserved.

---

## 11. Unit-test coverage

Tests live in `crates/rustora-core/src/resource.rs`.

Owner references: valid lists; empty identifiers; invalid apiVersion/kind/name/UID; duplicates; max 16; 17 rejected; multiple controllers; scope/namespace combinations; UID immutability; camelCase and default flags.

Finalizers: valid; empty; invalid; duplicate; max count; excessive count; max length 253; 254 rejected; legacy readability; legacy-invalid removal after deletion.

`deletionTimestamp`: none; valid; round-trip; missing legacy field; malformed rejection; client-write and immutability helpers.

Generation: initial 1; spec changed; spec unchanged; status-only; labels/annotations-only; resourceVersion-only; observed 0; equal; lower; greater; overflow.

Regressions: existing DNS tests; ObjectEnvelope round-trip; ObjectMeta construction; NodeWorkload tests in `node.rs` remained green in workspace runs.

These are unit and workspace tests. They are not persistence or etcd lifecycle proof.

---

## 12. Windows MSVC validation

Host: Windows 11, `x86_64-pc-windows-msvc`, rustc 1.100.1. `PROTOC` pointed at the vendored `protoc.exe`.

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | **0** | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **0** | PASS |
| `cargo deny check` | **0** | PASS — `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo test --workspace` | **0** | PASS |

Test accounting from 41 `test result:` lines:

| Metric | Count |
| :--- | ---: |
| Passed | **176** |
| Failed | **0** |
| Ignored | **71** |

Ignored tests were not executed and are not counted as passed.

Log: `D:\RUSTORA\.tmp\wp-p3-01-win-workspace-test.log`.

Baseline before WP-P3-01 was 164 passed / 0 failed / 71 ignored. The +12 passes are the new `resource.rs` unit tests.

---

## 13. Ubuntu 24.04.1 validation

Environment: WSL2 distro `Ubuntu`, `PRETTY_NAME="Ubuntu 24.04.1 LTS"`. Cargo worktree `/home/nikhil/rustora-linux-work`. `CARGO_TARGET_DIR=/home/nikhil/rustora-linux-target`. Sources hash-matched Windows: 83/83 `*.rs` files, `resource.rs` SHA-256 `3276b628b9de8f5487d7ebafbc03e8cb4778edc7341593288dc9dc58885887ef`.

The first Ubuntu invocation used a non-login shell without `~/.cargo/bin` on `PATH` and exited 127 for all four commands. That was an environment invocation error. The gates were re-run with cargo on `PATH`.

| Command | Exit | Result |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | **0** | PASS |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **0** | PASS |
| `cargo deny check` | **0** | PASS — `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo test --workspace` | **0** | PASS |

Test accounting from 41 `test result:` lines:

| Metric | Count |
| :--- | ---: |
| Passed | **180** |
| Failed | **0** |
| Ignored | **71** |

Ignored tests were not executed and are not counted as passed.

Logs:

- `D:\RUSTORA\.tmp\wp-p3-01-ubuntu-fmt.log`
- `D:\RUSTORA\.tmp\wp-p3-01-ubuntu-clippy.log`
- `D:\RUSTORA\.tmp\wp-p3-01-ubuntu-deny.log`
- `D:\RUSTORA\.tmp\wp-p3-01-ubuntu-workspace-test.log`

Baseline Ubuntu before WP-P3-01 was 168 passed / 0 failed / 71 ignored. The +12 passes match the new core unit tests. Ubuntu still records four additional Linux-only tests versus Windows.

---

## 14. Known limitations

- Core cannot determine historical spec/status/metadata changes from an isolated object.
- Catalog API generation enforcement, status subresource, RBAC, and CAS remain WP-P3-04.
- HTTP deletion and etcd lifecycle are unimplemented. REST delete still removes the key immediately.
- `blockOwnerDeletion` is stored; owner-deletion blocking and garbage collection are not implemented.
- Owner existence is not checked.
- Generic Phase 1 REST PUT still increments generation on write.
- ADR-032 catalog scope remains Proposed; scope checks require caller-supplied scope/namespace.
- `lib.rs` crate-root re-exports were not changed.
- 71 ignored infrastructure tests were not run.
- ADR-031 and unrelated Phase 3 decisions remain Proposed.

---

## 15. Explicit non-claims

- Phase 3 is not complete.
- WP-P3-02 was not started.
- No typed REST APIs were added.
- No controllers were added.
- Worker routes were not changed.
- HTTP deletion and etcd lifecycle were not implemented.
- Finalizer validation is not deletion lifecycle.
- Unit tests are not real etcd or API lifecycle evidence.
- No Kubernetes API or compatibility claim is made.
- Gate 2C.6 behavior was not modified.
- Ignored tests did not pass.

---

## 16. Rollback instructions

1. Restore `crates/rustora-core/src/resource.rs` to HEAD `59ae98a`.
2. Revert WP-P3-01 documentation updates listed in §4, while preserving pre-existing dirty files from §3.
3. Leave ADR-031 Proposed. If ADR-035 acceptance must be withdrawn, append a new status note; do not rewrite historical Proposed sections.
4. Re-run the four workspace gates after rollback.

---

## 17. Final verdict

**`WP_P3_01_ACCEPTED_WITH_EVIDENCE`**

The approved ADR-035 contract was implemented in `resource.rs`. Required unit cases passed. Windows MSVC and Ubuntu 24.04.1 four workspace gates passed with 0 failed tests. Remaining items in §14 are later work-package limitations, not unfinished WP-P3-01 core scope.

STOP. WP-P3-02 was not started.
