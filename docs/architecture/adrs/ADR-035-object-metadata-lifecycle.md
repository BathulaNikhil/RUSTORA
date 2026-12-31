# ADR-035 — Object Metadata Lifecycle

- **Status:** **Accepted** (user approval 2026-12-22). Originally accepted for WP-P3-01; Phase 3 architecture approval expands acceptance without rewriting that history. Historical Proposed drafts remain in §11.
- **Date:** 2026-12-22
- **Owner:** Principal Architect & Rust Backend Engineer
- **Traces to:** ADR-014, ADR-019, ADR-031, `03-TECHNICAL-SPECIFICATIONS.md` §4.3 & §6
- **Review Date:** Before WP-P3-01
- **WP-P3-01 authorization:** User authorized WP-P3-01 separately on 2026-12-22. This ADR acceptance does not authorize later WPs.

---

## 1. Context

`ObjectMeta` at `59ae98a` contains: `name`, `namespace`, `uid` (`Uuid`), `resourceVersion`, `generation`, `createdAt` (`jiff::Timestamp`), `labels`, `annotations`, `finalizers`. Serde uses camelCase. Optional/empty fields use `skip_serializing_if`. `finalizers` is stored and unused. REST delete removes the etcd key immediately. Generic PUT always increments `generation` (`rest.rs`). Create/update may persist caller `status`.

`Condition.observedGeneration` and `NodeWorkloadStatus.observedGeneration` already exist as `u64`. `NodeWorkloadSpec.deleted` is a separate boolean and must not become a second deletion source of truth.

Tech spec §4.3 and §6 require owner references, observed generation, and finalizer/deletion semantics. The repository does **not** currently define numeric bounds, owner-reference field layout, or finalizer grammar. Those rules below are **Proposed recommendations**, not repository facts.

WP-P3-01 preflight (`WP_P3_01_PREFLIGHT_BLOCKER_REPORT.md`) stopped because this ADR was Proposed and the contract was incomplete.

## 2. Problem

Controllers cannot own children, honor deletion, or distinguish spec changes from status writes. WP-P3-01 cannot be implemented without inventing field names, limits, and mutation rules unless this ADR states them.

## 3. Decision

WP-P3-00/00A recorded these rules as Proposed. On 2026-12-22 the user approved this ADR for WP-P3-01. The contract text below is unchanged from the WP-P3-00A Proposed refinement.

RUSTORA adopts a **native** metadata lifecycle. It does **not** claim Kubernetes metadata compatibility. Selected Kubernetes-like names (`ownerReferences`, `controller`, `blockOwnerDeletion`, `deletionTimestamp`) are used as native field names only.

### 3.1 New `ObjectMeta` fields

Additive `v1alpha1` fields. Existing field names are unchanged.

```text
ownerReferences: Vec<OwnerReference>     // default []; skip serialize if empty
deletionTimestamp: Option<Timestamp>     // default None; skip serialize if None
```

`ObjectMeta::new` initializes both to empty / `None`. `generation` remains `1`. `finalizers` remains `[]`.

### 3.2 OwnerReference representation

```text
OwnerReference {
  apiVersion: String,            // mandatory; "{group}/{version}"
  kind: String,                  // mandatory
  name: String,                  // mandatory
  uid: Uuid,                     // mandatory
  controller: bool,              // optional; default false
  blockOwnerDeletion: bool       // optional; default false
}
```

Serde: camelCase. Missing `controller` / `blockOwnerDeletion` deserialize as `false`.

**No `namespace` field.** Namespace is derived from the dependent object.

| Case | Proposed rule |
| :--- | :--- |
| Namespaced dependent | Owner must be namespaced in the **same** namespace. |
| Cluster-scoped dependent | Owner must be cluster-scoped. |
| Cross-namespace | Reject. |
| Namespaced dependent → cluster-scoped owner | **Excluded** in Phase 3. Kubernetes allows this; RUSTORA does not adopt it now. |
| Cluster-scoped dependent → namespaced owner | Reject. |

Rationale: Phase 3 catalog kinds used as controllers (`ReplicaSet`, `Deployment`, `Job`, `CronJob`, `DaemonSet`, `StatefulSet`) are Proposed as namespaced in ADR-032. Cluster `Node` ownership of namespaced children is not required for WP-P3-01. A later ADR may add cluster-to-namespaced ownership if Gate 2D / DaemonSet evidence requires it.

`controller=true` means this reference is the managing owner. `blockOwnerDeletion=true` means API/persistence must refuse owner hard-delete while this dependent still exists. Core stores and validates the flags. Enforcement is WP-P3-04 / controllers.

### 3.3 Owner-reference validation (Proposed)

Reuse existing helpers where they already exist.

| Field | Grammar / rule |
| :--- | :--- |
| `apiVersion` | Exactly one `/`. Group: non-empty DNS subdomain (`validate_dns_subdomain`). Version: non-empty lowercase alphanumeric, matching `ApiVersion::new`. Empty group rejected (do not map to Keyspace `core`). |
| `kind` | `^[A-Za-z][A-Za-z0-9]{0,62}$` (1..=63). Matches existing native kind tokens such as `ClusterProfile`. |
| `name` | `validate_dns_subdomain` (1..=253), same as `metadata.name`. |
| `uid` | Valid UUID. Nil UUID rejected. Serde rejects malformed UUID strings. |
| Empty list | Valid. |
| Duplicate | Reject if two entries share the same `uid`, **or** the same `(apiVersion, kind, name)`. |
| Controller owners | At most **one** `controller=true`. |
| Maximum count | **16**. |
| Invalid / empty identifiers | Reject with `RustoraError::invalid_argument` and field detail. No panics. |

**Identity changes.** For an existing `(apiVersion, kind, name)` reference, `uid` is immutable. Changing `uid` requires remove + add as separate authorized updates. Silent UID swap is rejected.

**Controller owner change.** Permitted only while `deletionTimestamp` is unset, the resulting list still has at most one controller, and the writer is authorized (WP-P3-04). After deletion begins, `ownerReferences` are immutable.

**Updates/removal.** Before deletion, authorized writers may add/remove non-controller references within the bounds above. WP-P3-01 validates a candidate list; it does not authorize the writer.

Numeric limits 16 / 1 are Proposed. Alternatives considered: 8 (tighter etcd objects) and 32 (more informational owners). 16 is enough for one controller plus several informational owners without unbounded growth.

### 3.4 Finalizer contract (Proposed)

Existing `finalizers: Vec<String>` is retained.

| Rule | Proposed value |
| :--- | :--- |
| Identifier format | DNS subdomain via `validate_dns_subdomain`. Example: `foreground.workloads.rustora.io`. |
| Maximum identifier length | 253. |
| Maximum count | **16**. |
| Empty string | Reject. |
| Duplicates | Reject exact, case-sensitive duplicates. |
| Ordering | No semantic order. Preserve stored order. Duplicate detection is set-based. |
| Legacy empty / existing lists | Readable. Validation of **writes** applies when WP-P3-01 validators run. Stored historical identifiers that fail the new grammar remain readable on deserialize; new writes that re-submit them are rejected unless a later migration ADR says otherwise. **Proposed deserialize policy:** deserialize succeeds for any `Vec<String>` so old objects remain readable; `validate_finalizers` is applied on create/update. |
| Add after deletion starts | **Forbidden**. |
| Remove after deletion starts | **Permitted** for authorized writers. |
| Last finalizer removed | Persistence CAS-deletes the key. Core does not delete. |
| Authorization | Not in core. WP-P3-04 RBAC. Tenants cannot strip another controller’s finalizer without permission. |

Adding a Rust field does **not** implement deletion lifecycle.

### 3.5 `deletionTimestamp` (Proposed)

| Item | Proposed rule |
| :--- | :--- |
| Type | `Option<jiff::Timestamp>`, same as `createdAt`. |
| Optional | `None` means not deleting. |
| Serialization | Same serde representation as existing `Timestamp` fields. |
| Timezone / precision | Whatever `jiff::Timestamp` already uses in this crate. Do not introduce a second timestamp type. |
| Malformed value | Deserialize error. |
| Legacy objects | Missing field → `None`. |
| Client set on create/update | **Rejected**. Clients cannot assign `deletionTimestamp`. |
| Who sets it | Control-plane delete path only (WP-P3-04). |
| Immutable once set | Yes. |
| Clearable | No. |
| Finalizers empty at delete | Hard delete; timestamp need not be stored. |
| Finalizers non-empty at delete | Set timestamp; object remains. |
| CAS | Setting timestamp and later hard delete require `resourceVersion` / etcd CAS. |
| Core WP-P3-01 | Represent, serialize, default, reject client-supplied values in core validators used by later APIs. Do **not** implement HTTP or etcd delete. |

### 3.6 Generation and `observedGeneration` (Proposed)

Distinguish four layers:

1. **Core data-model constraints.** `generation >= 1` on constructed objects. `next_generation(current, spec_changed)` returns `current+1` if spec changed, else `current`. Overflow (`u64::MAX`) is an error, not wrap or saturate. `validate_observed_generation(observed, generation)` accepts `0..=generation` and rejects `observed > generation`.
2. **API request validation.** Catalog create sets generation 1 and rejects client status. Spec-changing updates increment. Status / labels / annotations / owner / finalizer / resourceVersion-only updates do not increment. Combined spec+metadata update increments once. Combined spec+status on the main resource path is rejected for catalog kinds (status uses the status subresource).
3. **Persistence/CAS.** Every catalog mutation except create requires `ExpectedVersion`. Generation written is the value computed from stored vs new spec, not from client-supplied generation.
4. **Controller reconciliation.** Controllers set `status.observedGeneration` and `Condition.observedGeneration` to the generation they reconciled. Ready must not be reported from stale observed generation (P3-REC-06).

Rules:

- New objects begin at generation **1**.
- Generation increments **only** when spec changes.
- Status-only, labels-only, annotations-only, owner-only, finalizer-only, and resourceVersion-only changes do **not** increment generation.
- `observedGeneration = 0` is valid and means “not yet observed”.
- `observedGeneration` **may be less than** current generation (stale observation).
- `observedGeneration` **must not exceed** current generation.
- A core struct **cannot** enforce update-history generation rules by itself. WP-P3-01 provides helpers and validators only. WP-P3-04 enforces API/persistence behavior. Generic Phase 1 REST PUT is **out of scope** and may keep current increment-on-every-PUT behavior until catalog cutoff.

### 3.7 Mutation and concurrency matrix (Proposed)

| Operation | Actor | CAS | Generation | After deletion begins | WP |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Create | Authorized creator | MustNotExist | 1 | N/A | WP-P3-04 |
| Spec update | Authorized spec writer | Required | +1 if spec bytes/semantic spec changed | Spec frozen | WP-P3-04 |
| Status update | Controller or assigned node | Required | Unchanged | Status may still be written | WP-P3-04 |
| Labels/annotations | Authorized metadata writer | Required | Unchanged | Permitted | WP-P3-04 |
| Owner-reference update | Authorized owner writer / controller | Required | Unchanged | Frozen | WP-P3-01 validate; WP-P3-04 enforce |
| Finalizer add | Authorized writer | Required | Unchanged | Forbidden | WP-P3-04 |
| Finalizer remove | Authorized finalizer owner | Required | Unchanged | Permitted | WP-P3-04 |
| Set `deletionTimestamp` | Delete path only | Required | Unchanged | Only if currently unset | WP-P3-04 |
| Hard delete | Delete path after finalizers empty | Required | N/A | Only when timestamp set **and** finalizers empty, or finalizers empty at first delete | WP-P3-04 |
| ResourceVersion change | Store on successful write | N/A | Unchanged by RV itself | Follows successful mutation | Store / WP-P3-04 |

**Concurrent deletion and finalizer removal.** Resolve by CAS, not timing:

1. Delete request with CAS reads current object.
2. If finalizers empty: CAS hard-delete.
3. If finalizers non-empty: CAS write `deletionTimestamp` if unset; leave finalizers unchanged.
4. Finalizer removal is a separate CAS update.
5. If last finalizer removal observes `deletionTimestamp` set and remaining finalizers empty, that same CAS transaction hard-deletes.
6. Conflict → 409; client re-gets. No “last writer by clock” rule.

Core cannot implement this matrix. WP-P3-01 must not claim it.

### 3.8 Original WP-P3-00 Proposed rules retained

The WP-P3-00 Proposed decisions remain part of this ADR:

- Add `ownerReferences` and `deletionTimestamp`; honor `finalizers`.
- Delete sets `deletionTimestamp` and keeps the object if finalizers remain.
- Hard `StateStore::delete` only with CAS after finalizers are empty.
- Watch DELETE only after key removal.
- Catalog mutation table: create generation 1; spec/metadata update generation +1 iff spec changed; status and labels/annotations do not change generation.
- Status lives on the same etcd object with a distinct HTTP status subresource.
- `NodeWorkloadSpec.deleted` must not remain a second deletion SoT once `deletionTimestamp` exists.

## 4. Alternatives considered

1. Keep hard delete. Rejected: orphans and no GC.
2. Status etcd sub-key. Deferred.
3. Generation++ on every PUT. Rejected for catalog kinds.
4. Copy Kubernetes owner/finalizer semantics wholesale, including cross-scope ownership and foreground/orphan finalizers. Rejected: UD-01 OPEN; ADR-014 honesty. Native rules only.
5. Omit `blockOwnerDeletion`. Rejected as default: owner GC needs an explicit block flag.
6. Store namespace on each owner reference. Rejected: duplicates dependent namespace and invites cross-namespace spoofing.
7. Allow namespaced children to reference cluster-scoped owners now. Deferred: not required for WP-P3-01; can be a later ADR.
8. Treat missing new fields as validation failure. Rejected: breaks existing serialized objects.

## 5. Consequences

- WP-P3-01, after approval **and** separate authorization, can implement types and validators without inventing limits.
- WP-P3-04 owns HTTP, RBAC, CAS delete, and generation enforcement.
- Generic Phase 1 routes may keep old semantics until catalog cutoff.
- This ADR remaining Proposed means WP-P3-01 stays blocked.

## 6. Security considerations

- Cross-namespace and cross-scope owner references rejected.
- Owner UID spoofing rejected by immutability + later existence checks in WP-P3-04.
- At most one controller owner.
- Finalizer removal authorized in API WPs.
- Clients cannot set or clear `deletionTimestamp`.
- Status writers restricted in API WPs.
- Core validation is not authorization.

## 7. Reliability considerations

- CAS for metadata mutations and delete.
- Finalizers block hard delete once API exists.
- Last-finalizer delete is transactional with CAS.
- `observedGeneration` cannot exceed generation.
- Generation overflow fails closed.

## 8. Compatibility considerations

- Additive camelCase fields.
- Legacy JSON without new fields remains readable.
- Not a Kubernetes metadata claim.
- Discovery remains `unverified-foundation`.

## 9. Dependencies

ADR-014, ADR-019, ADR-031, ADR-032. WP-P3-01 for core types. WP-P3-04 for API/persistence. Controllers later.

## 10. Acceptance criteria

WP-P3-01 (core, after authorization): P3-C23..P3-C30 in `PHASE3_ACCEPTANCE_MATRIX.md`.

Later API/controller evidence, not claimed by WP-P3-01: P3-C03, P3-C05, P3-C13, P3-REC-06, P3-REC-07.

## 11. Supersession / amendment history

- WP-P3-00 (2026-12-22): first Proposed draft. Incomplete field/limit contract.
- WP-P3-00A (2026-12-22): Proposed contract refinement. Status remains **Proposed**. Not Accepted. WP-P3-01 remains unauthorized.
- WP-P3-01 (2026-12-22): User approved ADR-035 for WP-P3-01 and authorized WP-P3-01. Unrelated Phase 3 ADRs are not approved by this amendment. See `docs/phase-3/WP_P3_01_APPROVAL_RECORD.md`.
- WP-P3-01 implementation (2026-12-22): Core types and validators landed in `crates/rustora-core/src/resource.rs`. Evidence: `docs/phase-3/WP_P3_01_OBJECT_METADATA_LIFECYCLE_REPORT.md`. Contract text in §§3.1–3.8 is unchanged. HTTP/etcd deletion remains unimplemented.
- Phase 3 architecture approval (2026-12-22): user Accepted ADR-035 for Phase 3. WP-P3-01 limited acceptance remains historical. See `docs/phase-3/PHASE3_ARCHITECTURE_APPROVAL_RECORD.md`.

## 12. Explicit non-claims

This ADR does not by itself implement metadata fields, REST delete, etcd lifecycle, controllers, or Kubernetes compatibility. WP-P3-01 implements core types and validators only.
