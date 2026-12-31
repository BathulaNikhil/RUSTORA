# WP-P3-12 — ConfigMap API Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-12
- **Verdict:** **`WP_P3_12_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete at this package boundary
- **Next WP:** WP-P3-13

---

## 1. Scope and authorization

WP-P3-12 implements namespaced ConfigMap CRUD/watch and Workload `configMapKeyRef` validation. ConfigMaps are non-secret configuration.

Out of scope: live container mounts or environment injection (Gate 2F), Secret APIs.

## 2. Implementation summary

`crates/rustora-core/src/configmap.rs` validates keys, uniqueness, and a 1 MiB size cap. Typed routes persist through etcd with CAS. `ConfigMapRefController` writes `ConfigMapRefsResolved=False` when a same-namespace reference is missing. Cross-namespace references are rejected. ConfigMap create is audited through the REST authz/audit path.

## 3. Tests

- `configmap_crud_and_missing_reference_condition`
- `configmap_authz_cas_watch_and_same_namespace_refs`
- `configmap_create_is_audited`
- `configmap_concurrent_updates_have_one_winner`
- `etcd_outage_fails_closed_and_recovers`

Missing references produced a controlled condition. Concurrent updates produced one winner and one 409.

## 4. Known limitations

- Live mounts and env injection are not claimed.

## 5. Final verdict

**`WP_P3_12_ACCEPTED_WITH_EVIDENCE`**
