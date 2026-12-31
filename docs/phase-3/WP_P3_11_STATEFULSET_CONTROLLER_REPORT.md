# WP-P3-11 — StatefulSet Identity Controller Report

- **Date:** 2026-12-22
- **Work package:** WP-P3-11
- **Verdict:** **`WP_P3_11_ACCEPTED_WITH_EVIDENCE`**
- **Phase 3:** not complete at this package boundary
- **Next WP:** WP-P3-12

---

## 1. Scope and authorization

WP-P3-11 implements the approved identity-only StatefulSet scope: stable ordinal names, ordered create/delete, scale, ownership, restart recovery, CAS, and finalizers.

Out of scope: PVC provisioning, CSI, DNS identity, storage fencing.

## 2. Implementation summary

`StatefulSetController` creates `name-0..n-1` in order, waits for the previous ordinal before creating the next, scales down from the highest ordinal, and deletes remaining ordinals from highest to lowest.

## 3. Tests

- `statefulset_creates_stable_ordinals_and_scales`
- `statefulset_scale_down_and_stable_identity_after_restart`
- `statefulset_two_managers_and_stale_resource_version`

Ordinals remained unique and stable across restart and competing managers.

## 4. Known limitations

- Identity is object-name identity only. No CSI, DNS, or storage fencing is claimed.

## 5. Final verdict

**`WP_P3_11_ACCEPTED_WITH_EVIDENCE`**
