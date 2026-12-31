# WP-P3-01 — Append-only approval record

- **Date:** 2026-12-22
- **Actor:** User, explicit chat authorization for WP-P3-01
- **Scope:** Limited to WP-P3-01. This record does **not** approve unrelated Phase 3 decisions.

## Approvals recorded

| Item | Approval | Limitation |
| :--- | :--- | :--- |
| ADR-035 | Approved for WP-P3-01 | Does not approve ADR-031..034 or ADR-036..037 |
| OD-P3-10 | Approved for WP-P3-01 | Core generation / observedGeneration helpers only; API status subresource remains WP-P3-04 |
| OD-P3-11 | Approved for WP-P3-01 | Core owner/deletion/finalizer metadata only; HTTP/etcd deletion remains WP-P3-04 |
| WP-P3-01 | Authorized | WP-P3-02 and later remain unauthorized |

## Explicitly not approved by this record

OD-P3-01..09, OD-P3-12..20, ADR-031 as a whole, ADR-032, ADR-033, ADR-034, ADR-036, ADR-037, WP-P3-02..14.

## Historical note

Prior to this record, ADR-035 and OD-P3-10/11 were Proposed, and WP-P3-01 was unauthorized. That history is preserved in ADR amendment sections and earlier WP reports.
