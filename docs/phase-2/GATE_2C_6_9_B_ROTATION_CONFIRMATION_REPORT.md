# RUSTORA — Gate 2C.6.9-B Rotation Confirmation / ADR-027 Report

- **Date:** 2026-12-08
- **Verdict:** **`WP_2C_6_9_B_ACCEPTED`**
- **ADR-027 disposition:** **`ACCEPTED WITH CONDITIONS`**

---

## 1. Decision gate

Inspected ADR-026 OVERLAP-01/ROTATE-01, ADR-027 (was Proposed), WP 2C.6.3 implementation (CredentialManager, grace supersession, delivery), OpenAPI (no confirm route).

**Decision:** Timer-only grace end is the accepted architecture. Confirmation RPC is **not** required and was **not** implemented.

## 2. Why no RPC in this WP

- Worker activation is proven by journaled local promote + subsequent mTLS with the new leaf (CONFIRM-02).
- Requiring confirm before supersession harms offline workers and invents attack surface.
- Optional future confirm may only be **early revoke + mandatory timer fallback** via a new ADR (CONFIRM-03).

## 3. Implementation

**None** (by decision). No OpenAPI, worker, or control-plane confirmation protocol changes.

## 4. Limitation disposition

- **L-02:** **CLOSED WITH EVIDENCE** — ADR-027 formally Accepted with Conditions; no confirm RPC claimed.

## 5. Changed files (B)

- `docs/architecture/adrs/ADR-027-rotation-confirmation-timer-only.md`
- `docs/architecture/adrs/README.md`
- this report
