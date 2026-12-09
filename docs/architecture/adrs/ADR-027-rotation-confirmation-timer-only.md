# ADR-027 — Gate 2C.6.3 Rotation Confirmation: Timer-Only Grace End

- **Status:** **Accepted with Conditions** (WP 2C.6.9-B — closes `UD-2C6-04` / Gate 2C.6 L-02)
- **Date:** 2026-12-07 (Proposed); **Accepted:** 2026-12-08
- **Traces to:** `ADR-026` (`PROPOSAL-2C6-OVERLAP-01`, `PROPOSAL-2C6-ROTATE-01`, `UD-2C6-04`)
- **Companion:** `docs/phase-2/GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md` §6; `docs/phase-2/GATE_2C_6_9_B_ROTATION_CONFIRMATION_REPORT.md`

---

## 1. Context

ADR-026 left `UD-2C6-04` unresolved: whether post-renew rotation requires an authenticated “rotation confirmed” RPC, or whether grace end is timer-only.

WP 2C.6.3 activated replacement credentials on the worker and irrevocably superseded the previous serial after the approved overlap. Inventing an unauthenticated or self-asserted confirmation RPC is forbidden.

`PROPOSAL-2C6-OVERLAP-01` and architecture §6.3 already specify:

> when `now >= previous_serial_valid_until_unix`, write create-only revocation for the previous serial and clear `previous_*`.

Worker activation is local (`PROPOSAL-2C6-ROTATE-01`); control-plane grace covers install races without requiring a confirm RPC. WP 2C.6.3–2C.6.8 shipped and evidenced this timer-only behavior; this ADR formally accepts that decision.

---

## 2. Decision

| ID | Decision |
| :--- | :--- |
| **CONFIRM-01** | Gate 2C.6 uses **timer-only** grace completion. No rotation-confirmation RPC is required for supersession. |
| **CONFIRM-02** | Worker **local activation** is proven by durable rotation journal + atomic credential promotion + subsequent mTLS using the new leaf. Control plane does not accept a body-only “I activated” claim. |
| **CONFIRM-03** | An optional authenticated confirmation RPC (new cert + generation + serial binding) may be proposed in a **future** ADR as **optional early revoke with mandatory timer fallback**; it remains out of Gate 2C.6 and WP 2C.6.9-B. |

---

## 3. Acceptance conditions (WP 2C.6.9-B)

1. No confirmation RPC in current OpenAPI or code paths.
2. Timer-only remains the authoritative supersession policy.
3. Authn eligibility already denies previous serial at grace end; create-only revoke on renew/delivery touch remains acceptable (no background sweeper required by this ADR).
4. Future confirm RPC requires a new ADR and must not block timer supersession or restore superseded certificates.

---

## 4. Consequences

- WP 2C.6.3 grace supersession when server time reaches `previous_serial_valid_until_unix` is normative.
- Workers must complete local promote within grace; failure risks reconnect only via re-enrollment after grace expiry (old revoked) and missing new install.
- No new OpenAPI confirmation route in Gate 2C.6 / WP 2C.6.9-B.
- `UD-2C6-04` is closed for Gate 2C.6 by this Accepted ADR.

---

## 5. Alternatives rejected

1. **Require confirm RPC before grace revoke:** Rejected — would invent unbound protocol; hurts offline workers.
2. **Trust unauthenticated confirm:** Rejected — security invariant (ADR-025).
3. **Immediate revoke on renew:** Already rejected by ADR-026.

---

## 6. Status

**Accepted with Conditions** by Principal Architect decision review in WP 2C.6.9-B.
