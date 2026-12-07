# ADR-027 — Gate 2C.6.3 Rotation Confirmation: Timer-Only Grace End

- **Status:** **Proposed** (Gate 2C.6 WP 2C.6.3 — closes `UD-2C6-04` for this gate)
- **Date:** 2026-12-07
- **Traces to:** `ADR-026` (`PROPOSAL-2C6-OVERLAP-01`, `PROPOSAL-2C6-ROTATE-01`, `UD-2C6-04`)
- **Companion:** `docs/phase-2/GATE_2C_6_CERTIFICATE_LIFECYCLE_ARCHITECTURE.md` §6

---

## 1. Context

ADR-026 left `UD-2C6-04` unresolved: whether post-renew rotation requires an authenticated “rotation confirmed” RPC, or whether grace end is timer-only.

WP 2C.6.3 must activate replacement credentials on the worker and irrevocably supersede the previous serial after the approved overlap. Inventing an unauthenticated or self-asserted confirmation RPC is forbidden.

`PROPOSAL-2C6-OVERLAP-01` and architecture §6.3 already specify:

> when `now >= previous_serial_valid_until_unix`, write create-only revocation for the previous serial and clear `previous_*`.

Worker activation is local (`PROPOSAL-2C6-ROTATE-01`); control-plane grace covers install races without requiring a confirm RPC.

---

## 2. Decision

| ID | Decision |
| :--- | :--- |
| **PROPOSAL-2C6-CONFIRM-01** | Gate 2C.6 uses **timer-only** grace completion. No rotation-confirmation RPC is required for supersession. |
| **PROPOSAL-2C6-CONFIRM-02** | Worker **local activation** is proven by durable rotation journal + atomic credential promotion + subsequent mTLS using the new leaf. Control plane does not accept a body-only “I activated” claim. |
| **PROPOSAL-2C6-CONFIRM-03** | An optional authenticated confirmation RPC (new cert + generation + serial binding) may be proposed in a **future** ADR; it is **out of Gate 2C.6.3**. |

---

## 3. Consequences

- WP 2C.6.3 implements grace supersession when server time reaches `previous_serial_valid_until_unix`.
- Workers must complete local promote within grace; failure to do so risks reconnect only via re-enrollment after both grace expiry (old revoked) and missing new install.
- No new OpenAPI confirmation route in Gate 2C.6.3.
- `UD-2C6-04` is closed for Gate 2C.6 by this ADR once accepted.

---

## 4. Alternatives rejected

1. **Require confirm RPC before grace revoke:** Rejected for this gate — protocol unbound by ADR-026; would block WP 2C.6.3.
2. **Trust unauthenticated confirm:** Rejected — security invariant.
3. **Immediate revoke on renew:** Already rejected by ADR-026.

---

## 5. Status

**Proposed for Principal Architect acceptance with WP 2C.6.3.** Implementation of timer-only supersession proceeds under ADR-026 `OVERLAP-01` without waiting when WP 2C.6.3 is authorized; this ADR records the explicit closure of `UD-2C6-04`.
