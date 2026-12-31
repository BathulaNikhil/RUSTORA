# ADR-037 — Worker Stream Policy (CONN-08)

- **Status:** **Accepted** (user approval 2026-12-22). Long-lived worker streams remain unimplemented. Gate 2C.6 is unchanged.
- **Date:** 2026-12-22
- **Owner:** Principal Architect & Security Engineer
- **Traces to:** ADR-025, ADR-028, ADR-030 CONN-08, ADR-031
- **Review Date:** Before any long-lived worker watch implementation

---

## 1. Context

ADR-030 Option B is Accepted with Conditions. CONN-02 requires every protected worker HTTP request to re-authenticate, including revoke lookup. CONN-08 requires an ADR amendment before long-lived streams (HTTP/2 / gRPC worker / SSE watch). Current worker watch is a 501 stub. Global HTTP timeout is 30s, which is a poor substitute for a stream security policy.

## 2. Problem

Request-level revoke is insufficient for an open stream that continues after revoke without a new request. Shipping worker SSE without a bound would weaken Gate 2C.6.

## 3. Decision (Proposed)

This ADR is the Proposed CONN-08 amendment. It does **not** change ADR-030 historical Option B text.

1. Phase 3 and Gate 2D must **not** ship `GET /api/v1alpha1/nodes/{name}/workloads/watch` as a long-lived SSE/HTTP2/gRPC stream until this ADR is approved **and** the implementation meets the bound below.
2. Until then, authorized watch remains **501**. After Gate 2D, assignment delivery may use authenticated **list polling** with a documented bounded interval.
3. If a long-lived worker stream is later implemented, it MUST either:
   - re-validate `RevocationLookup::status` on a hard bound of **≤ 5 seconds**, fail closed on lookup unavailability, and end the stream with 401 on Revoked; or
   - actively cancel the stream when revoke is observed.
4. Idle TLS sockets remain RISK-ACCEPTED under ADR-030. This ADR does not claim TCP kill.
5. External gRPC mTLS is out of scope (OD-P3-12). Workers stay HTTPS+mTLS.

## 4. Alternatives considered

1. Ship SSE with request-level auth only at stream start. Rejected: violates CONN-08.
2. Immediate TCP kill on revoke. Rejected for this amendment: ADR-030 Option A remains unimplemented; not reopened here.
3. Keep watch 501 forever. Rejected as a permanent product state; polling is the interim after Gate 2D.

## 5. Consequences

- Gate 2D may list assignments without SSE.
- ADR-022’s planned SSE watch remains deferred until this policy is approved and implemented.

## 6. Security considerations

Revoke fail-closed; identity from peer cert; no TCP-kill claim; no weakening of CONN-02.

## 7. Reliability considerations

Stream end on revoke or lookup failure. Compaction still requires relist. Polling interval is an availability/latency tradeoff, not a security bypass.

## 8. Compatibility considerations

OpenAPI must not advertise a live watch 200 while the route is 501 or polling-only.

## 9. Dependencies

ADR-030, ADR-025, Gate 2D, ADR-031.

## 10. Acceptance criteria

1. No long-lived worker watch in Phase 3 WPs unless this ADR is approved and tests prove the 5s bound or cancel-on-revoke.
2. Revoked worker’s next poll or stream check → 401.
3. No test claims TCP teardown.

## 11. Supersession / amendment history

Proposed amendment to ADR-030 CONN-08. ADR-030 Accepted Option B text is not rewritten; an append-only review is attached to ADR-030.

- Phase 3 architecture approval (2026-12-22): user Accepted ADR-037. Long-lived worker streams remain unimplemented.
