# ADR-036 — Secrets Before Encryption

- **Status:** **Accepted** (user approval 2026-12-22). Secret APIs remain deferred. WP-P3-13 is not authorized.
- **Date:** 2026-12-22
- **Owner:** Principal Architect & Security Engineer
- **Traces to:** ADR-007, ADR-016, ADR-020, ADR-029, ADR-031, P2-LIM-07
- **Review Date:** Before any Secret API work package

---

## 1. Context

The roadmap lists ConfigMaps and Secrets in Phase 3. Encryption/KMS is Phase 8 (P2-LIM-07). etcd currently stores orchestration objects without a RUSTORA secret-encryption layer. `ContainerSpec.env` is a plaintext map. No Secret kind exists in source.

## 2. Problem

Shipping a Secret API now would store secret values in etcd snapshots, CP memory, and any Get/List/Watch with sufficient RBAC, without the later encryption boundary.

## 3. Decision (Proposed)

1. **Defer** the Secret kind and Secret APIs from Phase 3 implementation until either:
   - Phase 8 encryption/KMS is designed and approved, or
   - the user explicitly RISK-ACCEPTs plaintext etcd Secrets with compensating controls.
2. ConfigMaps **are** proposed for Phase 3 as non-secret configuration (ADR-032). Mounting into containers waits Gate 2F.
3. Workload specs must not grow Secret value inlining. `secretKeyRef` remains unimplemented while Secrets are deferred.
4. WP-P3-13 stays unauthorized unless OD-P3-08 is explicitly changed by the user.

If a later risk acceptance occurs, minimum compensating controls are: typed Secret API, RBAC split for Get/List/Watch, redaction in logs/audit/metrics/errors/events, no generic CRUD, fail-closed durable audit on Secret Get when the PG URL is set, worker delivery only for assigned node workloads.

## 4. Alternatives considered

1. Ship Secrets now with redaction only. Not selected: etcd snapshot dump remains.
2. Block all of Phase 3 until encryption. Rejected: ConfigMaps and workload desired state do not require Secret objects.
3. Store Secrets in PostgreSQL. Rejected: workload/secret SoT must not leave etcd; PG is audit/management only.

## 5. Consequences

- Roadmap “Secrets” remains a Phase 3 product item that is **gated**, not implemented by default.
- Phase 3 exit does not require Secret APIs under this proposal.

## 6. Security considerations

Default deferral avoids premature plaintext secret distribution. Gate 2C.6 security behavior unchanged.

## 7. Reliability considerations

No Secret watch/recovery work until the kind exists.

## 8. Compatibility considerations

No Kubernetes Secret API claim.

## 9. Dependencies

ADR-031, Phase 8 encryption, user risk decision.

## 10. Acceptance criteria

1. No Secret routes or etcd Secret keys while this Proposed default stands.
2. WP-P3-13 remains unauthorized.
3. ConfigMap work does not store secret values.

## 11. Supersession / amendment history

None. First draft, WP-P3-00.

- Phase 3 architecture approval (2026-12-22): user Accepted ADR-036. Secret APIs remain deferred. WP-P3-13 remains unauthorized.
