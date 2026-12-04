# ADR-016 — Security Engineering and Unsafe Rust Policy

**Status:** Accepted (Foundation)  
**Date:** 2026-12-04  
**Review Date:** With Phase 0 Threat Model (`P0-B5`)  
**Owner:** Security Engineer & Principal Architect  
**Traces to:** ADR-002, `02-SYSTEM-ARCHITECTURE.md` §7, `03-TECHNICAL-SPECIFICATIONS.md` §8

---

## 1. Context and Problem

RUSTORA manages privileged multi-tenant infrastructure across cloud, bare metal, and edge nodes. Memory safety, supply-chain integrity, authentication/authorization correctness, and secret handling must be enforced structurally from repository initialization rather than retrofitted in Phase 8.

## 2. Considered Alternatives

1. **Ad-hoc security reviews during Phase 8 only:** Rejected. Violates `05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md` §3 (security is a continuous cross-phase workstream).
2. **Prohibit `unsafe` permanently without any escape hatch:** Rejected. Future Linux cgroup/namespace/kernel FFI in `rustora-adapters` or agent subsystems may legitimately require narrowly scoped `unsafe` blocks.
3. **Workspace-wide `forbid(unsafe_code)` default with formal exception process (Selected):** Enforce `unsafe_code = "forbid"` at the Cargo workspace level; any future crate requiring `unsafe` must pass Security Engineer + Principal Architect ADR review, isolate `unsafe` in a minimal audited module, document exact `// SAFETY:` invariants, and include Miri/fuzz/property tests where feasible.

## 3. Decision and Rationale

1. **Memory safety:** `[workspace.lints.rust] unsafe_code = "forbid"` is enabled across the entire workspace by default.
2. **Authorization:** All authorization contracts in `rustora-security` enforce **deny-by-default** evaluation. Missing policies or unknown principals always resolve to `Deny`.
3. **Secrets:** Zero hardcoded credentials, tokens, certificates, or private keys anywhere in source, configs, or tests (synthetic test fixtures must be clearly non-secret and never real keys). Sensitive fields use `Redacted<T>`.
4. **Auditability:** All security-sensitive control-plane mutations emit structured `AuditEvent` records (`rustora-security::audit`).
5. **Supply chain:**
   - Locked dependencies (`Cargo.lock` and `dashboard/package-lock.json` committed).
   - `deny.toml` enforces dependency advisory, ban, duplicate, and license checks via `cargo-deny`.
   - CI includes `cargo-audit`, secret scanning (`gitleaks`), and CycloneDX SBOM generation.
6. **AI safety boundary (ADR-012):** AI components are never granted unrestricted control-plane write authority and never bypass RBAC, admission, or audit pipelines.

## 4. Consequences

### Positive
- Eliminates memory-safety bug classes across control-plane and API crates by construction.
- Establishes automated supply-chain checks before external dependencies accumulate.

### Negative
- Low-level Linux host integrations in Phase 2+ will require deliberate review and safe wrapper crates before any `unsafe` is introduced.

## 5. Security and Operational Implications

- Directly mitigates supply-chain, credential-leak, and privilege-escalation risks across Trust Boundaries 1–8.
- Exact repository distribution license remains an open Phase 0 decision (`UD-10`); `deny.toml` initially enforces permissive/copyleft-safe open-source dependency allowlisting until legal sign-off.

## 6. Validation Evidence

- `[workspace.lints.rust] unsafe_code = "forbid"` enforced by `cargo build` and `cargo clippy`.
- `deny.toml`, `SECURITY.md`, and `.github/workflows/security.yml` configured.
- Unit tests verify deny-by-default authorizer semantics and `Redacted<T>` non-leakage.
