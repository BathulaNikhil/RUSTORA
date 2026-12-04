# RUSTORA Security Policy

Security is a continuous, cross-cutting engineering requirement across every phase of RUSTORA (`docs/architecture/03-TECHNICAL-SPECIFICATIONS.md` §8, `ADR-016`).

## Core Security Mandates

1. **Trust Boundaries:** Every boundary defined in `docs/architecture/02-SYSTEM-ARCHITECTURE.md` §7 requires authenticated identity, deny-by-default authorization, encryption in transit, input validation, resource bounds, and auditability.
2. **Memory Safety:** `#![forbid(unsafe_code)]` is enforced across the Rust workspace. Any future `unsafe` usage requires a formal ADR approved by both the Principal Architect and Security Engineer, documented `// SAFETY:` invariants, and targeted verification.
3. **Zero Hardcoded Credentials:** Never commit passwords, API keys, private keys, certificates, OIDC client secrets, or signing material to the repository. Wrap runtime secret values in `rustora_security::Redacted<T>`.
4. **Auditability & Redaction:** Security-sensitive operations emit structured `AuditEvent` records (`rustora-security`). Secret values must never appear in logs, error responses, Prometheus labels, or events.
5. **Supply Chain:**
   - Lockfiles (`Cargo.lock`, `dashboard/package-lock.json`) are committed and verified with `--locked` / `npm ci`.
   - `deny.toml` enforces RustSec advisories, license allowlists, source restrictions, and wildcard bans.
   - CI runs `cargo-audit`, `cargo-deny`, secret scanning, and SBOM generation.
6. **AI Operations Guardrail:** AI-assisted features are advisory by default and must never bypass RBAC, admission control, policy checks, or audit logging (`ADR-012`).

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected security vulnerabilities.

Until the formal external security contact address is published prior to Phase 14 external release (`UD-10`), report suspected vulnerabilities privately to the **Security Engineer** and **Principal Architect** maintainers via private repository security advisories.

Include:
- Affected component/crate/API version
- Reproduction steps or proof of concept
- Impact assessment and affected trust boundary
- Suggested mitigation if known
