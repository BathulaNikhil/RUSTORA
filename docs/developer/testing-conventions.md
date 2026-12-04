# Testing and Verification Conventions

References: `03-TECHNICAL-SPECIFICATIONS.md` §12, `07-CODING-READINESS-CHECKLIST.md` §7, `tests/README.md`.

## 1. Unit Testing (Rust)

- Place unit tests in `#[cfg(test)] mod tests` inside the module under test.
- Cover happy paths, validation rejections, error-code mappings, and security invariants (deny-by-default authz, `Redacted<T>` redaction).
- Return `Result<(), Box<dyn std::error::Error>>` or `rustora_core::Result<()>` from tests instead of scattering `.unwrap()`.
- Test doubles MUST live exclusively inside `#[cfg(test)]` or test-only crates — NEVER inside production library or binary code paths.

## 2. Cross-Crate Integration & Contract Testing (`tests/`)

- `tests/` (`rustora-integration-tests`) verifies cross-crate contracts without mocking internal serialization or routing layers.
- External-service integration tests (real `etcd`, real `PostgreSQL`, real CRI/CNI/CSI) will be added as Phases 1–6 implement those integrations and must run against real dependencies (via `deploy/local/docker-compose.yml` or Linux CI testbeds).

## 3. Frontend Testing (`dashboard/`)

- Co-locate Vitest + Testing Library unit/component tests (`*.test.ts`, `*.test.tsx`) next to source files.
- Always test both connected API responses and disconnected/error states honestly.
- Run `npm run typecheck`, `npm run lint`, `npm run format:check`, `npm run test`, and `npm run build` before marking UI work done.

## 4. Acceptance Policy

No feature may be marked complete without passing automated tests, and no Kubernetes compatibility or production-readiness claim may be made without full conformance, fault-injection, and recovery test evidence.
