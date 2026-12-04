# ADR-017 — Frontend Foundation (React + TypeScript + Material UI)

**Status:** Accepted (Foundation)  
**Date:** 2026-12-04  
**Review Date:** Before Phase 9 Developer Platform UI expansion  
**Owner:** Frontend Engineer & Principal Architect  
**Traces to:** ADR-010, `02-SYSTEM-ARCHITECTURE.md` §2.1, `03-TECHNICAL-SPECIFICATIONS.md` §1.2

---

## 1. Context and Problem

RUSTORA requires an enterprise management dashboard and developer portal built with React, TypeScript, and Material UI (`@mui/material`). The dashboard is part of the management plane (`02-SYSTEM-ARCHITECTURE.md` §2.1) and must remain strictly decoupled from cluster control-plane execution, never acting as a synchronous runtime dependency or faking live cluster state.

## 2. Considered Alternatives

1. **Server-rendered templates inside Rust Axum:** Rejected. Does not match the approved React + TypeScript + Material UI direction for a rich multi-cluster enterprise portal.
2. **Next.js full-stack frontend with a Node BFF:** Rejected at foundation stage. Introduces an unnecessary secondary backend runtime when RUSTORA's Rust API server owns API contracts.
3. **Vite + React + Strict TypeScript + Material UI SPA under `dashboard/` (Selected):** Lightweight static-buildable SPA communicating exclusively through versioned REST/OpenAPI contracts, with strict type-checking, ESLint, Prettier, and Vitest.

## 3. Decision and Rationale

- Location: `dashboard/` at repository root (per `05-DEVELOPMENT-ROADMAP-AND-GOVERNANCE.md` §6).
- Stack: React + TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`) + Material UI (`@mui/material`, `@mui/icons-material`, `@emotion/react`, `@emotion/styled`) + Vite + Vitest + Testing Library + ESLint + Prettier.
- API integration: Typed API client layer (`src/api/client.ts`) targeting versioned `/api/v1alpha1/*` and `/healthz`/`/readyz` contracts with runtime response validation and structured `ApiError` handling.
- UI honesty policy: The foundation shell surfaces real control-plane connection/health status and architecture phase readiness; it MUST NOT render fabricated cluster nodes, fake pods, or simulated telemetry as live data.
- Accessibility: WCAG 2.1 AA baseline using semantic MUI landmarks, keyboard navigation, and accessible contrast in both dark/light themes.

## 4. Consequences

### Positive
- Zero Node.js server dependency in production deployments (static assets served behind API/reverse proxy or CDN).
- Fast local HMR, deterministic lockfile (`package-lock.json`), and strict compile-time safety.

### Negative
- OpenAPI-to-TypeScript client code generation is deferred until Phase 1 API schemas stabilize; initial foundation types are manually aligned with `api/openapi/v1alpha1/platform.openapi.yaml`.

## 5. Security and Operational Implications

- No secrets or credentials stored in frontend code or `VITE_*` build variables.
- Future OIDC login will use Authorization Code Flow with PKCE and secure token handling defined in `UD-08`.
- Strict CSP compatibility (avoid inline scripts and `eval`).

## 6. Validation Evidence

- `npm ci` / `npm install`, `npm run typecheck`, `npm run lint`, `npm run test`, and `npm run build` succeed cleanly in `dashboard/`.
