# RUSTORA — Gate 2C.5 Endpoint Inventory

- **Gate:** Gate 2C.5
- **Date:** 2026-12-07
- **Status:** **FROZEN for WP0** — five worker `mtlsClientCert` operations locked (`PROPOSAL-2C5-ROUTE-01` / `ADR-025`)
- **Sources of truth:** `crates/rustora-api/src/rest.rs` (`build_router`), `enrollment_routes.rs`, `api/openapi/v1alpha1/platform.openapi.yaml`
- **Rule:** Do not invent endpoints. Classify only what OpenAPI or the router defines. Auth-gated stubs only until Gate 2D.

---

## 1. Router vs OpenAPI reality

| Source | Status |
| :--- | :--- |
| Implemented in `build_router` today | Probes, meta, resources CRUD, leadership, enrollment routes (2C.3/2C.4) |
| Declared in OpenAPI with `mtlsClientCert` | `nodes/{name}/register`, `heartbeat`, `status`, `resources`, `workloads`, `workloads/{workloadName}`, renew/revoke (lifecycle) |
| Implemented Axum handlers for nodes/* | **None** as of this review |

Gate 2C.5 designs protection for the OpenAPI worker surface and any approved thin mounts. Business semantics for register/heartbeat remain Gate 2D; renew/revoke remain Gate 2C.6.

---

## 2. Classification taxonomy

1. **Public/bootstrap** — unauthenticated probes OR enrollment token schemes  
2. **OIDC administrator** — admin RBAC  
3. **OIDC user** — non-admin RBAC  
4. **Worker mTLS** — `ClientCertAuthenticator` + self-scope  
5. **Internal control-plane only** — loopback gRPC / not on shared worker HTTPS contract  

---

## 3. Implemented routes (current `build_router` + enrollment)

| Method | Route | Class | Authn | Principal | Authz | Node ownership | Audit | Failure |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| GET | `/healthz` | Public | None | Anonymous | Allow | N/A | Optional | — |
| GET | `/readyz` | Public | None | Anonymous | Allow | N/A | Optional | — |
| GET | `/metrics` | Public | None | Anonymous | Allow | N/A | Optional | — |
| GET | `/api/v1alpha1/meta` | Public | None | Anonymous | Allow | N/A | Optional | — |
| \* | `/api/v1alpha1/resources` (+ `/{id}`) | OIDC admin/user | Bearer | OIDC | RBAC | N/A | Yes | 401/403 |
| \* | `/api/v1alpha1/leadership` | OIDC admin | Bearer | OIDC Admin | Admin | N/A | Yes | 401/403 |
| POST | `/api/v1alpha1/nodes/enrollment` | Bootstrap | Enrollment Bearer (bootstrap) | Enrollment session | Submit policy | N/A | Yes | 401/403/409 |
| GET | `/api/v1alpha1/nodes/enrollment/{id}` | Bootstrap | Poll Bearer | Enrollment session | Poller only | N/A | Yes | 401/403 |
| GET | `/api/v1alpha1/nodes/enrollments` | OIDC admin | Bearer | OIDC Admin | List | N/A | Yes | 401/403 |
| GET | `/api/v1alpha1/nodes/enrollments/{id}` | OIDC admin | Bearer | OIDC Admin | Get | N/A | Yes | 401/403 |
| POST | `.../enrollments/{id}:approve` | OIDC admin | Bearer | OIDC Admin | Approve | N/A | Yes | 401/403/409 |
| POST | `.../enrollments/{id}:reject` | OIDC admin | Bearer | OIDC Admin | Reject | N/A | Yes | 401/403/409 |

**Gate 2C.5 requirement for implemented non-worker routes:** Ensure middleware cannot classify a worker client cert as OIDC admin. Today these routes ignore peer certs (Bearer-only) — after OptionalVerified, peer certs may be present but **must not** elevate.

---

## 4. OpenAPI node endpoints (literal paths from `platform.openapi.yaml`)

### 4.0 Gate 2C.5 ROUTE-01 freeze (auth-gated stubs only)

Exactly these five operations are in Gate 2C.5 mount scope:

1. `PUT /api/v1alpha1/nodes/{name}/register` — schema `NodeRegistrationInput` → `ResourceEnvelopeOutput`
2. `POST /api/v1alpha1/nodes/{name}/heartbeat` — schema `NodeHeartbeatInput` → `NodeHeartbeatResponse`
3. `GET /api/v1alpha1/nodes/{name}/workloads` — `ResourceListResponse`
4. `GET /api/v1alpha1/nodes/{name}/workloads/watch` — `text/event-stream`
5. `PUT /api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status` — `NodeWorkloadStatusInput` → `ResourceEnvelopeOutput`

Authn + self-scope **before** stub. Stub may return explicit not-implemented until Gate 2D. No other worker routes may be invented.

Global OpenAPI `security` defaults to `bearerAuth`. Operations that set `security: [mtlsClientCert]` replace that default. Operations with **no** `security:` block inherit Bearer OIDC.

| Method | Route (OpenAPI) | Declared security | Class | Authn (Gate 2C.5 design) | Principal | Authz | Node ownership | Audit event | Expected failure |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| GET | `/api/v1alpha1/nodes/{name}` | **inherits bearerAuth** | OIDC admin/user (not worker mTLS) | Bearer | OIDC | RBAC | N/A (admin read) | `node.get.*` | 401/403/404 |
| PUT | `/api/v1alpha1/nodes/{name}/register` | `mtlsClientCert` | Worker mTLS | Required peer cert | WorkerNode | Self register | `{name}` == cert node_name | `worker.register.*` | 401/403/503 |
| POST | `/api/v1alpha1/nodes/{name}/heartbeat` | `mtlsClientCert` | Worker mTLS | Required peer cert | WorkerNode | Self heartbeat | Same | `worker.heartbeat.*` | 401/403/503 |
| POST | `/api/v1alpha1/nodes/{name}/credentials/renew` | `mtlsClientCert` | Worker mTLS (**Gate 2C.6** business) | Required peer cert | WorkerNode | Self renew | Same | `worker.cert.renew.*` | Auth pattern in 2C.5; handler 2C.6 |
| POST | `/api/v1alpha1/nodes/{name}/credentials/revoke` | **inherits bearerAuth** (no mtls override) | OIDC administrator (**Gate 2C.6**) | Bearer admin | OIDC Admin | Admin revoke | Any node (admin) | `cert.revoke.*` | Out of 2C.5 impl |
| GET | `/api/v1alpha1/nodes/{name}/workloads` | `mtlsClientCert` | Worker mTLS | Required peer cert | WorkerNode | Self workloads | Same | `worker.workloads.list.*` | 401/403/503 |
| GET | `/api/v1alpha1/nodes/{name}/workloads/watch` | `mtlsClientCert` | Worker mTLS | Required peer cert | WorkerNode | Self watch | Same | `worker.workloads.watch.*` | 401/403/503 |
| PUT | `/api/v1alpha1/nodes/{name}/workloads/{namespace}/{workloadName}/status` | `mtlsClientCert` | Worker mTLS | Required peer cert | WorkerNode | Self workload status | Same | `worker.workload.status.*` | 401/403/503 |

**DOC finding (inventory):** There are **no** separate OpenAPI paths for `/status` or `/resources` under `nodes/{name}`. Heartbeat carries capacity/conditions; `GET /nodes/{name}` is OIDC-oriented. Do not invent those routes in Gate 2C.5.

**DOC finding (security scheme honesty):** `mtlsClientCert` description currently says “signed by the RUSTORA Cluster CA”; Gate 2C uses the **Node Issuing Intermediate**. Track as OpenAPI honesty fix (non-blocking for design).

### Gate 2C.5 vs later owners

| Endpoint set | Auth middleware owner | Business handler owner |
| :--- | :--- | :--- |
| `register`, `heartbeat`, `workloads`, `workloads/watch`, `workloads/.../status` | **Gate 2C.5** (authz) | **Gate 2D** (semantics) |
| `credentials/renew` | Auth pattern **2C.5**; handler **2C.6** | Gate 2C.6 |
| `credentials/revoke` | OIDC admin (**2C.6**) | Gate 2C.6 |
| `GET /nodes/{name}` | Existing OIDC pattern | Gate 2D / control-plane read APIs |

---

## 5. Routes lacking authentication (attention)

| Route | Risk | Gate 2C.5 action |
| :--- | :--- | :--- |
| Probes/meta | Accepted public | None |
| All `nodes/{name}/*` OpenAPI | Currently **unimplemented** → not exposed | When mounted, **must** attach worker mTLS middleware first |
| Any future catch-all | High | Deny-by-default; inventory update required |

---

## 6. Confused-deputy / misclassification checklist

| Risk | Control |
| :--- | :--- |
| Worker request hits OIDC helper only | Worker mounts use `enforce_worker_mtls_authz` exclusively |
| Admin Bearer on worker route | Ignore Bearer for authn; still require valid node cert; optional 401 if Bearer-only |
| Peer cert present on admin route | Do not auto-elevate; OIDC still required for admin routes |
| Path `{name}` differs from cert | 403 before handler |

---

## 7. gRPC

| Listener | Exposure | Gate 2C.5 |
| :--- | :--- | :--- |
| `--grpc-bind` | Loopback-only until Phase 3 | **No change**; not a worker mTLS surface |

---

## 8. Inventory completeness statement

This inventory is derived from repository OpenAPI + current Axum router. If OpenAPI paths differ slightly in naming (`:renew` vs `/renew`), implementation must follow the YAML literally and update this document in the same PR—without inventing additional worker APIs.
