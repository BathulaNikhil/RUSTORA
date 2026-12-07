# RUSTORA — Gate 2C.5 Authorization Matrix

- **Gate:** Gate 2C.5
- **Date:** 2026-12-07
- **Status:** **FROZEN for WP0** (`ADR-025`, ROUTE-01 / DIR-01 / TLS-01)
- **Companion:** `GATE_2C_5_ENDPOINT_INVENTORY.md`, `GATE_2C_5_ARCHITECTURE_REVIEW.md`, `GATE_2C_5_WP0_DECISION_LOCK_REPORT.md`
- **Principal sources:** `crates/rustora-security/src/identity.rs` (`PrincipalKind`), `node_identity.rs` (`to_principal`, self-scope asserts), `rbac.rs` / `authz.rs`

---

## 1. Principal kinds (authoritative)

| Principal | How established | Groups (typical) | Notes |
| :--- | :--- | :--- | :--- |
| **Anonymous** | No Bearer, no peer cert | none | Public probes only |
| **OIDC User** | Verified Bearer via existing `Authenticator` | IdP groups | Default least privilege |
| **OIDC Cluster Admin** | Bearer + admin RBAC bindings | e.g. admin group | Enrollment approve/reject, revoke, resource admin |
| **Worker Node** | Verified mTLS leaf → `NodeIdentity::to_principal()` | `system:nodes` | **Never** inherits cluster-admin |
| **Other Worker Node** | Same as Worker, different identity | `system:nodes` | Treated as foreign for self-scoped resources |
| **Control-plane internal** | Loopback gRPC / process-local | N/A | Not exposed on shared HTTPS worker paths |

**Hard rule:** Worker authentication **must not** flow through OIDC claim mapping that could attach admin groups. Worker groups are fixed from certificate/contract (`system:nodes` only unless a future ADR expands).

---

## 2. Decision dimensions

For each request evaluate in order (fail closed):

1. **Transport:** HTTPS required for non-probe APIs (existing Phase 1 contract).
2. **Authentication:** Required scheme for the route class.
3. **Identity binding:** For workers — serial→IssuedCertificateRecord + enrollment eligibility.
4. **Revocation:** `NotRevoked` required; `Unavailable`/`Revoked` deny.
5. **Self-scope:** Path/body node identifiers must match authenticated `node_name` / `node_uid`.
6. **RBAC:** `Authorizer` evaluation; default deny.

---

## 3. Matrix — route classes × principals

Legend: **Allow** / **Deny** / **N/A** (not applicable). Self-scoped Allow means only when path node == authenticated node.

| Route class (examples) | Anonymous | OIDC User | OIDC Admin | Worker (self) | Worker (other node) | Internal gRPC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Probes `/healthz` `/readyz` `/metrics` `/meta` | Allow | Allow | Allow | Allow | Allow | N/A |
| Enrollment submit/poll (bootstrap/poll token) | Deny\* | Deny\* | Deny\* | Deny | Deny | N/A |
| Enrollment admin list/get/approve/reject | Deny | Deny | Allow | Deny | Deny | N/A |
| Admin revoke certificate (OIDC) | Deny | Deny | Allow | Deny | Deny | N/A |
| Resource CRUD `/resources` (admin/control) | Deny | Per RBAC | Allow | **Deny** | **Deny** | N/A |
| Leadership admin | Deny | Deny | Allow | Deny | Deny | N/A |
| Worker `PUT .../nodes/{name}/register` | Deny | Deny | Deny\*\* | **Allow (self)** | Deny | N/A |
| Worker `POST .../heartbeat` | Deny | Deny | Deny\*\* | Allow (self) | Deny | N/A |
| Worker `GET .../workloads` (+ `/watch`, status PUT) | Deny | Deny | Deny\*\* | Allow (self) | Deny | N/A |
| `GET .../nodes/{name}` (OpenAPI inherits Bearer) | Deny | Per RBAC | Allow | **Deny** (mTLS not the declared scheme) | Deny | N/A |
| `POST .../credentials/renew` (Gate **2C.6**) | Deny | Deny | Deny\*\* | Allow (self) when 2C.6 ships | Deny | N/A |
| `POST .../credentials/revoke` (OpenAPI Bearer; Gate **2C.6**) | Deny | Deny | Allow | **Deny** | Deny | N/A |

\*Token-authenticated bootstrap paths are **not** anonymous; they use enrollment Bearer schemes from Gate 2C.3/2C.4 — not OIDC admin and not worker mTLS.  
\*\*OIDC admin accessing worker self-scope routes: **default Deny** in Gate 2C.5 to avoid dual-control confusion. If operations need admin node mutation, that is a **separate** admin API (Gate 2D / later), not impersonation via worker mTLS paths.

---

## 4. Worker self-scoping rules

Given authenticated `NodeIdentity { node_name, node_uid, ... }`:

| Check | Pass | Fail |
| :--- | :--- | :--- |
| Path `{name}` | `name == node_name` | 403 `PermissionDenied` + audit |
| Body `nodeName` (if present) | equals `node_name` | 403; **do not rewrite** |
| Body `nodeUid` / SPIFFE-derived uid | equals `node_uid` | 403 |
| Cross-node list APIs | Not granted to workers | 403 |
| Cluster-scoped create/delete | Not granted | 403 |

Use existing helpers:
- `NodeIdentity::assert_matches_node_name`
- `NodeIdentity::assert_matches` when both name and uid available

---

## 5. RBAC sketch for `PrincipalKind::WorkerNode`

Proposed policy rules (implementation after approval; names illustrative):

| Rule | Resource | Verb | Condition |
| :--- | :--- | :--- | :--- |
| `worker-self-register` | `nodes/{name}/register` | update (PUT) | name == principal.node |
| `worker-self-heartbeat` | `nodes/{name}/heartbeat` | create/update | self |
| `worker-self-workloads` | `nodes/{name}/workloads` | list | self |
| `worker-self-workloads-watch` | `nodes/{name}/workloads/watch` | watch | self |
| `worker-self-workload-status` | `nodes/{name}/workloads/.../status` | update | self |
| `worker-self-renew` (2C.6) | `nodes/{name}/credentials/renew` | update | self |

**Explicit non-grants:** `*` on `resources`, enrollment admin, leadership, other nodes, certificate authority admin.

Workers **cannot** escalate by presenting both Bearer admin token and client cert on a worker route: authentication mode is **mTLS principal only** for those routes (Bearer ignored for authn; optional explicit reject of dual presentation).

---

## 6. Failure response mapping

| Condition | HTTP | Authz/Authn class |
| :--- | :---: | :--- |
| Missing peer cert on worker route | 401 | Unauthenticated |
| Profile/identity verification failure | 401 | Unauthenticated |
| Revoked certificate | 401 | Unauthenticated |
| Revocation unavailable / etcd auth dependency down | 503 | Unavailable (fail closed) |
| Self-scope mismatch | 403 | PermissionDenied |
| Worker on admin route | 403 | PermissionDenied |
| OIDC user lacking binding | 403 | PermissionDenied |
| Audit sink failure during deny/allow decision path | 503 / deny | Fail closed (preserve existing audit contract) |

---

## 7. Audit coupling

Every Deny/Allow on worker authentication and self-scope checks emits audit with:
- `principal_kind=WorkerNode`
- `node_name`, `node_uid`, `serial_hex`, `cert_fingerprint`
- `route`, `decision`, `reason_code`

Never audit private keys, PEM private material, bootstrap/poll secrets, or raw Bearer tokens.

---

## 8. Non-goals

- Gate 2C.5 does not redefine OIDC RBAC for human users beyond ensuring workers cannot inherit it.
- Gate 2C.5 does not grant workers Kubernetes-compatible ClusterRole semantics; no conformance claim.
