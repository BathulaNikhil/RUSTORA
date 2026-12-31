# Gate 2D Registration and Heartbeat Contract

- **Date:** 2026-12-22
- **Lock:** `G2D-PRE-03`, `G2D-PRE-04`, `G2D-PRE-05`
- **Transport:** HTTPS + mTLS JSON. Worker gRPC is not an alternative.
- **Error envelope:** existing `ApiErrorResponse`

## Routes

| Method | Path | Authn | Success |
| :--- | :--- | :--- | :--- |
| `PUT` | `/api/v1alpha1/nodes/{name}/register` | Worker mTLS + self-scope | First create **201**; same name+UID reconnect **200** |
| `POST` | `/api/v1alpha1/nodes/{name}/heartbeat` | Worker mTLS + self-scope | **200** `NodeHeartbeatResponse` |
| `GET` | `/api/v1alpha1/nodes` | OIDC + RBAC | **200** `NodeListResponse` |
| `GET` | `/api/v1alpha1/nodes/{name}` | OIDC + RBAC | **200** Node envelope; missing **404** |

## Error matrix

| Condition | HTTP |
| :--- | :--- |
| Invalid JSON, invalid fields, `allocatable > capacity` | 400 |
| Missing/invalid/revoked/unenrolled certificate | 401 |
| Cross-node path, body `nodeUid` mismatch, or unauthorized operation | 403 |
| Heartbeat for unknown node | 404 |
| UID conflict, revoked Node with the same certificate serial, CAS exhaustion | 409 |
| StateStore unavailable or not attached | 503 |

Body `nodeUid` must equal the authenticated session UID. Path `{name}` must equal the certificate node name.

## Lifecycle

| Case | Result |
| :--- | :--- |
| New node, Issued mTLS, body UID = cert UID | Create `Pending` |
| Same name + same UID | Reconnect; identity immutable |
| Same name + different UID | 409; no replacement |
| Unknown node on heartbeat | 404 |
| Revoked certificate | 401 at authentication |
| Revoked Node, same or still-outstanding certificate serial | 409; tombstone retained |
| Later Issued re-enrollment of the bound UID | Register may return `Pending` |
| Concurrent first registrations of the same identity | One 201, the other 200 after CAS retry |
| Control-plane restart | Node objects remain in etcd |

Node deletion is not offered. Audit history stays in the existing audit architecture.

## Mutation matrix

| Field | Register | Heartbeat |
| :--- | :--- | :--- |
| `nodeUid` | Required; must match session | Required; must match stored UID |
| labels / annotations / `systemInfo` | Validated and stored | Not in heartbeat schema |
| capacity / allocatable | Validated; `allocatable <= capacity` enforced | Same |
| conditions | Stored as untrusted observations; never set phase | Same |
| `runningContainers` | n/a | Inventory only |
| phase / timestamps / `heartbeatLive` | Server-owned | Server-owned |

A fresh heartbeat never sets `Ready`. Worker `Ready=True` conditions are stored and ignored for phase.
