# RUSTORA — Phase 2 API and Protocol Contracts

- **Status:** Approved Gate 2A Contract Specification (`2026-12-04`)
- **Owner:** Principal Architect
- **Canonical Sources:**
  - `api/openapi/v1alpha1/platform.openapi.yaml`
  - `api/proto/rustora/v1alpha1/node.proto`
  - `api/proto/rustora/v1alpha1/control_plane.proto` (Phase 1 — preserved unchanged)
  - `api/proto/cri/v1/api.proto` (vendored in Gate 2E for CRI v1 `containerd` gRPC)

---

## 1. Transport & Authentication Contract

| Surface | Transport | Authentication | Authorization |
| :--- | :--- | :--- | :--- |
| Operator / Admin Node Management | HTTPS (TLS 1.2/1.3) | OIDC Bearer JWT (`ADR-020`) | `RbacAuthorizer` (`nodes.rustora.io/*`) |
| Worker Bootstrap Enrollment Submit | HTTPS (TLS 1.2/1.3; verifies Cluster CA) | Single-use Bootstrap Token (`rbt_...`) + Nonce CAS | Valid unconsumed, unexpired token + optional `allowedNodeName` match |
| Worker Enrollment Status Poll | HTTPS (TLS 1.2/1.3) | Scoped Enrollment Poll Token (or OIDC Admin) | Bound strictly to `{enrollmentId}` |
| Enrolled Worker Lifecycle (Register, Heartbeat, Workloads, Watch, Status, Renew) | **HTTPS + mTLS (`rustls` + `WebPkiClientVerifier`)** | Verified non-revoked X.509 client cert (`CN=system:node:<name>`) | `PrincipalKind::WorkerNode` + **strict self-scoping**: `principal.subject == "system:node:{name}"` |
| Internal Control-Plane gRPC | Loopback-only (`127.0.0.1` / `::1`) | OIDC JWT | Phase 1 guard preserved until Phase 3 Tonic `tls-ring` mTLS |
| Worker -> Container Runtime | Local Unix Domain Socket (`/run/containerd/containerd.sock`) | Linux filesystem socket ACLs | Standard CRI v1 gRPC (`runtime.v1.RuntimeService`, `runtime.v1.ImageService`) |

---

## 2. Authoritative `etcd` Keyspace Contract (`v1`)

All Phase 2 records adhere to `rustora_state::Keyspace` (`ADR-019`):

| Resource | Canonical `etcd` Key Pattern | Concurrency Semantics |
| :--- | :--- | :--- |
| Bootstrap Token | `/rustora/v1/nodes.rustora.io/enrollmenttokens/cluster/<token-id>` | Atomic CAS `ModRevisionEquals` on single-use consumption |
| Node Enrollment | `/rustora/v1/nodes.rustora.io/enrollments/cluster/<enrollment-id>` | Atomic CAS on `Pending -> Approved/Rejected -> Issued -> Revoked` |
| Certificate Revocation | `/rustora/v1/nodes.rustora.io/revocations/cluster/<serial-hex>` | Watched by all control-plane instances with `compact_revision` relist |
| Worker Node | `/rustora/v1/nodes.rustora.io/nodes/cluster/<node-name>` | Idempotent CAS update on register, heartbeat, and health transitions |
| Node Workload Assignment | `/rustora/v1/nodes.rustora.io/workloads/namespaces/<ns>/<name>` | Spec written by authorized caller; status updated by assigned node via CAS |

---

## 3. Node Lifecycle & Condition State Machine

### Node Phases
- `Pending`: Enrolled or newly registered before first healthy runtime/ready signal.
- `Ready`: Heartbeat fresh (`now - last_heartbeat <= heartbeat_grace_secs`) AND `RuntimeReady == True` AND `Ready == True`.
- `NotReady`: Heartbeat fresh, but worker reports `RuntimeReady == False` or `Ready == False` (e.g., `containerd` unreachable or critical pressure).
- `Unknown`: Heartbeat stale (`now - last_heartbeat > heartbeat_grace_secs`), set by leader-elected `NodeHealthController` using control-plane wall clock.
- `Revoked`: Operator revoked node certificate serial; node is barred from all control-plane operations until re-enrolled under a fresh identity.

### Standard Node Conditions (`rustora_core::Condition`)
- `Ready` (`True` | `False` | `Unknown`)
- `RuntimeReady` (`True` | `False` | `Unknown`)
- `MemoryPressure` (`True` | `False` | `Unknown`)
- `DiskPressure` (`True` | `False` | `Unknown`)
- `PIDPressure` (`True` | `False` | `Unknown`)

---

## 4. Container Execution & Idempotency Contract

Every CRI pod sandbox and container created by `rustora-node-agent` MUST carry immutable ownership labels:
- `io.rustora.managed = "true"`
- `io.rustora.node = "<node-name>"`
- `io.rustora.namespace = "<namespace>"`
- `io.rustora.workload.name = "<workload-name>"`
- `io.rustora.workload.uid = "<workload-uid>"`
- `io.rustora.workload.generation = "<generation>"`
- `io.rustora.container.name = "<container-name>"`

### Idempotency & Restart Recovery Guarantees
1. Duplicate assignment delivery with identical `(workload.uid, generation)` is a no-op if the labeled sandbox/container is already in the desired state.
2. On worker agent restart, `reconciler` lists all `io.rustora.managed=true` sandboxes/containers from `containerd`, lists authoritative assignments from the control plane (`GET /api/v1alpha1/nodes/{name}/workloads`), adopts healthy matching containers without restarting them, reconciles drifted specs, and stops/removes orphaned containers whose desired workload was deleted while the agent was down.
3. During temporary control-plane disconnection, the worker **never invents or deletes desired workloads**; it keeps existing accepted containers running and resumes list+watch reconciliation when connectivity returns (`02-SYSTEM-ARCHITECTURE.md` §2.3).

---

## 5. Error Mapping & Bounds

- All HTTP errors return canonical `ApiErrorResponse` (`code`, `message`, `status`, `requestId`, `details`).
- Max HTTP/enrollment/status body size: `2 MiB` (inherited from Phase 1 `RequestBodyLimitLayer`).
- `NodeResources` validation enforced server-side: `cpuMillicores >= 1`, `memoryBytes >= 1`, `ephemeralStorageBytes >= 1`, `maxPods >= 1`, and for every resource dimension **`allocatable <= capacity`**.
- `heartbeat_interval_secs` bounded (`1..=300`, default `10s`); `heartbeat_grace_secs` bounded (`>= 3 * heartbeat_interval_secs`, default `40s`).
