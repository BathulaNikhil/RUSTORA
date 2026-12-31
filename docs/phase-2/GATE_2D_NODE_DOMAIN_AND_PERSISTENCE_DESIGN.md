# Gate 2D Node Domain and Persistence Design

- **Date:** 2026-12-22
- **Lock:** `GATE_2D_ARCHITECTURE_DECISION_LOCK.md` (`G2D-PRE-02`)
- **Authoritative store:** etcd through `StateStore` (`ADR-007`, `ADR-019`)
- **Key:** `/rustora/v1/nodes.rustora.io/nodes/cluster/{node-name}` (`ADR-032`)

## Authoritative envelope

One stored object is the source of truth:

```text
apiVersion: nodes.rustora.io/v1alpha1
kind: Node
metadata: ObjectMeta   # cluster-scoped; metadata.name == node name; metadata.uid == spec.nodeUid
spec: NodeSpec         # nodeUid, unschedulable, enrollmentSerialHex
status: NodeStatus     # phase, inventory, lastHeartbeatTime, lastTransitionTime, runningContainers, heartbeatLive, revokedAt, serialsOutstandingAtRevocation
```

Implemented in `crates/rustora-core/src/node.rs`. Serialization is JSON camelCase. `metadata.resourceVersion` is stamped from the StateStore revision on read.

## Ownership

| Field group | Writer |
| :--- | :--- |
| `metadata.name`, `metadata.uid`, `spec.nodeUid` | Control plane at first registration from the authenticated mTLS session |
| `spec.unschedulable` | Server default `false`; workers cannot set it |
| `spec.enrollmentSerialHex` | Control plane from the authenticated certificate serial |
| labels / annotations / systemInfo / capacity / allocatable | Worker registration after validation |
| capacity / allocatable / conditions / runningContainers on heartbeat | Worker heartbeat after validation; inventory only |
| `status.phase`, timestamps, `heartbeatLive` | Control plane only |

## Persistence API

`crates/rustora-api/src/node_store.rs` is the only Node mutation adapter:

- `get_node` / `list_nodes` read the catalog Node prefix.
- `register_node` creates with `CompareAndSwap::MustNotExist` and updates with `ExpectedVersion`.
- `heartbeat_node` updates with `ExpectedVersion`.
- `revoke_node_if_present` marks an existing object `Revoked` and retains the tombstone.
- CAS retries are bounded by `NODE_CAS_MAX_ATTEMPTS` (8), then `409`.

Workers never open etcd. Operator list/get read the same envelope.

## DaemonSet projection

Phase 3 `NodeRecord` remains a read-only projection of the stored Node JSON. DaemonSet eligibility still treats `Pending` and `Ready` as eligible. Gate 2D therefore keeps newly registered nodes `Pending` so existing DaemonSet inventory continues to function without inventing runtime `Ready`.

## Catalog

Catalog `Node` is enabled for typed Get/List only. Create, Update, Delete, and Status remain rejected. Generic `/resources/nodes` stays rejected. No Node deletion API is mounted.

## Schema compatibility

Unknown spec/status fields deserialize away for the DaemonSet projection. `ObjectMeta` remains `deny_unknown_fields`. There is no second Node registry and no PostgreSQL Node table.
