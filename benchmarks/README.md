# RUSTORA Benchmarks

This directory will host repeatable performance, throughput, and scalability benchmark suites (`03-TECHNICAL-SPECIFICATIONS.md` §11 & §12) owned by the **QA and Test Engineer** (`docs/agents/07-qa-and-test-engineer.md`).

## Planned Benchmark Families

1. **API Server Latency & Throughput (Phase 1+):** p50/p95/p99 request latency under concurrent list/get/watch/mutate load.
2. **etcd State Throughput & Compaction Overhead (Phase 1+):** CAS contention, watch fan-out, and snapshot/restore duration.
3. **Scheduler Throughput & Fairness (Phase 4+):** Pods/second placement across synthetic node topologies with affinity/taints/topology spread.
4. **Controller Reconciliation Delay (Phase 3+):** Desired-to-observed convergence latency under burst updates and churn.
5. **Worker Agent Footprint (Phase 2+):** Memory, CPU, and CRI sync latency per node.

No performance or SLO claims may be published without reproducible benchmark artifacts stored and indexed here.
