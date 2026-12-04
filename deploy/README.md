# RUSTORA Deployment Assets

This directory holds local integration infrastructure and future production deployment assets (manifests, Helm charts, air-gapped installation bundles, and topology profiles for Small/Edge, Standard Production HA, and Large Multi-Cluster).

## Local Development & Integration Dependencies

`deploy/local/docker-compose.yml` provides real external services for local integration testing:
- `etcd` (single-node local dev instance; production HA baseline is 3-member quorum per `ADR-007`)
- `PostgreSQL` (management metadata & reporting projections per `ADR-008`)
- `Prometheus`, `Loki`, and `Grafana` (observability stack per `ADR-011`)

> **Warning:** `deploy/local/docker-compose.yml` is strictly for local development and automated integration testing. Never deploy local compose credentials or single-node etcd configurations to production environments.
