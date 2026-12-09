//! PostgreSQL durable audit sink (`ADR-029` / WP 2C.6.9-A).
//!
//! Append-only persistence of WP6 schema v1 [`AuditEvent`]s. Never authoritative for
//! certificate validity or revocation (etcd remains `SoT`).

use std::sync::Arc;

use async_trait::async_trait;
use ring::digest::{SHA256, digest};
use rustora_core::{Result, RustoraError};
use rustora_security::{AuditEvent, AuditSink};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use tokio::sync::Mutex;
use uuid::Uuid;

const MIGRATION_SQL: &str = include_str!("../migrations/audit/001_audit_events.sql");

/// Durable PostgreSQL audit sink with optional hash-chain linkage per writer instance.
#[derive(Debug, Clone)]
pub struct PgAuditSink {
    pool: PgPool,
    chain: Arc<Mutex<Option<String>>>,
}

impl PgAuditSink {
    /// Connects and applies the append-only audit schema migration.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await
            .map_err(|err| {
                RustoraError::unavailable(format!("durable audit postgres connect failed: {err}"))
            })?;
        sqlx::raw_sql(MIGRATION_SQL)
            .execute(&pool)
            .await
            .map_err(|err| {
                RustoraError::unavailable(format!("durable audit schema migration failed: {err}"))
            })?;
        Ok(Self {
            pool,
            chain: Arc::new(Mutex::new(None)),
        })
    }

    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Canonical content hash over prepared event JSON (hex SHA-256).
    pub fn content_sha256(event: &AuditEvent) -> Result<String> {
        let json = serde_json::to_vec(event).map_err(|err| {
            RustoraError::internal(format!("audit event serialize failed: {err}"))
        })?;
        let dig = digest(&SHA256, &json);
        Ok(hex_encode(dig.as_ref()))
    }

    /// Verifies stored row hash matches recomputed content hash.
    pub async fn verify_integrity(&self, audit_id: Uuid) -> Result<bool> {
        let row =
            sqlx::query("SELECT event_json, content_sha256 FROM audit_events WHERE audit_id = $1")
                .bind(audit_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| {
                    RustoraError::unavailable(format!("audit integrity query failed: {err}"))
                })?;
        let Some(row) = row else {
            return Ok(false);
        };
        let event_json: serde_json::Value = row
            .try_get("event_json")
            .map_err(|err| RustoraError::internal(format!("audit row decode failed: {err}")))?;
        let stored_hash: String = row
            .try_get("content_sha256")
            .map_err(|err| RustoraError::internal(format!("audit hash decode failed: {err}")))?;
        let event: AuditEvent = serde_json::from_value(event_json).map_err(|err| {
            RustoraError::internal(format!("audit event deserialize failed: {err}"))
        })?;
        let expected = Self::content_sha256(&event)?;
        Ok(expected == stored_hash)
    }

    /// Fetch a persisted event by id (authorized callers only at HTTP layer).
    pub async fn get_event(&self, audit_id: Uuid) -> Result<Option<AuditEvent>> {
        let row = sqlx::query("SELECT event_json FROM audit_events WHERE audit_id = $1")
            .bind(audit_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| RustoraError::unavailable(format!("audit get failed: {err}")))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let event_json: serde_json::Value = row
            .try_get("event_json")
            .map_err(|err| RustoraError::internal(format!("audit row decode failed: {err}")))?;
        let event: AuditEvent = serde_json::from_value(event_json).map_err(|err| {
            RustoraError::internal(format!("audit event deserialize failed: {err}"))
        })?;
        Ok(Some(event))
    }

    pub async fn count_events(&self) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*)::bigint AS c FROM audit_events")
            .fetch_one(&self.pool)
            .await
            .map_err(|err| RustoraError::unavailable(format!("audit count failed: {err}")))?;
        row.try_get::<i64, _>("c")
            .map_err(|err| RustoraError::internal(format!("audit count decode failed: {err}")))
    }
}

#[async_trait]
impl AuditSink for PgAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        let prepared = event.clone().prepare_for_record()?;
        let content_hash = Self::content_sha256(&prepared)?;
        let event_json = serde_json::to_value(&prepared)
            .map_err(|err| RustoraError::internal(format!("audit event json failed: {err}")))?;

        let prev_hash = {
            let g = self.chain.lock().await;
            g.clone()
        };

        let principal_kind = format!("{:?}", prepared.principal.kind);
        let action = format!("{:?}", prepared.action).to_ascii_lowercase();
        let stage = match prepared.stage {
            rustora_security::AuditStage::RequestReceived => "request_received",
            rustora_security::AuditStage::ResponseComplete => "response_complete",
        };
        let outcome = match prepared.outcome {
            rustora_security::AuditOutcome::Allowed => "allowed",
            rustora_security::AuditOutcome::Denied => "denied",
            rustora_security::AuditOutcome::Failed => "failed",
        };

        // Idempotent insert: same audit_id is a successful no-op when already present.
        let result = sqlx::query(
            r"
            INSERT INTO audit_events (
                audit_id, schema_version, event_timestamp, stage, request_id,
                principal_subject, principal_kind, action, api_group, resource,
                namespace, resource_name, outcome, reason, source_component,
                event_json, content_sha256, prev_hash
            ) VALUES (
                $1,$2, NOW(), $3,$4,
                $5,$6,$7,$8,$9,
                $10,$11,$12,$13,$14,
                $15,$16,$17
            )
            ON CONFLICT (audit_id) DO NOTHING
            ",
        )
        .bind(prepared.audit_id)
        .bind(i32::try_from(prepared.schema_version).unwrap_or(1))
        .bind(stage)
        .bind(&prepared.request_id)
        .bind(&prepared.principal.subject)
        .bind(principal_kind)
        .bind(action)
        .bind(&prepared.resource.api_group)
        .bind(&prepared.resource.resource)
        .bind(&prepared.resource.namespace)
        .bind(&prepared.resource.name)
        .bind(outcome)
        .bind(&prepared.reason)
        .bind(&prepared.source_component)
        .bind(event_json)
        .bind(&content_hash)
        .bind(&prev_hash)
        .execute(&self.pool)
        .await
        .map_err(|err| RustoraError::unavailable(format!("durable audit persist failed: {err}")))?;

        // Confirm row exists (covers conflict path).
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM audit_events WHERE audit_id = $1)")
                .bind(prepared.audit_id)
                .fetch_one(&self.pool)
                .await
                .map_err(|err| {
                    RustoraError::unavailable(format!(
                        "durable audit verify-after-write failed: {err}"
                    ))
                })?;
        if !exists {
            return Err(RustoraError::unavailable(
                "durable audit write did not persist",
            ));
        }

        if result.rows_affected() > 0 {
            let mut g = self.chain.lock().await;
            *g = Some(content_hash);
        }
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}
