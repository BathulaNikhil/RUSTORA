//! Authoritative `etcd`-transactional bootstrap token lifecycle and secure worker enrollment
//! service (`ADR-023`, Gate 2C.3).
//!
//! Security & atomicity guarantees:
//! - Persists ONLY SHA-256 token digests (`BootstrapTokenRecord.secret_sha256_hex` and
//!   `EnrollmentRecord.poll_token_sha256_hex`) in `etcd`; raw secrets are NEVER persisted or logged.
//! - Verifies token digests in constant time (`subtle::ConstantTimeEq`) before revealing
//!   lifecycle errors.
//! - Consumes the single-use bootstrap token and creates the corresponding [`EnrollmentRecord`]
//!   (plus [`IssuedCertificateRecord`] on policy-gated auto-approval) in ONE atomic `etcd`
//!   [`StateTransaction`] guarded by `ModRevisionEquals(token_key, token_rv)`.
//! - Preserves certificate serial uniqueness via `KeyNotExists(cert_serial_key)` AND
//!   `KeyNotExists(revocation_serial_key)`, retrying on detected collision without ever
//!   overwriting existing certificate or revocation records.
//! - Fails closed on audit sink failures, invalid policies, replays, concurrent races, and
//!   `etcd` transaction/connectivity errors.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{ErrorCode, ResourceVersion, Result, RustoraError};
use rustora_security::{
    Action, AdminRevocationRecord, AuditEvent, AuditOutcome, AuditSink, AuditStage, AuditedNodeCa,
    AuthenticatedNodeSession, BootstrapTokenCreateRequest, BootstrapTokenPolicy,
    BootstrapTokenRecord, DEFAULT_RENEWAL_OVERLAP_GRACE_SECS, EnrollmentDecisionRequest,
    EnrollmentPollView, EnrollmentRecord, EnrollmentState, IssuedCertificateRecord,
    MAX_ENROLLMENT_REASON_LEN, MAX_NODE_CSR_PEM_BYTES, MintedBootstrapToken, NodeCertIssueRequest,
    NodeIdentity, ParsedBootstrapToken, Principal, PrincipalKind,
    REVOCATION_RECORD_SCHEMA_VERSION_V2, Redacted, ResourceRef, RevocationLookup,
    RevocationReasonCode, RevocationRecord, RevocationSource, RevocationStatus,
    WorkerCertificateDirectory, generate_bootstrap_token, generate_poll_token,
    parse_bootstrap_token, parse_poll_token, parse_revocation_record_payload,
    validate_bootstrap_token_id, validate_certificate_serial_hex, validate_node_csr,
    validate_node_uid_v4, validate_revocation_operation_id, validate_rfc1123_node_name,
    verify_token_secret_constant_time,
};
use rustora_state::{
    CompareAndSwap, Keyspace, ResourceKey, StateStore, StateTransaction, StateTxnCondition,
    StateTxnOp,
};
use uuid::Uuid;

const SECURITY_API_GROUP: &str = "security.rustora.io";
const BOOTSTRAP_TOKENS_RESOURCE: &str = "bootstraptokens";
const ENROLLMENTS_RESOURCE: &str = "enrollments";
const ISSUED_CERTS_RESOURCE: &str = "issuedcertificates";
const REVOCATIONS_RESOURCE: &str = "revocations";
const NODE_CREDENTIALS_RESOURCE: &str = "nodecredentials";
const REVOKE_OPERATIONS_RESOURCE: &str = "revokeoperations";
const MAX_SERIAL_COLLISION_RETRIES: usize = 3;
/// Fixed 32-byte zero SHA-256 hex used for dummy constant-time verification on missing token IDs
/// to close timing side channels for `token_id` enumeration.
const DUMMY_SHA256_ZERO_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Worker submission payload for consuming a single-use bootstrap token and creating an
/// enrollment record atomically.
#[derive(Clone)]
pub struct EnrollmentSubmitRequest {
    pub raw_token: Redacted<String>,
    pub node_name: String,
    pub node_uid: Uuid,
    pub csr_pem: String,
}

impl fmt::Debug for EnrollmentSubmitRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentSubmitRequest")
            .field("raw_token", &self.raw_token)
            .field("node_name", &self.node_name)
            .field("node_uid", &self.node_uid)
            .finish_non_exhaustive()
    }
}

/// Response returned to a worker after atomic bootstrap token consumption and enrollment creation.
#[derive(Clone)]
pub struct EnrollmentSubmitResponse {
    pub enrollment: EnrollmentRecord,
    pub raw_poll_token: Redacted<String>,
}

impl fmt::Debug for EnrollmentSubmitResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentSubmitResponse")
            .field("enrollment_id", &self.enrollment.enrollment_id)
            .field("state", &self.enrollment.state)
            .field("raw_poll_token", &self.raw_poll_token)
            .finish_non_exhaustive()
    }
}

struct EnrollmentCommitContext<'a> {
    request_id: &'a str,
    actor: &'a Principal,
    token_key: &'a ResourceKey,
    token_rv: ResourceVersion,
    token_record: &'a BootstrapTokenRecord,
    identity: &'a NodeIdentity,
    csr_pem: &'a str,
    csr_spki_sha256_hex: &'a str,
    enrollment_id: Uuid,
    poll_token_sha256_hex: String,
    now_unix: i64,
    /// Prior same-name/same-UID enrollments to CAS-retire as `Revoked` in the same txn.
    retirees: &'a [(ResourceKey, ResourceVersion, EnrollmentRecord)],
}

struct PreparedManualApproval {
    record: EnrollmentRecord,
    rv: ResourceVersion,
    identity: NodeIdentity,
    now_unix: i64,
}

struct ManualApprovalCommit<'a> {
    request_id: &'a str,
    actor: &'a Principal,
    record: &'a EnrollmentRecord,
    enrollment_rv: ResourceVersion,
    identity: &'a NodeIdentity,
    reason: &'a str,
    now_unix: i64,
}

/// Result of an administrator credential revocation (`ADR-028`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCredentialRevokeResult {
    pub node_name: String,
    pub revoked_serials: Vec<String>,
    pub revoked_at_unix: i64,
    pub operation_id: String,
    pub already_revoked: bool,
}

/// Create-only idempotency binding for `Idempotency-Key` (`ADR-028`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RevokeOperationRecord {
    operation_id: String,
    serial_hex: String,
    node_name: String,
    actor_subject: String,
    created_at_unix: i64,
}

struct RenewCommitContext<'a> {
    request_id: &'a str,
    actor: &'a Principal,
    session: &'a AuthenticatedNodeSession,
    record: &'a EnrollmentRecord,
    enrollment_key: &'a rustora_state::ResourceKey,
    enrollment_rv: ResourceVersion,
    csr_pem: &'a str,
    csr_spki_sha256_hex: &'a str,
    identity: &'a NodeIdentity,
    now_unix: i64,
    resource: &'a ResourceRef,
}

struct AuditInput<'a> {
    request_id: &'a str,
    stage: AuditStage,
    principal: Principal,
    action: Action,
    resource: ResourceRef,
    outcome: AuditOutcome,
    reason: String,
}

/// Authoritative control-plane service managing bootstrap tokens, atomic single-use
/// enrollment consumption, and certificate serial uniqueness in `etcd`.
#[derive(Debug, Clone)]
pub struct EnrollmentService {
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    ca: Arc<AuditedNodeCa>,
    audit_sink: Arc<dyn AuditSink>,
    policy: BootstrapTokenPolicy,
}

impl EnrollmentService {
    /// Constructs a validated [`EnrollmentService`], failing closed on invalid policy.
    pub fn new(
        store: Arc<dyn StateStore>,
        keyspace: Keyspace,
        ca: Arc<AuditedNodeCa>,
        audit_sink: Arc<dyn AuditSink>,
        policy: BootstrapTokenPolicy,
    ) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            store,
            keyspace,
            ca,
            audit_sink,
            policy,
        })
    }

    pub const fn policy(&self) -> BootstrapTokenPolicy {
        self.policy
    }

    pub fn bootstrap_token_key(&self, token_id: &str) -> Result<ResourceKey> {
        validate_bootstrap_token_id(token_id)?;
        self.keyspace.resource_key(
            SECURITY_API_GROUP,
            BOOTSTRAP_TOKENS_RESOURCE,
            None,
            token_id,
        )
    }

    pub fn enrollment_key(&self, enrollment_id: Uuid) -> Result<ResourceKey> {
        validate_node_uid_v4(enrollment_id)?;
        self.keyspace.resource_key(
            SECURITY_API_GROUP,
            ENROLLMENTS_RESOURCE,
            None,
            &enrollment_id.to_string(),
        )
    }

    pub fn issued_certificate_key(&self, serial_hex: &str) -> Result<ResourceKey> {
        validate_certificate_serial_hex(serial_hex)?;
        self.keyspace
            .resource_key(SECURITY_API_GROUP, ISSUED_CERTS_RESOURCE, None, serial_hex)
    }

    pub fn revocation_key(&self, serial_hex: &str) -> Result<ResourceKey> {
        validate_certificate_serial_hex(serial_hex)?;
        self.keyspace
            .resource_key(SECURITY_API_GROUP, REVOCATIONS_RESOURCE, None, serial_hex)
    }

    /// Creates a new single-use 256-bit bootstrap token, persisting ONLY its SHA-256 digest
    /// in `etcd` and emitting fail-closed audit events without logging raw secrets.
    pub async fn create_bootstrap_token(
        &self,
        request_id: &str,
        actor: Principal,
        req: &BootstrapTokenCreateRequest,
    ) -> Result<MintedBootstrapToken> {
        validate_request_id(request_id)?;
        let base_resource = security_resource(BOOTSTRAP_TOKENS_RESOURCE, None);

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Create,
            resource: base_resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: "bootstrap token creation requested".to_owned(),
        })
        .await?;

        let ttl_secs = match req.validate(&self.policy) {
            Ok(ttl) => ttl,
            Err(err) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Create,
                    resource: base_resource,
                    outcome: AuditOutcome::Denied,
                    reason: format!(
                        "bootstrap token policy validation failed: {}",
                        err.message()
                    ),
                })
                .await?;
                return Err(err);
            }
        };

        let now_unix = Timestamp::now().as_second();
        let ttl_i64 = i64::try_from(ttl_secs)
            .map_err(|_| RustoraError::invalid_argument("ttl_secs overflows i64"))?;
        let expires_at_unix = now_unix.saturating_add(ttl_i64);

        let (token_id, raw_token, secret_sha256_hex) = generate_bootstrap_token()?;
        let token_key = self.bootstrap_token_key(&token_id)?;
        let token_resource = security_resource(BOOTSTRAP_TOKENS_RESOURCE, Some(token_id.clone()));
        let record = build_new_token_record(
            &token_id,
            secret_sha256_hex,
            now_unix,
            expires_at_unix,
            &actor.subject,
            req,
        );
        let payload = serialize_json(&record, "bootstrap token record")?;

        let rv = match self
            .store
            .put(&token_key, payload, CompareAndSwap::MustNotExist)
            .await
        {
            Ok(rv) => rv,
            Err(err) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Create,
                    resource: token_resource,
                    outcome: AuditOutcome::Failed,
                    reason: format!("failed to persist bootstrap token: {}", err.message()),
                })
                .await?;
                return Err(err);
            }
        };

        // Fail closed: if completion audit fails, roll back the just-created token.
        let audit_res = self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor,
            action: Action::Create,
            resource: token_resource,
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "created bootstrap token token_id={token_id} expires_at={expires_at_unix} auto_approve_granted={} allowed_node={}",
                req.auto_approve,
                req.allowed_node_name.as_deref().unwrap_or("*")
            ),
        }).await;
        if let Err(audit_err) = audit_res {
            let _ = self.store.delete(&token_key, rv).await;
            return Err(audit_err);
        }

        Ok(MintedBootstrapToken {
            token_id,
            raw_token,
            expires_at_unix,
            allowed_node_name: req.allowed_node_name.clone(),
            auto_approve_granted: req.auto_approve,
        })
    }

    /// Revokes an unconsumed bootstrap token via optimistic CAS in `etcd` and audits the action.
    pub async fn revoke_bootstrap_token(
        &self,
        request_id: &str,
        actor: Principal,
        token_id: &str,
        reason: &str,
    ) -> Result<BootstrapTokenRecord> {
        validate_request_id(request_id)?;
        let sanitized_reason = validate_reason(reason)?;
        let token_key = self.bootstrap_token_key(token_id)?;
        let token_resource =
            security_resource(BOOTSTRAP_TOKENS_RESOURCE, Some(token_id.to_owned()));

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Update,
            resource: token_resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!("bootstrap token revocation requested for token_id={token_id}"),
        })
        .await?;

        let (mut record, rv) = self
            .load_token_for_revocation(request_id, &actor, &token_key, &token_resource, token_id)
            .await?;

        record.revoked = true;
        record.revoked_at_unix = Some(Timestamp::now().as_second());
        record.revoked_by = Some(sanitize_printable(&actor.subject, 128));
        record.revocation_reason = Some(sanitized_reason.clone());
        let payload = serialize_json(&record, "revoked bootstrap token")?;

        if let Err(err) = self
            .store
            .put(&token_key, payload, CompareAndSwap::ExpectedVersion(rv))
            .await
        {
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource: token_resource,
                outcome: AuditOutcome::Failed,
                reason: format!("bootstrap token revocation failed: {}", err.message()),
            })
            .await?;
            return Err(err);
        }

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor,
            action: Action::Update,
            resource: token_resource,
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "revoked bootstrap token token_id={token_id} reason={sanitized_reason}"
            ),
        })
        .await?;
        Ok(record)
    }

    /// Atomically consumes a single-use bootstrap token and persists the corresponding
    /// [`EnrollmentRecord`] in ONE `etcd` [`StateTransaction`].
    pub async fn consume_bootstrap_token_and_enroll(
        &self,
        request_id: &str,
        req: &EnrollmentSubmitRequest,
    ) -> Result<EnrollmentSubmitResponse> {
        validate_request_id(request_id)?;
        let safe_node_label = sanitize_printable(&req.node_name, 128);
        let worker_actor = Principal::new(
            format!("bootstrap:{safe_node_label}"),
            PrincipalKind::WorkerNode,
        );
        let base_resource = security_resource(ENROLLMENTS_RESOURCE, Some(safe_node_label));

        // Fail closed before touching etcd if the audit sink is unavailable.
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: worker_actor.clone(),
            action: Action::Create,
            resource: base_resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: "worker enrollment submission received".to_owned(),
        })
        .await?;

        let (token_key, token_rv, token_record, identity, spki_sha256) = self
            .validate_enrollment_submission(request_id, &worker_actor, &base_resource, req)
            .await?;

        self.commit_validated_enrollment(
            request_id,
            worker_actor,
            base_resource,
            &token_key,
            token_rv,
            &token_record,
            &identity,
            &req.csr_pem,
            &spki_sha256,
        )
        .await
    }

    /// Plans identity continuity, commits pending/auto-approved enrollment, audits or rolls back.
    #[allow(clippy::too_many_arguments)]
    async fn commit_validated_enrollment(
        &self,
        request_id: &str,
        worker_actor: Principal,
        base_resource: ResourceRef,
        token_key: &ResourceKey,
        token_rv: ResourceVersion,
        token_record: &BootstrapTokenRecord,
        identity: &NodeIdentity,
        csr_pem: &str,
        spki_sha256: &str,
    ) -> Result<EnrollmentSubmitResponse> {
        let now_unix = Timestamp::now().as_second();
        let retirees = match self.plan_node_identity_admission(identity, now_unix).await {
            Ok(r) => r,
            Err(err) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: worker_actor,
                    action: Action::Create,
                    resource: base_resource,
                    outcome: AuditOutcome::Denied,
                    reason: format!(
                        "re-enrollment identity continuity rejected: {}",
                        err.message()
                    ),
                })
                .await?;
                return Err(err);
            }
        };

        let auto_approve_effective =
            self.policy.allow_global_auto_approve && token_record.auto_approve_granted;
        let enrollment_id = Uuid::new_v4();
        let (raw_poll_token, poll_token_sha256_hex) = generate_poll_token(enrollment_id)?;
        let ctx = EnrollmentCommitContext {
            request_id,
            actor: &worker_actor,
            token_key,
            token_rv,
            token_record,
            identity,
            csr_pem,
            csr_spki_sha256_hex: spki_sha256,
            enrollment_id,
            poll_token_sha256_hex,
            now_unix,
            retirees: &retirees,
        };
        let commit_res = if auto_approve_effective {
            self.commit_auto_approved_enrollment(ctx).await
        } else {
            self.commit_pending_enrollment(ctx).await
        };

        let (enrollment, commit_rv) = match commit_res {
            Ok(pair) => pair,
            Err(err) => {
                let outcome = match err.code() {
                    ErrorCode::Conflict
                    | ErrorCode::AlreadyExists
                    | ErrorCode::PermissionDenied => AuditOutcome::Denied,
                    _ => AuditOutcome::Failed,
                };
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: worker_actor,
                    action: Action::Create,
                    resource: base_resource,
                    outcome,
                    reason: format!(
                        "token_id={} atomic enrollment transaction failed: {}",
                        token_record.token_id,
                        err.message()
                    ),
                })
                .await?;
                return Err(err);
            }
        };

        self.audit_enrollment_complete_or_rollback(
            request_id,
            worker_actor,
            token_key,
            token_record,
            &enrollment,
            commit_rv,
        )
        .await?;
        Ok(EnrollmentSubmitResponse {
            enrollment,
            raw_poll_token,
        })
    }

    async fn audit_enrollment_complete_or_rollback(
        &self,
        request_id: &str,
        worker_actor: Principal,
        token_key: &ResourceKey,
        original_token: &BootstrapTokenRecord,
        enrollment: &EnrollmentRecord,
        commit_rv: ResourceVersion,
    ) -> Result<()> {
        let complete_audit = self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: worker_actor,
            action: Action::Create,
            resource: security_resource(
                ENROLLMENTS_RESOURCE,
                Some(enrollment.enrollment_id.to_string()),
            ),
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "consumed token_id={} enrollment_id={} node_name={} node_uid={} state={:?} auto_approved={} serial={}",
                enrollment.token_id,
                enrollment.enrollment_id,
                enrollment.node_name,
                enrollment.node_uid,
                enrollment.state,
                enrollment.auto_approve_effective,
                enrollment.issued_serial_hex.as_deref().unwrap_or("none"),
            ),
        }).await;
        if let Err(audit_err) = complete_audit {
            // Fail closed:
            // - Pending (no cert): roll back token + delete enrollment.
            // - Issued (cert committed): transition to IssuedPendingAudit WITHOUT deleting
            //   issuedcertificates/<serial> and WITHOUT returning certificate material. An
            //   authorized administrator must later call recover_issuance_audit (never reuse serial).
            if enrollment.state == EnrollmentState::Pending {
                let _ = self
                    .rollback_pending_enrollment(
                        token_key,
                        original_token,
                        enrollment.enrollment_id,
                        commit_rv,
                    )
                    .await;
            } else if enrollment.state == EnrollmentState::Issued {
                let _ = self.mark_issued_pending_audit(enrollment, commit_rv).await;
            }
            return Err(audit_err);
        }
        Ok(())
    }

    async fn mark_issued_pending_audit(
        &self,
        enrollment: &EnrollmentRecord,
        commit_rv: ResourceVersion,
    ) -> Result<ResourceVersion> {
        let enrollment_key = self.enrollment_key(enrollment.enrollment_id)?;
        let mut pending_audit = enrollment.clone();
        pending_audit.state = EnrollmentState::IssuedPendingAudit;
        pending_audit.updated_at_unix = Timestamp::now().as_second();
        let txn = StateTransaction {
            conditions: vec![StateTxnCondition::ModRevisionEquals {
                key: enrollment_key.clone(),
                revision: commit_rv,
            }],
            operations: vec![StateTxnOp::Put {
                key: enrollment_key,
                payload: serialize_json(&pending_audit, "issued-pending-audit enrollment")?,
            }],
        };
        self.store.transact(txn).await
    }

    /// Reads an authoritative [`BootstrapTokenRecord`] from `etcd` by `token_id`.
    pub async fn get_token_record(&self, token_id: &str) -> Result<Option<BootstrapTokenRecord>> {
        let key = self.bootstrap_token_key(token_id)?;
        let Some(stored) = self.store.get(&key).await? else {
            return Ok(None);
        };
        Ok(Some(deserialize_json(
            &stored.payload,
            "bootstrap token record",
        )?))
    }

    /// Reads an authoritative [`EnrollmentRecord`] from `etcd` by `enrollment_id`.
    pub async fn get_enrollment_record(
        &self,
        enrollment_id: Uuid,
    ) -> Result<Option<EnrollmentRecord>> {
        let key = self.enrollment_key(enrollment_id)?;
        let Some(stored) = self.store.get(&key).await? else {
            return Ok(None);
        };
        Ok(Some(deserialize_json(
            &stored.payload,
            "enrollment record",
        )?))
    }

    /// Reads an authoritative [`IssuedCertificateRecord`] from `etcd` by `serial_hex`.
    pub async fn get_issued_certificate_record(
        &self,
        serial_hex: &str,
    ) -> Result<Option<IssuedCertificateRecord>> {
        let key = self.issued_certificate_key(serial_hex)?;
        let Some(stored) = self.store.get(&key).await? else {
            return Ok(None);
        };
        Ok(Some(deserialize_json(
            &stored.payload,
            "issued certificate record",
        )?))
    }

    /// Gate 2C.5 WP3: point-get certificate revocation object by serial.
    ///
    /// Presence of the key is the authoritative revoked signal (create-only collision domain
    /// shared with issued-certificate uniqueness). A successful read returning `None` means
    /// not revoked. Transport/timeout/decode failures must be treated as unavailable by callers.
    pub async fn get_revocation_payload(&self, serial_hex: &str) -> Result<Option<Vec<u8>>> {
        let key = self.revocation_key(serial_hex)?;
        Ok(self.store.get(&key).await?.map(|stored| stored.payload))
    }

    /// Lists all persisted enrollment records under the security keyspace.
    pub async fn list_enrollment_records(&self, limit: usize) -> Result<Vec<EnrollmentRecord>> {
        Ok(self
            .list_enrollment_records_versioned(limit)
            .await?
            .into_iter()
            .map(|(_, _, record)| record)
            .collect())
    }

    async fn list_enrollment_records_versioned(
        &self,
        limit: usize,
    ) -> Result<Vec<(ResourceKey, ResourceVersion, EnrollmentRecord)>> {
        let prefix =
            self.keyspace
                .collection_prefix(SECURITY_API_GROUP, ENROLLMENTS_RESOURCE, None)?;
        let (objects, _) = self.store.list(&prefix, limit).await?;
        let mut records = Vec::with_capacity(objects.len());
        for obj in objects {
            let record: EnrollmentRecord = deserialize_json(&obj.payload, "enrollment record")?;
            let key = self.enrollment_key(record.enrollment_id)?;
            records.push((key, obj.resource_version, record));
        }
        Ok(records)
    }

    /// Gate 2C.6.6 — admit bootstrap re-enrollment while preserving node UID continuity.
    ///
    /// - Different `node_uid` with a live (unexpired Issued) enrollment for the same name ⇒ conflict.
    /// - Same `node_uid` with a live enrollment ⇒ conflict (revoke or wait for expiry).
    /// - Same `node_uid` with recoverable enrollments ⇒ return them for atomic retirement.
    async fn plan_node_identity_admission(
        &self,
        identity: &NodeIdentity,
        now_unix: i64,
    ) -> Result<Vec<(ResourceKey, ResourceVersion, EnrollmentRecord)>> {
        let existing = self.list_enrollment_records_versioned(10_000).await?;
        let mut retirees = Vec::new();
        for (key, rv, record) in existing {
            if record.node_name != identity.node_name() {
                continue;
            }
            match record.state {
                EnrollmentState::Pending if !record.is_pending_expired(now_unix) => {
                    return Err(RustoraError::conflict(format!(
                        "node '{}' already has a pending enrollment; concurrent recovery is rejected",
                        identity.node_name()
                    )));
                }
                EnrollmentState::Issued | EnrollmentState::IssuedPendingAudit => {
                    if record.node_uid != identity.node_uid() {
                        // Name is bound to another UID until admin revoke (even if leaf expired).
                        return Err(RustoraError::conflict(format!(
                            "node name '{}' is bound to a different node_uid; administrator revoke is required before reassignment",
                            identity.node_name()
                        )));
                    }
                    if record.is_recoverable_for_bootstrap_reenroll(now_unix) {
                        retirees.push((key, rv, record));
                    } else {
                        return Err(RustoraError::conflict(format!(
                            "node '{}' already has an active unexpired enrollment; renew or revoke before re-enrollment",
                            identity.node_name()
                        )));
                    }
                }
                // Revoked/Rejected and expired Pending do not block recovery. Foreign UID
                // reassignment of a still-Issued name is rejected above until admin revoke.
                EnrollmentState::Revoked | EnrollmentState::Rejected | EnrollmentState::Pending => {
                }
            }
        }
        Ok(retirees)
    }

    /// OIDC-authenticated administrative list of enrollments (CSR PEM retained for inspection).
    pub async fn list_enrollments_for_admin(
        &self,
        request_id: &str,
        actor: Principal,
        limit: usize,
    ) -> Result<Vec<EnrollmentRecord>> {
        validate_request_id(request_id)?;
        let resource = security_resource(ENROLLMENTS_RESOURCE, None);
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::List,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: "admin enrollment list requested".to_owned(),
        })
        .await?;
        let records = self.list_enrollment_records(limit).await?;
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor,
            action: Action::List,
            resource,
            outcome: AuditOutcome::Allowed,
            reason: format!("listed {} enrollment records", records.len()),
        })
        .await?;
        Ok(records)
    }

    /// OIDC-authenticated administrative inspection of a single enrollment.
    pub async fn inspect_enrollment_for_admin(
        &self,
        request_id: &str,
        actor: Principal,
        enrollment_id: Uuid,
    ) -> Result<EnrollmentRecord> {
        validate_request_id(request_id)?;
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Get,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!("admin enrollment inspection requested for {enrollment_id}"),
        })
        .await?;
        let Some(record) = self.get_enrollment_record(enrollment_id).await? else {
            let err = RustoraError::not_found(format!("enrollment '{enrollment_id}' not found"));
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Get,
                resource,
                outcome: AuditOutcome::Denied,
                reason: err.message().to_owned(),
            })
            .await?;
            return Err(err);
        };
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor,
            action: Action::Get,
            resource,
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "inspected enrollment_id={enrollment_id} state={:?} node_name={}",
                record.state, record.node_name
            ),
        })
        .await?;
        Ok(record)
    }

    /// Secure worker enrollment-result retrieval using the single-use-scoped poll token.
    ///
    /// Certificate material is returned ONLY for fully audited `Issued` enrollments.
    /// `IssuedPendingAudit` enrollments expose state without certificate PEMs until recovery.
    #[allow(clippy::too_many_lines)]
    pub async fn get_enrollment_with_poll_token(
        &self,
        request_id: &str,
        raw_poll_token: &Redacted<String>,
        enrollment_id: Uuid,
    ) -> Result<EnrollmentPollView> {
        validate_request_id(request_id)?;
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));
        let worker_actor =
            Principal::new(format!("poll:{enrollment_id}"), PrincipalKind::WorkerNode);
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: worker_actor.clone(),
            action: Action::Get,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: "worker enrollment poll requested".to_owned(),
        })
        .await?;

        let parsed = match parse_poll_token(raw_poll_token.expose_secret()) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.audit_denied_action(
                    request_id,
                    &worker_actor,
                    Action::Get,
                    &resource,
                    "malformed poll token rejected",
                )
                .await?;
                return Err(err);
            }
        };
        if parsed.enrollment_id != enrollment_id {
            self.audit_denied_action(
                request_id,
                &worker_actor,
                Action::Get,
                &resource,
                "poll token enrollment_id mismatch",
            )
            .await?;
            return Err(RustoraError::unauthenticated(
                "invalid poll token credentials",
            ));
        }

        let Some(record) = self.get_enrollment_record(enrollment_id).await? else {
            // Dummy constant-time compare to avoid enrollment_id existence timing oracle.
            let _ = verify_token_secret_constant_time(
                parsed.secret.expose_secret(),
                DUMMY_SHA256_ZERO_HEX,
            );
            self.audit_denied_action(
                request_id,
                &worker_actor,
                Action::Get,
                &resource,
                "enrollment lookup failed for poll token",
            )
            .await?;
            return Err(RustoraError::unauthenticated(
                "invalid poll token credentials",
            ));
        };

        if !verify_token_secret_constant_time(
            parsed.secret.expose_secret(),
            &record.poll_token_sha256_hex,
        ) {
            self.audit_denied_action(
                request_id,
                &worker_actor,
                Action::Get,
                &resource,
                "poll token digest mismatch",
            )
            .await?;
            return Err(RustoraError::unauthenticated(
                "invalid poll token credentials",
            ));
        }

        // Rejected enrollments invalidate further polling credentials.
        if record.state == EnrollmentState::Rejected {
            self.audit_denied_action(
                request_id,
                &worker_actor,
                Action::Get,
                &resource,
                "poll token rejected because enrollment was rejected",
            )
            .await?;
            return Err(RustoraError::permission_denied(
                "enrollment was rejected; poll token is no longer valid",
            ));
        }

        let view = record.to_poll_view();
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: worker_actor,
            action: Action::Get,
            resource,
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "poll succeeded enrollment_id={enrollment_id} state={:?} cert_exposed={}",
                view.state,
                view.issued_cert_chain_pem.is_some()
            ),
        })
        .await?;
        Ok(view)
    }

    /// Manually approves a `Pending` enrollment, issuing a certificate through [`AuditedNodeCa`]
    /// and committing `Pending -> Issued` (+ unique serial registry) in ONE atomic `etcd` txn.
    pub async fn approve_enrollment(
        &self,
        request_id: &str,
        actor: Principal,
        enrollment_id: Uuid,
        decision: &EnrollmentDecisionRequest,
    ) -> Result<EnrollmentRecord> {
        validate_request_id(request_id)?;
        let reason = optional_reason(decision.reason.as_deref())?
            .unwrap_or_else(|| "manual administrative approval".to_owned());
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Approve,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!("enrollment approval requested for {enrollment_id}"),
        })
        .await?;

        let prepared = match self
            .prepare_manual_approval(request_id, &actor, enrollment_id)
            .await
        {
            Ok(prepared) => prepared,
            Err(err) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Approve,
                    resource,
                    outcome: AuditOutcome::Denied,
                    reason: err.message().to_owned(),
                })
                .await?;
                return Err(err);
            }
        };

        let approve_res = self
            .commit_manual_approval(ManualApprovalCommit {
                request_id,
                actor: &actor,
                record: &prepared.record,
                enrollment_rv: prepared.rv,
                identity: &prepared.identity,
                reason: &reason,
                now_unix: prepared.now_unix,
            })
            .await;

        self.finalize_manual_approval(request_id, actor, resource, enrollment_id, approve_res)
            .await
    }

    async fn prepare_manual_approval(
        &self,
        request_id: &str,
        actor: &Principal,
        enrollment_id: Uuid,
    ) -> Result<PreparedManualApproval> {
        let (record, rv) = self
            .load_enrollment_for_transition(request_id, actor, Action::Approve, enrollment_id)
            .await?;
        let now_unix = Timestamp::now().as_second();
        record.assert_approvable(now_unix)?;
        let identity = NodeIdentity::new(&record.node_name, record.node_uid)?;
        validate_node_csr(&record.csr_pem, &identity)?;
        Ok(PreparedManualApproval {
            record,
            rv,
            identity,
            now_unix,
        })
    }

    async fn finalize_manual_approval(
        &self,
        request_id: &str,
        actor: Principal,
        resource: ResourceRef,
        enrollment_id: Uuid,
        approve_res: Result<(EnrollmentRecord, ResourceVersion)>,
    ) -> Result<EnrollmentRecord> {
        match approve_res {
            Ok((enrollment, commit_rv)) => {
                let audit_res = self
                    .emit_audit(AuditInput {
                        request_id,
                        stage: AuditStage::ResponseComplete,
                        principal: actor,
                        action: Action::Approve,
                        resource,
                        outcome: AuditOutcome::Allowed,
                        reason: format!(
                            "approved enrollment_id={enrollment_id} node_name={} serial={}",
                            enrollment.node_name,
                            enrollment.issued_serial_hex.as_deref().unwrap_or("none")
                        ),
                    })
                    .await;
                if let Err(audit_err) = audit_res {
                    let _ = self.mark_issued_pending_audit(&enrollment, commit_rv).await;
                    return Err(audit_err);
                }
                Ok(enrollment)
            }
            Err(err) => {
                let outcome = match err.code() {
                    ErrorCode::Conflict
                    | ErrorCode::AlreadyExists
                    | ErrorCode::FailedPrecondition
                    | ErrorCode::PermissionDenied => AuditOutcome::Denied,
                    _ => AuditOutcome::Failed,
                };
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Approve,
                    resource,
                    outcome,
                    reason: format!(
                        "enrollment_id={enrollment_id} approval failed: {}",
                        err.message()
                    ),
                })
                .await?;
                Err(err)
            }
        }
    }

    /// Manually rejects a `Pending` enrollment (`Pending -> Rejected`) via optimistic CAS.
    pub async fn reject_enrollment(
        &self,
        request_id: &str,
        actor: Principal,
        enrollment_id: Uuid,
        decision: &EnrollmentDecisionRequest,
    ) -> Result<EnrollmentRecord> {
        validate_request_id(request_id)?;
        let reason = required_reason(decision.reason.as_deref())?;
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Reject,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!("enrollment rejection requested for {enrollment_id}"),
        })
        .await?;

        let (mut record, rv) = self
            .load_enrollment_for_transition(request_id, &actor, Action::Reject, enrollment_id)
            .await?;
        if let Err(err) = record.assert_rejectable() {
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Reject,
                resource,
                outcome: AuditOutcome::Denied,
                reason: err.message().to_owned(),
            })
            .await?;
            return Err(err);
        }

        let now_unix = Timestamp::now().as_second();
        record.state = EnrollmentState::Rejected;
        record.updated_at_unix = now_unix;
        record.decision_by = Some(sanitize_printable(&actor.subject, 128));
        record.decision_reason = Some(reason.clone());
        // Wipe CSR payload after rejection to reduce long-term exposure of unused public keys.
        record.csr_pem.clear();
        let enrollment_key = self.enrollment_key(enrollment_id)?;
        let payload = serialize_json(&record, "rejected enrollment")?;

        if let Err(err) = self
            .store
            .put(
                &enrollment_key,
                payload,
                CompareAndSwap::ExpectedVersion(rv),
            )
            .await
        {
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Reject,
                resource,
                outcome: AuditOutcome::Failed,
                reason: format!("reject CAS failed: {}", err.message()),
            })
            .await?;
            return Err(err);
        }

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor,
            action: Action::Reject,
            resource,
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "rejected enrollment_id={enrollment_id} node_name={} reason={reason}",
                record.node_name
            ),
        })
        .await?;
        Ok(record)
    }

    /// Authorized recovery for `IssuedPendingAudit`: re-emits the missing audit record and
    /// transitions to `Issued` WITHOUT reissuing or reusing a different certificate serial.
    pub async fn recover_issuance_audit(
        &self,
        request_id: &str,
        actor: Principal,
        enrollment_id: Uuid,
        decision: &EnrollmentDecisionRequest,
    ) -> Result<EnrollmentRecord> {
        validate_request_id(request_id)?;
        let reason = optional_reason(decision.reason.as_deref())?
            .unwrap_or_else(|| "authorized issuance audit recovery".to_owned());
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Update,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!("issuance audit recovery requested for {enrollment_id}"),
        })
        .await?;

        let (record, rv) = self
            .load_enrollment_for_transition(request_id, &actor, Action::Update, enrollment_id)
            .await?;
        if let Err(err) = record.assert_recoverable_issuance_audit() {
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Denied,
                reason: err.message().to_owned(),
            })
            .await?;
            return Err(err);
        }

        // Re-emit the originally missing issuance audit BEFORE flipping state to Issued.
        let serial = record
            .issued_serial_hex
            .as_deref()
            .ok_or_else(|| RustoraError::internal("missing serial on IssuedPendingAudit"))?;
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor.clone(),
            action: Action::Approve,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "recovered issuance audit enrollment_id={enrollment_id} node_name={} serial={serial} recovery_reason={reason}",
                record.node_name
            ),
        }).await?;

        let mut recovered = record.clone();
        recovered.state = EnrollmentState::Issued;
        recovered.updated_at_unix = Timestamp::now().as_second();
        recovered.decision_by = Some(sanitize_printable(&actor.subject, 128));
        recovered.decision_reason = Some(format!(
            "{}; audit recovered by {}",
            record
                .decision_reason
                .as_deref()
                .unwrap_or("certificate previously issued"),
            sanitize_printable(&actor.subject, 128)
        ));
        let enrollment_key = self.enrollment_key(enrollment_id)?;
        let payload = serialize_json(&recovered, "recovered enrollment")?;
        if let Err(err) = self
            .store
            .put(
                &enrollment_key,
                payload,
                CompareAndSwap::ExpectedVersion(rv),
            )
            .await
        {
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Failed,
                reason: format!("issuance audit recovery CAS failed: {}", err.message()),
            })
            .await?;
            return Err(err);
        }

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor,
            action: Action::Update,
            resource,
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "issuance audit recovered enrollment_id={enrollment_id} serial={serial}"
            ),
        })
        .await?;
        Ok(recovered)
    }

    /// Idempotent delivery of the worker's current issued public certificate material.
    ///
    /// Authenticated session identity is authoritative. Also performs timer-only grace
    /// supersession when due (`ADR-026` OVERLAP-01 / ADR-027).
    #[allow(clippy::too_many_lines)]
    pub async fn deliver_current_credentials(
        &self,
        request_id: &str,
        session: &AuthenticatedNodeSession,
    ) -> Result<EnrollmentRecord> {
        validate_request_id(request_id)?;
        let actor = session.principal().clone();
        let enrollment_id = session.enrollment_id();
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Get,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "credential delivery requested enrollment_id={enrollment_id} presenting_serial={}",
                session.serial_hex()
            ),
        })
        .await?;

        let _ = self
            .complete_rotation_grace_if_due(request_id, enrollment_id)
            .await?;

        let Some(record) = self.get_enrollment_record(enrollment_id).await? else {
            let err = RustoraError::unauthenticated("enrollment missing for authenticated session");
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Get,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "credential delivery denied: enrollment missing".to_owned(),
            })
            .await?;
            return Err(err);
        };

        if record.node_uid != session.node_uid() || record.node_name != session.node_name() {
            let err = RustoraError::permission_denied(
                "authenticated session identity does not match enrollment record",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Get,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "credential delivery denied: identity mismatch".to_owned(),
            })
            .await?;
            return Err(err);
        }

        let now_unix = Timestamp::now().as_second();
        if !record.accepts_serial_for_mtls(session.serial_hex(), now_unix) {
            let err = RustoraError::unauthenticated(
                "presenting certificate is not eligible for credential delivery",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Get,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "credential delivery denied: serial not eligible".to_owned(),
            })
            .await?;
            return Err(err);
        }

        if !record.state.exposes_certificate_material()
            || record.issued_cert_chain_pem.is_none()
            || record.issued_ca_bundle_pem.is_none()
        {
            let err = RustoraError::failed_precondition(
                "issued certificate material is not available for delivery",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Get,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "credential delivery denied: material withheld".to_owned(),
            })
            .await?;
            return Err(err);
        }

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor,
            action: Action::Get,
            resource,
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "credential delivery succeeded enrollment_id={enrollment_id} serial={} rotation_generation={}",
                record.issued_serial_hex.as_deref().unwrap_or("none"),
                record.rotation_generation
            ),
        }).await?;
        Ok(record)
    }

    /// Timer-only grace completion: when `now >= previous_serial_valid_until_unix`, create-only
    /// revoke the previous serial and clear previous_* fields (`OVERLAP-01` / ADR-027).
    ///
    /// Idempotent: already-cleared previous or already-revoked serial succeeds without overwrite.
    #[allow(clippy::too_many_lines)]
    pub async fn complete_rotation_grace_if_due(
        &self,
        request_id: &str,
        enrollment_id: Uuid,
    ) -> Result<EnrollmentRecord> {
        validate_request_id(request_id)?;
        let enrollment_key = self.enrollment_key(enrollment_id)?;
        let Some(stored) = self.store.get(&enrollment_key).await? else {
            return Err(RustoraError::not_found(format!(
                "enrollment '{enrollment_id}' not found"
            )));
        };
        let mut record: EnrollmentRecord = deserialize_json(&stored.payload, "enrollment record")?;
        let now_unix = Timestamp::now().as_second();
        if !record.previous_grace_elapsed(now_unix) {
            return Ok(record);
        }
        let previous_serial = record
            .previous_serial_hex
            .clone()
            .ok_or_else(|| RustoraError::internal("previous grace elapsed without serial"))?;

        let system = Principal::new(
            "system:rotation-grace",
            PrincipalKind::ControlPlaneComponent,
        );
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: system.clone(),
            action: Action::Update,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "rotation grace deadline reached enrollment_id={enrollment_id} previous_serial={previous_serial} generation={}",
                record.rotation_generation
            ),
        }).await?;

        let rev_key = self.revocation_key(&previous_serial)?;
        let rev_record = RevocationRecord::rotation_grace_superseded(
            previous_serial.clone(),
            now_unix,
            enrollment_id,
            record.node_uid,
            record.rotation_generation,
        );
        record.previous_serial_hex = None;
        record.previous_serial_valid_until_unix = None;
        record.updated_at_unix = now_unix;

        let txn = StateTransaction {
            conditions: vec![
                StateTxnCondition::ModRevisionEquals {
                    key: enrollment_key.clone(),
                    revision: stored.resource_version,
                },
                StateTxnCondition::KeyNotExists(rev_key.clone()),
            ],
            operations: vec![
                StateTxnOp::Put {
                    key: enrollment_key.clone(),
                    payload: serialize_json(&record, "grace-cleared enrollment")?,
                },
                StateTxnOp::Put {
                    key: rev_key.clone(),
                    payload: serialize_json(&rev_record, "grace supersession revocation")?,
                },
            ],
        };

        match self.store.transact(txn).await {
            Ok(_) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: system,
                    action: Action::Update,
                    resource,
                    outcome: AuditOutcome::Allowed,
                    reason: format!(
                        "previous certificate superseded serial={previous_serial} enrollment_id={enrollment_id}"
                    ),
                }).await?;
                Ok(record)
            }
            Err(err)
                if err.code() == ErrorCode::Conflict || err.code() == ErrorCode::AlreadyExists =>
            {
                // Concurrent grace completion or revocation already present: re-read and clear.
                let Some(latest) = self.store.get(&enrollment_key).await? else {
                    return Err(RustoraError::not_found(format!(
                        "enrollment '{enrollment_id}' disappeared during grace completion"
                    )));
                };
                let mut latest_record: EnrollmentRecord =
                    deserialize_json(&latest.payload, "enrollment record")?;
                if latest_record.previous_serial_hex.as_deref() == Some(previous_serial.as_str()) {
                    latest_record.previous_serial_hex = None;
                    latest_record.previous_serial_valid_until_unix = None;
                    latest_record.updated_at_unix = now_unix;
                    let _ = self
                        .store
                        .put(
                            &enrollment_key,
                            serialize_json(&latest_record, "grace-cleared enrollment retry")?,
                            CompareAndSwap::ExpectedVersion(latest.resource_version),
                        )
                        .await;
                }
                // Ensure revocation exists (create-only); ignore conflict if already present.
                let _ = self
                    .store
                    .transact(StateTransaction {
                        conditions: vec![StateTxnCondition::KeyNotExists(rev_key.clone())],
                        operations: vec![StateTxnOp::Put {
                            key: rev_key,
                            payload: serialize_json(
                                &rev_record,
                                "grace supersession revocation retry",
                            )?,
                        }],
                    })
                    .await;
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: system,
                    action: Action::Update,
                    resource,
                    outcome: AuditOutcome::Allowed,
                    reason: format!(
                        "previous certificate supersession idempotent serial={previous_serial}"
                    ),
                })
                .await?;
                let final_record = self
                    .get_enrollment_record(enrollment_id)
                    .await?
                    .ok_or_else(|| RustoraError::not_found("enrollment missing after grace"))?;
                Ok(final_record)
            }
            Err(err) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: system,
                    action: Action::Update,
                    resource,
                    outcome: AuditOutcome::Failed,
                    reason: format!("rotation grace supersession failed: {}", err.message()),
                })
                .await?;
                Err(err)
            }
        }
    }

    /// Administrator Bearer revocation of a worker certificate serial (`ADR-028` / WP 2C.6.4).
    ///
    /// Authz for `Action::Revoke` is enforced by the HTTP layer. This method binds identity from
    /// the authenticated principal + authoritative issued-certificate record only.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub async fn revoke_node_credentials(
        &self,
        request_id: &str,
        actor: Principal,
        node_name: &str,
        serial_hex: &str,
        reason_code: RevocationReasonCode,
        reason_detail: Option<&str>,
        revoke_previous_in_grace: bool,
        operation_id: &str,
    ) -> Result<NodeCredentialRevokeResult> {
        validate_request_id(request_id)?;
        validate_revocation_operation_id(operation_id)?;
        if !reason_code.is_admin_selectable() {
            return Err(RustoraError::invalid_argument(
                "reasonCode RotatedSuperseded is not selectable via the administrator API",
            ));
        }
        validate_certificate_serial_hex(serial_hex)?;
        validate_rfc1123_node_name(node_name)?;

        let force_previous = reason_code.forces_previous_in_grace_revoke();
        let revoke_previous = force_previous || revoke_previous_in_grace;
        let source = RevocationSource::from_admin_reason(reason_code);
        let detail = match reason_code {
            RevocationReasonCode::Other => {
                let Some(raw) = reason_detail.map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(RustoraError::invalid_argument(
                        "reasonDetail is required when reasonCode is Other",
                    ));
                };
                optional_reason(Some(raw))?
            }
            _ => optional_reason(reason_detail)?,
        };

        let resource = security_resource(NODE_CREDENTIALS_RESOURCE, Some(node_name.to_owned()));
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Revoke,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "credential revocation requested node={node_name} serial={serial_hex} reason={reason_code:?} source={source:?} operation_id={operation_id}"
            ),
        }).await?;

        // Idempotency index: same operationId with a different serial ⇒ conflict.
        let op_key = self.revoke_operation_key(operation_id)?;
        if let Some(existing_op) = self.store.get(&op_key).await? {
            let bound: RevokeOperationRecord =
                deserialize_json(&existing_op.payload, "revoke operation record")?;
            if bound.serial_hex != serial_hex || bound.node_name != node_name {
                let err = RustoraError::conflict(
                    "Idempotency-Key was already used for a different revocation operation",
                );
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Revoke,
                    resource,
                    outcome: AuditOutcome::Denied,
                    reason: format!(
                        "idempotency conflict operation_id={operation_id} existing_serial={}",
                        bound.serial_hex
                    ),
                })
                .await?;
                return Err(err);
            }
        }

        let Some(issued) = self.get_issued_certificate_record(serial_hex).await? else {
            let err = RustoraError::not_found(format!(
                "issued certificate serial '{serial_hex}' not found"
            ));
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Revoke,
                resource,
                outcome: AuditOutcome::Denied,
                reason: err.message().to_owned(),
            })
            .await?;
            return Err(err);
        };
        if issued.node_name != node_name {
            let err = RustoraError::permission_denied(
                "certificate serial does not belong to the path node name",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Revoke,
                resource,
                outcome: AuditOutcome::Denied,
                reason: format!(
                    "serial/node mismatch serial={serial_hex} path={node_name} issued_node={}",
                    issued.node_name
                ),
            })
            .await?;
            return Err(err);
        }

        let rev_key = self.revocation_key(serial_hex)?;
        if let Some(existing) = self.store.get(&rev_key).await? {
            // Authn authority is key presence; do not mutate. Typed decode is best-effort for audit.
            let _ = parse_revocation_record_payload(&existing.payload);
            let result = NodeCredentialRevokeResult {
                node_name: node_name.to_owned(),
                revoked_serials: vec![serial_hex.to_owned()],
                revoked_at_unix: Timestamp::now().as_second(),
                operation_id: operation_id.to_owned(),
                already_revoked: true,
            };
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Revoke,
                resource,
                outcome: AuditOutcome::Allowed,
                reason: format!(
                    "duplicate idempotent revocation serial={serial_hex} operation_id={operation_id}"
                ),
            }).await?;
            return Ok(result);
        }

        let enrollment = self
            .get_enrollment_record(issued.enrollment_id)
            .await?
            .ok_or_else(|| {
                RustoraError::failed_precondition(format!(
                    "enrollment '{}' missing for issued certificate",
                    issued.enrollment_id
                ))
            })?;
        if enrollment.node_uid != issued.node_uid || enrollment.node_name != issued.node_name {
            return Err(RustoraError::failed_precondition(
                "enrollment identity does not match issued certificate record",
            ));
        }

        let now_unix = Timestamp::now().as_second();
        let primary = AdminRevocationRecord {
            schema_version: REVOCATION_RECORD_SCHEMA_VERSION_V2,
            serial_hex: serial_hex.to_owned(),
            node_name: issued.node_name.clone(),
            node_uid: issued.node_uid,
            enrollment_id: issued.enrollment_id,
            issuer_serial_hex: issued.issuer_serial_hex.clone(),
            spki_sha256_hex: issued.spki_sha256_hex.clone(),
            revoked_at_unix: now_unix,
            revoked_by: sanitize_printable(&actor.subject, 128),
            revoked_by_kind: actor.kind,
            reason_code,
            reason_detail: detail.clone(),
            source,
            operation_id: operation_id.to_owned(),
            rotation_generation: Some(enrollment.rotation_generation),
        };
        primary.validate()?;

        let mut revoked_serials = vec![serial_hex.to_owned()];
        let mut previous_to_revoke: Option<(String, AdminRevocationRecord)> = None;
        if revoke_previous
            && let Some(prev) = enrollment.previous_serial_hex.clone()
            && prev != serial_hex
        {
            let prev_key = self.revocation_key(&prev)?;
            if self.store.get(&prev_key).await?.is_none() {
                let Some(prev_iss) = self.get_issued_certificate_record(&prev).await? else {
                    return Err(RustoraError::failed_precondition(
                        "previous grace serial lacks issued-certificate record; cannot bind SPKI",
                    ));
                };
                if prev_iss.node_uid != issued.node_uid {
                    return Err(RustoraError::failed_precondition(
                        "previous grace serial belongs to a different node",
                    ));
                }
                let prev_record = AdminRevocationRecord {
                    schema_version: REVOCATION_RECORD_SCHEMA_VERSION_V2,
                    serial_hex: prev.clone(),
                    node_name: prev_iss.node_name,
                    node_uid: prev_iss.node_uid,
                    enrollment_id: prev_iss.enrollment_id,
                    issuer_serial_hex: prev_iss.issuer_serial_hex,
                    spki_sha256_hex: prev_iss.spki_sha256_hex,
                    revoked_at_unix: now_unix,
                    revoked_by: sanitize_printable(&actor.subject, 128),
                    revoked_by_kind: actor.kind,
                    reason_code,
                    reason_detail: detail.clone(),
                    source,
                    operation_id: format!("{operation_id}:previous"),
                    rotation_generation: Some(enrollment.rotation_generation),
                };
                prev_record.validate()?;
                previous_to_revoke = Some((prev, prev_record));
            } else if !revoked_serials.contains(&prev) {
                revoked_serials.push(prev);
            }
        }

        let enrollment_key = self.enrollment_key(enrollment.enrollment_id)?;
        let stored_enroll = self.store.get(&enrollment_key).await?.ok_or_else(|| {
            RustoraError::not_found(format!(
                "enrollment '{}' not found during revoke",
                enrollment.enrollment_id
            ))
        })?;
        let enroll_rv = stored_enroll.resource_version;
        let mut updated = enrollment.clone();
        let previous_revoked_now = previous_to_revoke.is_some()
            || updated
                .previous_serial_hex
                .as_ref()
                .is_some_and(|p| revoked_serials.iter().any(|s| s == p));
        if previous_revoked_now {
            updated.previous_serial_hex = None;
            updated.previous_serial_valid_until_unix = None;
        }
        let active_revoked = updated.issued_serial_hex.as_deref() == Some(serial_hex)
            || updated.issued_serial_hex.as_ref().is_some_and(|s| {
                // already in revoked_serials from prior ops
                revoked_serials.iter().any(|r| r == s)
            });
        if active_revoked && updated.previous_serial_hex.is_none() {
            updated.state = EnrollmentState::Revoked;
        }
        updated.updated_at_unix = now_unix;

        let op_record = RevokeOperationRecord {
            operation_id: operation_id.to_owned(),
            serial_hex: serial_hex.to_owned(),
            node_name: node_name.to_owned(),
            actor_subject: sanitize_printable(&actor.subject, 128),
            created_at_unix: now_unix,
        };

        let mut conditions = vec![
            StateTxnCondition::KeyNotExists(rev_key.clone()),
            StateTxnCondition::ModRevisionEquals {
                key: enrollment_key.clone(),
                revision: enroll_rv,
            },
        ];
        let mut operations = vec![
            StateTxnOp::Put {
                key: rev_key.clone(),
                payload: serialize_json(&primary, "admin revocation v2")?,
            },
            StateTxnOp::Put {
                key: enrollment_key.clone(),
                payload: serialize_json(&updated, "enrollment after revoke")?,
            },
        ];
        if self.store.get(&op_key).await?.is_none() {
            conditions.push(StateTxnCondition::KeyNotExists(op_key.clone()));
            operations.push(StateTxnOp::Put {
                key: op_key.clone(),
                payload: serialize_json(&op_record, "revoke operation idempotency")?,
            });
        }
        if let Some((prev, prev_rec)) = &previous_to_revoke {
            let prev_key = self.revocation_key(prev)?;
            conditions.push(StateTxnCondition::KeyNotExists(prev_key.clone()));
            operations.push(StateTxnOp::Put {
                key: prev_key,
                payload: serialize_json(prev_rec, "previous serial admin revocation v2")?,
            });
            revoked_serials.push(prev.clone());
        }

        match self
            .store
            .transact(StateTransaction {
                conditions,
                operations,
            })
            .await
        {
            Ok(_) => {
                let emergency_note = if force_previous {
                    " emergency_or_compromised_forced_previous"
                } else {
                    ""
                };
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Revoke,
                    resource,
                    outcome: AuditOutcome::Allowed,
                    reason: format!(
                        "credential revocation committed serials={} operation_id={operation_id}{emergency_note}",
                        revoked_serials.join(",")
                    ),
                }).await?;
                Ok(NodeCredentialRevokeResult {
                    node_name: node_name.to_owned(),
                    revoked_serials,
                    revoked_at_unix: now_unix,
                    operation_id: operation_id.to_owned(),
                    already_revoked: false,
                })
            }
            Err(err)
                if err.code() == ErrorCode::Conflict || err.code() == ErrorCode::AlreadyExists =>
            {
                // Ambiguous / concurrent: re-read authoritative state.
                if self.store.get(&rev_key).await?.is_some() {
                    let result = NodeCredentialRevokeResult {
                        node_name: node_name.to_owned(),
                        revoked_serials: vec![serial_hex.to_owned()],
                        revoked_at_unix: now_unix,
                        operation_id: operation_id.to_owned(),
                        already_revoked: true,
                    };
                    self.emit_audit(AuditInput {
                        request_id,
                        stage: AuditStage::ResponseComplete,
                        principal: actor,
                        action: Action::Revoke,
                        resource,
                        outcome: AuditOutcome::Allowed,
                        reason: format!(
                            "revocation commit conflict resolved as already-revoked serial={serial_hex} operation_id={operation_id}"
                        ),
                    }).await?;
                    return Ok(result);
                }
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Revoke,
                    resource,
                    outcome: AuditOutcome::Failed,
                    reason: format!("revocation commit conflict: {}", err.message()),
                })
                .await?;
                Err(RustoraError::conflict(
                    "concurrent credential revocation conflict; retry with the same Idempotency-Key",
                ))
            }
            Err(err) => {
                let mapped = map_renew_infra_error(&err);
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Revoke,
                    resource,
                    outcome: AuditOutcome::Failed,
                    reason: format!("revocation persistence failed: {}", mapped.message()),
                })
                .await?;
                Err(mapped)
            }
        }
    }

    fn revoke_operation_key(&self, operation_id: &str) -> Result<ResourceKey> {
        self.keyspace.resource_key(
            SECURITY_API_GROUP,
            REVOKE_OPERATIONS_RESOURCE,
            None,
            operation_id,
        )
    }

    /// Renews worker mTLS credentials for an authenticated Issued enrollment (`ADR-026` /
    /// `PROPOSAL-2C6-RENEW-01`).
    ///
    /// Authority is taken exclusively from `session`. The CSR must prove a **fresh** keypair
    /// (SPKI ≠ presenting certificate). Caller-controlled TTL is rejected by omitting
    /// `requested_ttl_secs` (CA policy default). Persistence is a single etcd transaction:
    /// `ModRevisionEquals(enrollment)` + `KeyNotExists(new serial)` + `KeyNotExists(revocation)`.
    ///
    /// Idempotency: if the active issued certificate already binds the CSR SPKI, the current
    /// enrollment material is returned without issuing another serial.
    #[allow(clippy::too_many_lines)]
    pub async fn renew_node_credentials(
        &self,
        request_id: &str,
        session: &AuthenticatedNodeSession,
        csr_pem: &str,
    ) -> Result<EnrollmentRecord> {
        validate_request_id(request_id)?;
        let actor = session.principal().clone();
        let enrollment_id = session.enrollment_id();
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));

        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::RequestReceived,
            principal: actor.clone(),
            action: Action::Update,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "certificate renewal requested enrollment_id={enrollment_id} node_uid={} presenting_serial={}",
                session.node_uid(),
                session.serial_hex()
            ),
        }).await?;

        if csr_pem.len() > MAX_NODE_CSR_PEM_BYTES || csr_pem.is_empty() {
            let err = RustoraError::invalid_argument("CSR PEM payload size is out of bounds");
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "renewal validation rejected: csr_pem size".to_owned(),
            })
            .await?;
            return Err(err);
        }

        let identity = session.identity().clone();
        let validated_csr = match validate_node_csr(csr_pem, &identity) {
            Ok(v) => v,
            Err(err) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor,
                    action: Action::Update,
                    resource,
                    outcome: AuditOutcome::Denied,
                    reason: format!("renewal validation rejected: {}", err.message()),
                })
                .await?;
                return Err(err);
            }
        };
        let csr_spki = validated_csr.public_key_sha256_hex().to_owned();

        // Fresh keypair required: reject reuse of the presenting certificate public key.
        if csr_spki == session.public_key_sha256_hex() {
            let err = RustoraError::invalid_argument(
                "renewal CSR must use a freshly generated keypair; private key reuse is forbidden",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "renewal validation rejected: private key reuse".to_owned(),
            })
            .await?;
            return Err(err);
        }

        let enrollment_key = self.enrollment_key(enrollment_id)?;
        let stored = match self.store.get(&enrollment_key).await {
            Ok(v) => v,
            Err(err) => {
                let mapped = map_renew_infra_error(&err);
                let _ = self
                    .emit_audit(AuditInput {
                        request_id,
                        stage: AuditStage::ResponseComplete,
                        principal: actor.clone(),
                        action: Action::Update,
                        resource: resource.clone(),
                        outcome: AuditOutcome::Failed,
                        reason: format!("renewal enrollment load failed: {}", mapped.message()),
                    })
                    .await;
                return Err(mapped);
            }
        };
        let Some(stored) = stored else {
            let err = RustoraError::unauthenticated(
                "enrollment record missing for authenticated session",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "renewal denied: enrollment missing".to_owned(),
            })
            .await?;
            return Err(err);
        };

        let mut record: EnrollmentRecord = deserialize_json(&stored.payload, "enrollment record")?;
        let enrollment_rv = stored.resource_version;
        let now_unix = Timestamp::now().as_second();

        if record.node_uid != session.node_uid() || record.node_name != session.node_name() {
            let err = RustoraError::permission_denied(
                "authenticated session identity does not match enrollment record",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "renewal authorization denied: enrollment identity mismatch".to_owned(),
            })
            .await?;
            return Err(err);
        }

        // Defense in depth: session leaf expiry (authn already rejects expired peers).
        if now_unix >= session.not_after_unix() {
            let err = RustoraError::unauthenticated(
                "expired worker certificate cannot renew; bootstrap re-enrollment is required",
            );
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Denied,
                reason: "renewal denied: presenting certificate expired".to_owned(),
            })
            .await?;
            return Err(err);
        }

        if let Err(err) = record.assert_renewable(session.serial_hex(), now_unix) {
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Denied,
                reason: format!("renewal denied: {}", err.message()),
            })
            .await?;
            return Err(err);
        }

        // Idempotent retry: CSR already bound to the active issued certificate.
        if record.csr_spki_sha256_hex == csr_spki
            && record.issued_serial_hex.is_some()
            && record.state == EnrollmentState::Issued
        {
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Allowed,
                reason: format!(
                    "renewal idempotent hit enrollment_id={enrollment_id} serial={}",
                    record.issued_serial_hex.as_deref().unwrap_or("none")
                ),
            })
            .await?;
            return Ok(record);
        }

        // Idempotent when CSR already matches the active issued certificate SPKI.
        if let Some(active_serial) = record.issued_serial_hex.clone()
            && let Ok(Some(active_cert)) = self.get_issued_certificate_record(&active_serial).await
            && active_cert.spki_sha256_hex == csr_spki
        {
            if record.csr_spki_sha256_hex != csr_spki {
                record.csr_spki_sha256_hex = csr_spki;
                record.csr_pem = csr_pem.to_owned();
            }
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Allowed,
                reason: format!(
                    "renewal idempotent hit via issued certificate SPKI serial={active_serial}"
                ),
            })
            .await?;
            return Ok(record);
        }

        let (renewed, commit_rv) = self
            .commit_certificate_renewal(RenewCommitContext {
                request_id,
                actor: &actor,
                session,
                record: &record,
                enrollment_key: &enrollment_key,
                enrollment_rv,
                csr_pem,
                csr_spki_sha256_hex: &csr_spki,
                identity: &identity,
                now_unix,
                resource: &resource,
            })
            .await?;

        let complete_audit = self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor.clone(),
            action: Action::Update,
            resource: resource.clone(),
            outcome: AuditOutcome::Allowed,
            reason: format!(
                "certificate renewal succeeded enrollment_id={enrollment_id} previous_serial={} new_serial={} rotation_generation={}",
                renewed
                    .previous_serial_hex
                    .as_deref()
                    .unwrap_or("none"),
                renewed.issued_serial_hex.as_deref().unwrap_or("none"),
                renewed.rotation_generation
            ),
        }).await;
        if let Err(audit_err) = complete_audit {
            // Fail closed without returning material: mark IssuedPendingAudit so the new
            // serial is not worker-visible until recover_issuance_audit. Previous serial
            // remains grace-eligible for mTLS.
            let _ = self.mark_issued_pending_audit(&renewed, commit_rv).await;
            let _ = self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor,
                action: Action::Update,
                resource,
                outcome: AuditOutcome::Failed,
                reason: format!(
                    "renewal audit failure after persistence; enrollment moved to IssuedPendingAudit: {}",
                    audit_err.message()
                ),
            }).await;
            return Err(RustoraError::internal(
                "renewal committed but required audit record failed; certificate material withheld",
            ));
        }

        Ok(renewed)
    }

    /// Atomically persists an [`IssuedCertificateRecord`] in `etcd` ONLY if neither an
    /// existing certificate record NOR a revocation record exists for `record.serial_hex`.
    pub async fn persist_issued_certificate_unique(
        &self,
        record: &IssuedCertificateRecord,
    ) -> Result<ResourceVersion> {
        let cert_key = self.issued_certificate_key(&record.serial_hex)?;
        let rev_key = self.revocation_key(&record.serial_hex)?;
        let payload = serialize_json(record, "issued certificate record")?;

        let txn = StateTransaction {
            conditions: vec![
                StateTxnCondition::KeyNotExists(cert_key.clone()),
                StateTxnCondition::KeyNotExists(rev_key),
            ],
            operations: vec![StateTxnOp::Put {
                key: cert_key,
                payload,
            }],
        };

        self.store.transact(txn).await.map_err(|err| {
            if err.code() == ErrorCode::Conflict || err.code() == ErrorCode::AlreadyExists {
                RustoraError::conflict(format!(
                    "certificate serial '{}' collision detected; existing certificate or revocation record preserved",
                    record.serial_hex
                ))
            } else {
                err
            }
        })
    }

    async fn load_token_for_revocation(
        &self,
        request_id: &str,
        actor: &Principal,
        token_key: &ResourceKey,
        token_resource: &ResourceRef,
        token_id: &str,
    ) -> Result<(BootstrapTokenRecord, ResourceVersion)> {
        let Some(stored) = self.store.get(token_key).await? else {
            let err = RustoraError::not_found(format!("bootstrap token '{token_id}' not found"));
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor.clone(),
                action: Action::Update,
                resource: token_resource.clone(),
                outcome: AuditOutcome::Denied,
                reason: err.message().to_owned(),
            })
            .await?;
            return Err(err);
        };

        let record: BootstrapTokenRecord =
            deserialize_json(&stored.payload, "bootstrap token record")?;
        if record.consumed || record.revoked {
            let msg = if record.consumed {
                "bootstrap token has already been consumed"
            } else {
                "bootstrap token is already revoked"
            };
            let err = RustoraError::conflict(msg);
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor.clone(),
                action: Action::Update,
                resource: token_resource.clone(),
                outcome: AuditOutcome::Denied,
                reason: err.message().to_owned(),
            })
            .await?;
            return Err(err);
        }
        Ok((record, stored.resource_version))
    }

    async fn fetch_and_authenticate_token(
        &self,
        request_id: &str,
        actor: &Principal,
        resource: &ResourceRef,
        parsed: &ParsedBootstrapToken,
    ) -> Result<(ResourceKey, ResourceVersion, BootstrapTokenRecord)> {
        let token_key = self.bootstrap_token_key(&parsed.token_id)?;
        let stored_token = match self.store.get(&token_key).await {
            Ok(Some(obj)) => obj,
            Ok(None) => {
                // Execute dummy constant-time digest check to eliminate token_id timing oracle.
                let _ = verify_token_secret_constant_time(
                    parsed.secret.expose_secret(),
                    DUMMY_SHA256_ZERO_HEX,
                );
                self.audit_denied(
                    request_id,
                    actor,
                    resource,
                    &format!(
                        "bootstrap token lookup failed for token_id={}",
                        parsed.token_id
                    ),
                )
                .await?;
                return Err(RustoraError::unauthenticated(
                    "invalid bootstrap token credentials",
                ));
            }
            Err(err) => {
                self.emit_audit(AuditInput {
                    request_id,
                    stage: AuditStage::ResponseComplete,
                    principal: actor.clone(),
                    action: Action::Create,
                    resource: resource.clone(),
                    outcome: AuditOutcome::Failed,
                    reason: format!("etcd read failed during token lookup: {}", err.message()),
                })
                .await?;
                return Err(err);
            }
        };

        let token_record: BootstrapTokenRecord =
            deserialize_json(&stored_token.payload, "bootstrap token record")?;

        // Constant-time secret digest verification MUST run BEFORE validating node_name/node_uid
        // or token lifecycle state so unauthenticated callers cannot probe token_id existence.
        if !verify_token_secret_constant_time(
            parsed.secret.expose_secret(),
            &token_record.secret_sha256_hex,
        ) {
            self.audit_denied(
                request_id,
                actor,
                resource,
                &format!(
                    "token_id={} rejected: invalid bootstrap token credentials",
                    token_record.token_id
                ),
            )
            .await?;
            return Err(RustoraError::unauthenticated(
                "invalid bootstrap token credentials",
            ));
        }

        Ok((token_key, stored_token.resource_version, token_record))
    }

    async fn validate_enrollment_submission(
        &self,
        request_id: &str,
        actor: &Principal,
        resource: &ResourceRef,
        req: &EnrollmentSubmitRequest,
    ) -> Result<(
        ResourceKey,
        ResourceVersion,
        BootstrapTokenRecord,
        NodeIdentity,
        String,
    )> {
        let parsed: ParsedBootstrapToken =
            match parse_bootstrap_token(req.raw_token.expose_secret()) {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.audit_denied(
                        request_id,
                        actor,
                        resource,
                        "malformed bootstrap token rejected",
                    )
                    .await?;
                    return Err(err);
                }
            };

        let (token_key, token_rv, token_record) = self
            .fetch_and_authenticate_token(request_id, actor, resource, &parsed)
            .await?;

        let identity = match NodeIdentity::new(&req.node_name, req.node_uid) {
            Ok(id) => id,
            Err(err) => {
                self.audit_denied(
                    request_id,
                    actor,
                    resource,
                    &format!("invalid node identity: {}", err.message()),
                )
                .await?;
                return Err(err);
            }
        };

        let now_unix = Timestamp::now().as_second();
        if let Err(err) =
            token_record.verify_usable_for_enrollment(&parsed.secret, &identity, now_unix)
        {
            self.audit_denied(
                request_id,
                actor,
                resource,
                &format!(
                    "token_id={} rejected: {}",
                    token_record.token_id,
                    err.message()
                ),
            )
            .await?;
            return Err(err);
        }

        let validated_csr = match validate_node_csr(&req.csr_pem, &identity) {
            Ok(csr) => csr,
            Err(err) => {
                self.audit_denied(
                    request_id,
                    actor,
                    resource,
                    &format!(
                        "token_id={} csr validation failed: {}",
                        token_record.token_id,
                        err.message()
                    ),
                )
                .await?;
                return Err(err);
            }
        };

        Ok((
            token_key,
            token_rv,
            token_record,
            identity,
            validated_csr.public_key_sha256_hex().to_owned(),
        ))
    }

    async fn commit_pending_enrollment(
        &self,
        ctx: EnrollmentCommitContext<'_>,
    ) -> Result<(EnrollmentRecord, ResourceVersion)> {
        let enrollment_key = self.enrollment_key(ctx.enrollment_id)?;
        let consumed_token = build_consumed_token(
            ctx.token_record,
            ctx.identity,
            ctx.enrollment_id,
            ctx.now_unix,
        );
        let expires_at_unix = pending_expires_at(self.policy, ctx.now_unix)?;
        let enrollment = build_pending_enrollment(&ctx, expires_at_unix);

        let (mut conditions, mut operations) = enrollment_commit_base(
            ctx.token_key,
            ctx.token_rv,
            &enrollment_key,
            &consumed_token,
            &enrollment,
        )?;
        append_retiree_ops(&mut conditions, &mut operations, ctx.retirees, ctx.now_unix)?;

        let commit_rv = self
            .store
            .transact(StateTransaction {
                conditions,
                operations,
            })
            .await?;
        Ok((enrollment, commit_rv))
    }

    async fn rollback_pending_enrollment(
        &self,
        token_key: &ResourceKey,
        original_token: &BootstrapTokenRecord,
        enrollment_id: Uuid,
        commit_rv: ResourceVersion,
    ) -> Result<()> {
        let enrollment_key = self.enrollment_key(enrollment_id)?;
        let txn = StateTransaction {
            conditions: vec![
                StateTxnCondition::ModRevisionEquals {
                    key: token_key.clone(),
                    revision: commit_rv,
                },
                StateTxnCondition::ModRevisionEquals {
                    key: enrollment_key.clone(),
                    revision: commit_rv,
                },
            ],
            operations: vec![
                StateTxnOp::Put {
                    key: token_key.clone(),
                    payload: serialize_json(original_token, "rollback token")?,
                },
                StateTxnOp::Delete {
                    key: enrollment_key,
                },
            ],
        };
        let _ = self.store.transact(txn).await?;
        Ok(())
    }

    async fn commit_auto_approved_enrollment(
        &self,
        ctx: EnrollmentCommitContext<'_>,
    ) -> Result<(EnrollmentRecord, ResourceVersion)> {
        let enrollment_key = self.enrollment_key(ctx.enrollment_id)?;
        let consumed_token = build_consumed_token(
            ctx.token_record,
            ctx.identity,
            ctx.enrollment_id,
            ctx.now_unix,
        );
        let token_payload = serialize_json(&consumed_token, "consumed token")?;

        for attempt in 0..MAX_SERIAL_COLLISION_RETRIES {
            let issued = self
                .ca
                .issue_node_certificate(
                    &format!("{}-cert-{attempt}", ctx.request_id),
                    ctx.actor.clone(),
                    &NodeCertIssueRequest {
                        node_name: ctx.identity.node_name().to_owned(),
                        node_uid: ctx.identity.node_uid(),
                        csr_pem: ctx.csr_pem.to_owned(),
                        requested_ttl_secs: None,
                    },
                )
                .await?;

            let cert_key = self.issued_certificate_key(&issued.serial_hex)?;
            let rev_key = self.revocation_key(&issued.serial_hex)?;
            let cert_record = IssuedCertificateRecord {
                serial_hex: issued.serial_hex.clone(),
                node_name: ctx.identity.node_name().to_owned(),
                node_uid: ctx.identity.node_uid(),
                enrollment_id: ctx.enrollment_id,
                spki_sha256_hex: ctx.csr_spki_sha256_hex.to_owned(),
                issuer_serial_hex: self.ca.authority().issuing_ca_metadata().serial_hex.clone(),
                not_before_unix: issued.not_before_unix,
                not_after_unix: issued.not_after_unix,
                issued_at_unix: ctx.now_unix,
            };
            let expires_at_unix = pending_expires_at(self.policy, ctx.now_unix)?;
            let enrollment = build_issued_enrollment(&ctx, issued, expires_at_unix);

            let mut conditions = vec![
                StateTxnCondition::ModRevisionEquals {
                    key: ctx.token_key.clone(),
                    revision: ctx.token_rv,
                },
                StateTxnCondition::KeyNotExists(enrollment_key.clone()),
                StateTxnCondition::KeyNotExists(cert_key.clone()),
                StateTxnCondition::KeyNotExists(rev_key),
            ];
            let mut operations = vec![
                StateTxnOp::Put {
                    key: ctx.token_key.clone(),
                    payload: token_payload.clone(),
                },
                StateTxnOp::Put {
                    key: enrollment_key.clone(),
                    payload: serialize_json(&enrollment, "enrollment record")?,
                },
                StateTxnOp::Put {
                    key: cert_key,
                    payload: serialize_json(&cert_record, "issued certificate record")?,
                },
            ];
            append_retiree_ops(&mut conditions, &mut operations, ctx.retirees, ctx.now_unix)?;

            match self
                .store
                .transact(StateTransaction {
                    conditions,
                    operations,
                })
                .await
            {
                Ok(commit_rv) => return Ok((enrollment, commit_rv)),
                Err(err) if err.code() == ErrorCode::Conflict => {
                    let token_unchanged = self
                        .store
                        .get(ctx.token_key)
                        .await?
                        .is_some_and(|obj| obj.resource_version == ctx.token_rv);
                    if !token_unchanged {
                        return Err(RustoraError::conflict(
                            "bootstrap token was concurrently consumed or modified",
                        ));
                    }
                    // Token is untouched -> serial collision or retiree CAS race; retry / fail closed.
                }
                Err(err) => return Err(err),
            }
        }

        Err(RustoraError::conflict(
            "exhausted retries resolving certificate serial uniqueness collision",
        ))
    }

    async fn load_enrollment_for_transition(
        &self,
        request_id: &str,
        actor: &Principal,
        action: Action,
        enrollment_id: Uuid,
    ) -> Result<(EnrollmentRecord, ResourceVersion)> {
        let enrollment_key = self.enrollment_key(enrollment_id)?;
        let resource = security_resource(ENROLLMENTS_RESOURCE, Some(enrollment_id.to_string()));
        let Some(stored) = self.store.get(&enrollment_key).await? else {
            let err = RustoraError::not_found(format!("enrollment '{enrollment_id}' not found"));
            self.emit_audit(AuditInput {
                request_id,
                stage: AuditStage::ResponseComplete,
                principal: actor.clone(),
                action,
                resource,
                outcome: AuditOutcome::Denied,
                reason: err.message().to_owned(),
            })
            .await?;
            return Err(err);
        };
        let record: EnrollmentRecord = deserialize_json(&stored.payload, "enrollment record")?;
        Ok((record, stored.resource_version))
    }

    async fn commit_manual_approval(
        &self,
        ctx: ManualApprovalCommit<'_>,
    ) -> Result<(EnrollmentRecord, ResourceVersion)> {
        let enrollment_key = self.enrollment_key(ctx.record.enrollment_id)?;
        for attempt in 0..MAX_SERIAL_COLLISION_RETRIES {
            let issued = self
                .ca
                .issue_node_certificate(
                    &format!("{}-approve-{attempt}", ctx.request_id),
                    ctx.actor.clone(),
                    &NodeCertIssueRequest {
                        node_name: ctx.identity.node_name().to_owned(),
                        node_uid: ctx.identity.node_uid(),
                        csr_pem: ctx.record.csr_pem.clone(),
                        requested_ttl_secs: None,
                    },
                )
                .await?;

            let cert_key = self.issued_certificate_key(&issued.serial_hex)?;
            let rev_key = self.revocation_key(&issued.serial_hex)?;
            let cert_record = IssuedCertificateRecord {
                serial_hex: issued.serial_hex.clone(),
                node_name: ctx.identity.node_name().to_owned(),
                node_uid: ctx.identity.node_uid(),
                enrollment_id: ctx.record.enrollment_id,
                spki_sha256_hex: ctx.record.csr_spki_sha256_hex.clone(),
                issuer_serial_hex: self.ca.authority().issuing_ca_metadata().serial_hex.clone(),
                not_before_unix: issued.not_before_unix,
                not_after_unix: issued.not_after_unix,
                issued_at_unix: ctx.now_unix,
            };
            let mut approved = ctx.record.clone();
            approved.state = EnrollmentState::Issued;
            approved.updated_at_unix = ctx.now_unix;
            approved.auto_approve_effective = false;
            approved.issued_serial_hex = Some(issued.serial_hex.clone());
            approved.issued_not_before_unix = Some(issued.not_before_unix);
            approved.issued_not_after_unix = Some(issued.not_after_unix);
            approved.issued_cert_chain_pem = Some(issued.cert_chain_pem);
            approved.issued_ca_bundle_pem = Some(issued.ca_bundle_pem);
            approved.decision_by = Some(sanitize_printable(&ctx.actor.subject, 128));
            approved.decision_reason = Some(ctx.reason.to_owned());
            approved.previous_serial_hex = None;
            approved.previous_serial_valid_until_unix = None;
            // Initial issuance leaves rotation_generation at its prior value (normally 0).

            let txn = StateTransaction {
                conditions: vec![
                    StateTxnCondition::ModRevisionEquals {
                        key: enrollment_key.clone(),
                        revision: ctx.enrollment_rv,
                    },
                    StateTxnCondition::KeyNotExists(cert_key.clone()),
                    StateTxnCondition::KeyNotExists(rev_key),
                ],
                operations: vec![
                    StateTxnOp::Put {
                        key: enrollment_key.clone(),
                        payload: serialize_json(&approved, "approved enrollment")?,
                    },
                    StateTxnOp::Put {
                        key: cert_key,
                        payload: serialize_json(&cert_record, "issued certificate record")?,
                    },
                ],
            };

            match self.store.transact(txn).await {
                Ok(commit_rv) => return Ok((approved, commit_rv)),
                Err(err) if err.code() == ErrorCode::Conflict => {
                    let enrollment_unchanged = self
                        .store
                        .get(&enrollment_key)
                        .await?
                        .is_some_and(|obj| obj.resource_version == ctx.enrollment_rv);
                    if !enrollment_unchanged {
                        return Err(RustoraError::conflict(
                            "enrollment was concurrently modified during approval",
                        ));
                    }
                    // Serial/revocation collision only: retry with a fresh CSPRNG serial.
                }
                Err(err) => return Err(err),
            }
        }
        Err(RustoraError::conflict(
            "exhausted retries resolving certificate serial uniqueness collision during approval",
        ))
    }

    async fn audit_denied(
        &self,
        request_id: &str,
        actor: &Principal,
        resource: &ResourceRef,
        reason: &str,
    ) -> Result<()> {
        self.audit_denied_action(request_id, actor, Action::Create, resource, reason)
            .await
    }

    async fn audit_denied_action(
        &self,
        request_id: &str,
        actor: &Principal,
        action: Action,
        resource: &ResourceRef,
        reason: &str,
    ) -> Result<()> {
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor.clone(),
            action,
            resource: resource.clone(),
            outcome: AuditOutcome::Denied,
            reason: reason.to_owned(),
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn commit_certificate_renewal(
        &self,
        ctx: RenewCommitContext<'_>,
    ) -> Result<(EnrollmentRecord, ResourceVersion)> {
        let previous_serial =
            ctx.record.issued_serial_hex.clone().ok_or_else(|| {
                RustoraError::internal("renewable enrollment missing issued serial")
            })?;
        let grace_until = ctx
            .now_unix
            .saturating_add(DEFAULT_RENEWAL_OVERLAP_GRACE_SECS);

        for attempt in 0..MAX_SERIAL_COLLISION_RETRIES {
            let issued = match self
                .ca
                .issue_node_certificate(
                    &format!("{}-renew-{attempt}", ctx.request_id),
                    ctx.actor.clone(),
                    &NodeCertIssueRequest {
                        node_name: ctx.identity.node_name().to_owned(),
                        node_uid: ctx.identity.node_uid(),
                        csr_pem: ctx.csr_pem.to_owned(),
                        requested_ttl_secs: None,
                    },
                )
                .await
            {
                Ok(issued) => issued,
                Err(err) => {
                    let _ = self
                        .emit_audit(AuditInput {
                            request_id: ctx.request_id,
                            stage: AuditStage::ResponseComplete,
                            principal: ctx.actor.clone(),
                            action: Action::Update,
                            resource: ctx.resource.clone(),
                            outcome: AuditOutcome::Failed,
                            reason: format!("renewal CA issuance failed: {}", err.message()),
                        })
                        .await;
                    return Err(err);
                }
            };

            // Defense: never accept a serial that matches the presenting/previous active serial.
            if issued.serial_hex == previous_serial || issued.serial_hex == ctx.session.serial_hex()
            {
                continue;
            }

            let cert_key = self.issued_certificate_key(&issued.serial_hex)?;
            let rev_key = self.revocation_key(&issued.serial_hex)?;
            let cert_record = IssuedCertificateRecord {
                serial_hex: issued.serial_hex.clone(),
                node_name: ctx.identity.node_name().to_owned(),
                node_uid: ctx.identity.node_uid(),
                enrollment_id: ctx.record.enrollment_id,
                spki_sha256_hex: ctx.csr_spki_sha256_hex.to_owned(),
                issuer_serial_hex: self.ca.authority().issuing_ca_metadata().serial_hex.clone(),
                not_before_unix: issued.not_before_unix,
                not_after_unix: issued.not_after_unix,
                issued_at_unix: ctx.now_unix,
            };

            let mut renewed = ctx.record.clone();
            renewed.state = EnrollmentState::Issued;
            renewed.updated_at_unix = ctx.now_unix;
            renewed.csr_pem = ctx.csr_pem.to_owned();
            renewed.csr_spki_sha256_hex = ctx.csr_spki_sha256_hex.to_owned();
            renewed.previous_serial_hex = Some(previous_serial.clone());
            renewed.previous_serial_valid_until_unix = Some(grace_until);
            renewed.issued_serial_hex = Some(issued.serial_hex.clone());
            renewed.issued_not_before_unix = Some(issued.not_before_unix);
            renewed.issued_not_after_unix = Some(issued.not_after_unix);
            renewed.issued_cert_chain_pem = Some(issued.cert_chain_pem);
            renewed.issued_ca_bundle_pem = Some(issued.ca_bundle_pem);
            renewed.rotation_generation = ctx.record.rotation_generation.saturating_add(1);
            renewed.decision_reason = Some("certificate renewed via authenticated mTLS".to_owned());

            let txn = StateTransaction {
                conditions: vec![
                    StateTxnCondition::ModRevisionEquals {
                        key: ctx.enrollment_key.clone(),
                        revision: ctx.enrollment_rv,
                    },
                    StateTxnCondition::KeyNotExists(cert_key.clone()),
                    StateTxnCondition::KeyNotExists(rev_key),
                ],
                operations: vec![
                    StateTxnOp::Put {
                        key: ctx.enrollment_key.clone(),
                        payload: serialize_json(&renewed, "renewed enrollment")?,
                    },
                    StateTxnOp::Put {
                        key: cert_key,
                        payload: serialize_json(&cert_record, "renewed issued certificate")?,
                    },
                ],
            };

            match self.store.transact(txn).await {
                Ok(commit_rv) => return Ok((renewed, commit_rv)),
                Err(err)
                    if err.code() == ErrorCode::Conflict
                        || err.code() == ErrorCode::AlreadyExists =>
                {
                    // Authoritative re-read before classifying collision vs concurrent renew.
                    let Some(latest) = self.store.get(ctx.enrollment_key).await? else {
                        return Err(RustoraError::unauthenticated(
                            "enrollment disappeared during renewal",
                        ));
                    };
                    let latest_record: EnrollmentRecord =
                        deserialize_json(&latest.payload, "enrollment record")?;
                    if latest_record.issued_serial_hex.as_deref()
                        == Some(issued.serial_hex.as_str())
                        && latest_record.csr_spki_sha256_hex == ctx.csr_spki_sha256_hex
                    {
                        // Ambiguous/racing commit already applied our serial.
                        return Ok((latest_record, latest.resource_version));
                    }
                    if latest.resource_version != ctx.enrollment_rv {
                        let _ = self.emit_audit(AuditInput {
                            request_id: ctx.request_id,
                            stage: AuditStage::ResponseComplete,
                            principal: ctx.actor.clone(),
                            action: Action::Update,
                            resource: ctx.resource.clone(),
                            outcome: AuditOutcome::Denied,
                            reason: format!(
                                "renewal conflict: concurrent enrollment modification rotation_generation={}",
                                latest_record.rotation_generation
                            ),
                        }).await;
                        return Err(RustoraError::conflict(
                            "concurrent certificate renewal conflict; retry with current credentials",
                        ));
                    }
                    // Enrollment unchanged → serial/revocation KeyNotExists collision; retry.
                }
                Err(err)
                    if err.code() == ErrorCode::Unavailable || err.code() == ErrorCode::Timeout =>
                {
                    // Ambiguous outcome: never blind-retry issuance; read authoritative state.
                    if let Ok(Some(latest)) = self.store.get(ctx.enrollment_key).await {
                        let latest_record: EnrollmentRecord =
                            deserialize_json(&latest.payload, "enrollment record")?;
                        if latest_record.issued_serial_hex.as_deref()
                            == Some(issued.serial_hex.as_str())
                        {
                            return Ok((latest_record, latest.resource_version));
                        }
                        let _ = self.emit_audit(AuditInput {
                            request_id: ctx.request_id,
                            stage: AuditStage::ResponseComplete,
                            principal: ctx.actor.clone(),
                            action: Action::Update,
                            resource: ctx.resource.clone(),
                            outcome: AuditOutcome::Failed,
                            reason: format!(
                                "renewal persistence uncertain after etcd {:?}: enrollment not updated; not retrying issuance blindly",
                                err.code()
                            ),
                        }).await;
                        return Err(RustoraError::unavailable(
                            "renewal persistence outcome uncertain; re-read cluster state before retry",
                        ));
                    }
                    let _ = self
                        .emit_audit(AuditInput {
                            request_id: ctx.request_id,
                            stage: AuditStage::ResponseComplete,
                            principal: ctx.actor.clone(),
                            action: Action::Update,
                            resource: ctx.resource.clone(),
                            outcome: AuditOutcome::Failed,
                            reason:
                                "renewal persistence failed: etcd unavailable during recovery read"
                                    .to_owned(),
                        })
                        .await;
                    return Err(map_renew_infra_error(&err));
                }
                Err(err) => {
                    let _ = self
                        .emit_audit(AuditInput {
                            request_id: ctx.request_id,
                            stage: AuditStage::ResponseComplete,
                            principal: ctx.actor.clone(),
                            action: Action::Update,
                            resource: ctx.resource.clone(),
                            outcome: AuditOutcome::Failed,
                            reason: format!("renewal persistence failed: {}", err.message()),
                        })
                        .await;
                    return Err(err);
                }
            }
        }

        let err = RustoraError::conflict(
            "exhausted retries resolving certificate serial uniqueness collision during renewal",
        );
        let _ = self
            .emit_audit(AuditInput {
                request_id: ctx.request_id,
                stage: AuditStage::ResponseComplete,
                principal: ctx.actor.clone(),
                action: Action::Update,
                resource: ctx.resource.clone(),
                outcome: AuditOutcome::Failed,
                reason: err.message().to_owned(),
            })
            .await;
        Err(err)
    }

    async fn emit_audit(&self, input: AuditInput<'_>) -> Result<()> {
        let event = AuditEvent::new(
            input.request_id,
            input.principal,
            input.action,
            input.resource,
            input.outcome,
        )
        .with_stage(input.stage)
        .with_source_component("enrollment_store")
        .with_reason(input.reason);
        self.audit_sink.record(&event).await
    }
}

fn map_renew_infra_error(err: &RustoraError) -> RustoraError {
    match err.code() {
        ErrorCode::Unavailable | ErrorCode::Timeout => {
            RustoraError::unavailable(err.message().to_owned())
        }
        _ => err.clone(),
    }
}

fn security_resource(resource: &str, name: Option<String>) -> ResourceRef {
    ResourceRef {
        api_group: SECURITY_API_GROUP.to_owned(),
        resource: resource.to_owned(),
        namespace: None,
        name,
    }
}

#[async_trait]
impl WorkerCertificateDirectory for EnrollmentService {
    async fn get_issued_certificate(
        &self,
        serial_hex: &str,
    ) -> Result<Option<IssuedCertificateRecord>> {
        self.get_issued_certificate_record(serial_hex).await
    }

    async fn get_enrollment(&self, enrollment_id: Uuid) -> Result<Option<EnrollmentRecord>> {
        self.get_enrollment_record(enrollment_id).await
    }
}

#[async_trait]
impl RevocationLookup for EnrollmentService {
    async fn status(&self, serial_hex: &str) -> Result<RevocationStatus> {
        match self.get_revocation_payload(serial_hex).await {
            Ok(None) => Ok(RevocationStatus::NotRevoked),
            Ok(Some(_)) => Ok(RevocationStatus::Revoked),
            Err(err) => Err(err),
        }
    }
}

fn build_new_token_record(
    token_id: &str,
    secret_sha256_hex: String,
    now_unix: i64,
    expires_at_unix: i64,
    created_by: &str,
    req: &BootstrapTokenCreateRequest,
) -> BootstrapTokenRecord {
    BootstrapTokenRecord {
        token_id: token_id.to_owned(),
        secret_sha256_hex,
        created_at_unix: now_unix,
        expires_at_unix,
        created_by: sanitize_printable(created_by, 128),
        allowed_node_name: req.allowed_node_name.clone(),
        auto_approve_granted: req.auto_approve,
        consumed: false,
        consumed_at_unix: None,
        consumed_by_node_name: None,
        consumed_by_node_uid: None,
        enrollment_id: None,
        revoked: false,
        revoked_at_unix: None,
        revoked_by: None,
        revocation_reason: None,
    }
}

fn enrollment_commit_base(
    token_key: &ResourceKey,
    token_rv: ResourceVersion,
    enrollment_key: &ResourceKey,
    consumed_token: &BootstrapTokenRecord,
    enrollment: &EnrollmentRecord,
) -> Result<(Vec<StateTxnCondition>, Vec<StateTxnOp>)> {
    Ok((
        vec![
            StateTxnCondition::ModRevisionEquals {
                key: token_key.clone(),
                revision: token_rv,
            },
            StateTxnCondition::KeyNotExists(enrollment_key.clone()),
        ],
        vec![
            StateTxnOp::Put {
                key: token_key.clone(),
                payload: serialize_json(consumed_token, "consumed token")?,
            },
            StateTxnOp::Put {
                key: enrollment_key.clone(),
                payload: serialize_json(enrollment, "enrollment record")?,
            },
        ],
    ))
}

fn append_retiree_ops(
    conditions: &mut Vec<StateTxnCondition>,
    operations: &mut Vec<StateTxnOp>,
    retirees: &[(ResourceKey, ResourceVersion, EnrollmentRecord)],
    now_unix: i64,
) -> Result<()> {
    for (key, rv, prior) in retirees {
        let mut retired = prior.clone();
        retired.state = EnrollmentState::Revoked;
        retired.updated_at_unix = now_unix;
        retired.previous_serial_hex = None;
        retired.previous_serial_valid_until_unix = None;
        conditions.push(StateTxnCondition::ModRevisionEquals {
            key: key.clone(),
            revision: *rv,
        });
        operations.push(StateTxnOp::Put {
            key: key.clone(),
            payload: serialize_json(&retired, "retired enrollment for recovery")?,
        });
    }
    Ok(())
}

fn build_consumed_token(
    token_record: &BootstrapTokenRecord,
    identity: &NodeIdentity,
    enrollment_id: Uuid,
    now_unix: i64,
) -> BootstrapTokenRecord {
    let mut consumed = token_record.clone();
    consumed.consumed = true;
    consumed.consumed_at_unix = Some(now_unix);
    consumed.consumed_by_node_name = Some(identity.node_name().to_owned());
    consumed.consumed_by_node_uid = Some(identity.node_uid());
    consumed.enrollment_id = Some(enrollment_id);
    consumed
}

fn pending_expires_at(policy: BootstrapTokenPolicy, now_unix: i64) -> Result<i64> {
    let ttl_i64 = i64::try_from(policy.pending_enrollment_ttl_secs)
        .map_err(|_| RustoraError::invalid_argument("pending_enrollment_ttl_secs overflows i64"))?;
    Ok(now_unix.saturating_add(ttl_i64))
}

fn build_pending_enrollment(
    ctx: &EnrollmentCommitContext<'_>,
    expires_at_unix: i64,
) -> EnrollmentRecord {
    EnrollmentRecord {
        enrollment_id: ctx.enrollment_id,
        token_id: ctx.token_record.token_id.clone(),
        node_name: ctx.identity.node_name().to_owned(),
        node_uid: ctx.identity.node_uid(),
        csr_pem: ctx.csr_pem.to_owned(),
        csr_spki_sha256_hex: ctx.csr_spki_sha256_hex.to_owned(),
        poll_token_sha256_hex: ctx.poll_token_sha256_hex.clone(),
        auto_approve_effective: false,
        state: EnrollmentState::Pending,
        created_at_unix: ctx.now_unix,
        updated_at_unix: ctx.now_unix,
        expires_at_unix,
        issued_serial_hex: None,
        issued_not_before_unix: None,
        issued_not_after_unix: None,
        issued_cert_chain_pem: None,
        issued_ca_bundle_pem: None,
        decision_by: None,
        decision_reason: None,
        previous_serial_hex: None,
        previous_serial_valid_until_unix: None,
        rotation_generation: 0,
    }
}

fn build_issued_enrollment(
    ctx: &EnrollmentCommitContext<'_>,
    issued: rustora_security::IssuedNodeCertificate,
    expires_at_unix: i64,
) -> EnrollmentRecord {
    EnrollmentRecord {
        enrollment_id: ctx.enrollment_id,
        token_id: ctx.token_record.token_id.clone(),
        node_name: ctx.identity.node_name().to_owned(),
        node_uid: ctx.identity.node_uid(),
        csr_pem: ctx.csr_pem.to_owned(),
        csr_spki_sha256_hex: ctx.csr_spki_sha256_hex.to_owned(),
        poll_token_sha256_hex: ctx.poll_token_sha256_hex.clone(),
        auto_approve_effective: true,
        state: EnrollmentState::Issued,
        created_at_unix: ctx.now_unix,
        updated_at_unix: ctx.now_unix,
        expires_at_unix,
        issued_serial_hex: Some(issued.serial_hex),
        issued_not_before_unix: Some(issued.not_before_unix),
        issued_not_after_unix: Some(issued.not_after_unix),
        issued_cert_chain_pem: Some(issued.cert_chain_pem),
        issued_ca_bundle_pem: Some(issued.ca_bundle_pem),
        decision_by: Some("policy:auto-approve".to_owned()),
        decision_reason: Some("global policy and per-token autoApprove authorized".to_owned()),
        previous_serial_hex: None,
        previous_serial_valid_until_unix: None,
        rotation_generation: 0,
    }
}

fn serialize_json<T: serde::Serialize>(val: &T, label: &str) -> Result<Vec<u8>> {
    serde_json::to_vec(val)
        .map_err(|err| RustoraError::internal(format!("failed to serialize {label}: {err}")))
}

fn deserialize_json<T: serde::de::DeserializeOwned>(bytes: &[u8], label: &str) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|err| RustoraError::internal(format!("corrupted {label} in etcd: {err}")))
}

fn validate_request_id(request_id: &str) -> Result<()> {
    if request_id.trim().is_empty()
        || request_id.len() > 128
        || request_id.chars().any(char::is_control)
    {
        return Err(RustoraError::invalid_argument(
            "request_id must be 1..=128 printable non-control characters",
        ));
    }
    Ok(())
}

fn validate_reason(reason: &str) -> Result<String> {
    let trimmed = reason.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ENROLLMENT_REASON_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(RustoraError::invalid_argument(format!(
            "reason must be 1..={MAX_ENROLLMENT_REASON_LEN} printable non-control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn required_reason(reason: Option<&str>) -> Result<String> {
    let Some(raw) = reason else {
        return Err(RustoraError::invalid_argument(
            "rejection reason is required",
        ));
    };
    validate_reason(raw)
}

fn optional_reason(reason: Option<&str>) -> Result<Option<String>> {
    match reason {
        None => Ok(None),
        Some(raw) if raw.trim().is_empty() => Ok(None),
        Some(raw) => Ok(Some(validate_reason(raw)?)),
    }
}

fn sanitize_printable(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use rustora_security::{
        CaPolicy, LocalClusterCa, generate_node_keypair_and_csr, validate_node_csr,
    };
    use rustora_state::{BoxFuture, StoredObject, WatchStream};

    use super::*;

    /// Deterministic in-memory transactional `StateStore` with fault-injection hooks for
    /// unit testing atomic rollback, disconnect/failure simulation, and serial collision safety.
    #[derive(Debug, Default)]
    struct FaultInjectableStore {
        state: Mutex<InMemState>,
        fail_next_transact: Mutex<Option<RustoraError>>,
    }

    #[derive(Debug, Default)]
    struct InMemState {
        rev: u64,
        entries: BTreeMap<String, StoredObject>,
    }

    impl FaultInjectableStore {
        fn inject_transact_error(&self, err: RustoraError) {
            if let Ok(mut guard) = self.fail_next_transact.lock() {
                *guard = Some(err);
            }
        }

        fn put_raw_for_test(&self, key: &ResourceKey, payload: Vec<u8>) {
            if let Ok(mut st) = self.state.lock() {
                st.rev += 1;
                let rev = st.rev;
                st.entries.insert(
                    key.as_str().to_owned(),
                    StoredObject {
                        key: key.as_str().to_owned(),
                        payload,
                        resource_version: ResourceVersion(rev),
                        create_revision: rev,
                    },
                );
            }
        }
    }

    impl StateStore for FaultInjectableStore {
        fn get<'a>(&'a self, key: &'a ResourceKey) -> BoxFuture<'a, Result<Option<StoredObject>>> {
            Box::pin(async move {
                let st = self
                    .state
                    .lock()
                    .map_err(|_| RustoraError::internal("lock poisoned"))?;
                Ok(st.entries.get(key.as_str()).cloned())
            })
        }

        fn list<'a>(
            &'a self,
            prefix: &'a str,
            limit: usize,
        ) -> BoxFuture<'a, Result<(Vec<StoredObject>, ResourceVersion)>> {
            Box::pin(async move {
                let page = self
                    .list_page(
                        prefix,
                        rustora_state::ListOptions {
                            limit,
                            revision: None,
                            continue_after_key: None,
                        },
                    )
                    .await?;
                Ok((page.objects, page.revision))
            })
        }

        fn list_page<'a>(
            &'a self,
            prefix: &'a str,
            options: rustora_state::ListOptions,
        ) -> BoxFuture<'a, Result<rustora_state::ListPage>> {
            Box::pin(async move {
                let st = self
                    .state
                    .lock()
                    .map_err(|_| RustoraError::internal("lock poisoned"))?;
                let mut items: Vec<StoredObject> = st
                    .entries
                    .iter()
                    .filter(|(k, _)| {
                        if !k.starts_with(prefix) {
                            return false;
                        }
                        if let Some(after) = &options.continue_after_key {
                            k.as_str() > after.as_str()
                        } else {
                            true
                        }
                    })
                    .map(|(_, v)| v.clone())
                    .collect();
                items.sort_by(|a, b| a.key.cmp(&b.key));
                let limit = if options.limit == 0 {
                    usize::MAX
                } else {
                    options.limit
                };
                let more = items.len() > limit;
                items.truncate(limit);
                Ok(rustora_state::ListPage {
                    objects: items,
                    revision: ResourceVersion(st.rev),
                    more,
                })
            })
        }

        fn put<'a>(
            &'a self,
            key: &'a ResourceKey,
            payload: Vec<u8>,
            cas: CompareAndSwap,
        ) -> BoxFuture<'a, Result<ResourceVersion>> {
            Box::pin(async move {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| RustoraError::internal("lock poisoned"))?;
                match cas {
                    CompareAndSwap::MustNotExist => {
                        if st.entries.contains_key(key.as_str()) {
                            return Err(RustoraError::new(
                                ErrorCode::AlreadyExists,
                                "key already exists",
                            ));
                        }
                    }
                    CompareAndSwap::ExpectedVersion(expected) => {
                        let current = st
                            .entries
                            .get(key.as_str())
                            .map_or(ResourceVersion::UNSET, |o| o.resource_version);
                        if current != expected {
                            return Err(RustoraError::conflict("CAS revision mismatch"));
                        }
                    }
                }
                st.rev += 1;
                let rev = st.rev;
                let create_rev = st
                    .entries
                    .get(key.as_str())
                    .map_or(rev, |o| o.create_revision);
                st.entries.insert(
                    key.as_str().to_owned(),
                    StoredObject {
                        key: key.as_str().to_owned(),
                        payload,
                        resource_version: ResourceVersion(rev),
                        create_revision: create_rev,
                    },
                );
                Ok(ResourceVersion(rev))
            })
        }

        fn delete<'a>(
            &'a self,
            key: &'a ResourceKey,
            expected_version: ResourceVersion,
        ) -> BoxFuture<'a, Result<ResourceVersion>> {
            Box::pin(async move {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| RustoraError::internal("lock poisoned"))?;
                let Some(existing) = st.entries.get(key.as_str()) else {
                    return Err(RustoraError::not_found("missing key"));
                };
                if existing.resource_version != expected_version {
                    return Err(RustoraError::conflict("delete version mismatch"));
                }
                st.entries.remove(key.as_str());
                st.rev += 1;
                Ok(ResourceVersion(st.rev))
            })
        }

        fn transact(&self, txn: StateTransaction) -> BoxFuture<'_, Result<ResourceVersion>> {
            Box::pin(async move {
                if let Ok(mut injected) = self.fail_next_transact.lock()
                    && let Some(err) = injected.take()
                {
                    return Err(err);
                }
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| RustoraError::internal("lock poisoned"))?;
                for cond in &txn.conditions {
                    match cond {
                        StateTxnCondition::KeyNotExists(k) => {
                            if st.entries.contains_key(k.as_str()) {
                                return Err(RustoraError::conflict("txn KeyNotExists failed"));
                            }
                        }
                        StateTxnCondition::ModRevisionEquals { key, revision } => {
                            let cur = st
                                .entries
                                .get(key.as_str())
                                .map_or(ResourceVersion::UNSET, |o| o.resource_version);
                            if cur != *revision {
                                return Err(RustoraError::conflict("txn ModRevisionEquals failed"));
                            }
                        }
                    }
                }
                st.rev += 1;
                let rev = st.rev;
                for op in txn.operations {
                    match op {
                        StateTxnOp::Put { key, payload } => {
                            let create_rev = st
                                .entries
                                .get(key.as_str())
                                .map_or(rev, |o| o.create_revision);
                            st.entries.insert(
                                key.as_str().to_owned(),
                                StoredObject {
                                    key: key.as_str().to_owned(),
                                    payload,
                                    resource_version: ResourceVersion(rev),
                                    create_revision: create_rev,
                                },
                            );
                        }
                        StateTxnOp::Delete { key } => {
                            st.entries.remove(key.as_str());
                        }
                    }
                }
                Ok(ResourceVersion(rev))
            })
        }

        fn watch<'a>(
            &'a self,
            _prefix: &'a str,
            _start_revision: Option<ResourceVersion>,
        ) -> BoxFuture<'a, Result<WatchStream>> {
            Box::pin(async {
                Err(RustoraError::unimplemented(
                    "watch not needed in unit store",
                ))
            })
        }
    }

    #[derive(Debug, Default)]
    struct TestAuditSink {
        events: Mutex<Vec<AuditEvent>>,
        fail: Mutex<bool>,
        fail_next_response_complete: Mutex<bool>,
    }

    impl TestAuditSink {
        fn set_fail(&self, fail: bool) {
            if let Ok(mut g) = self.fail.lock() {
                *g = fail;
            }
        }

        fn fail_next_response_complete(&self) {
            if let Ok(mut g) = self.fail_next_response_complete.lock() {
                *g = true;
            }
        }

        fn snapshot(&self) -> Vec<AuditEvent> {
            self.events.lock().map_or_default(|g| g.clone())
        }
    }

    #[async_trait]
    impl AuditSink for TestAuditSink {
        async fn record(&self, event: &AuditEvent) -> Result<()> {
            if let Ok(g) = self.fail.lock()
                && *g
            {
                return Err(RustoraError::unavailable("audit sink offline"));
            }
            // Target only enrollment ResponseComplete audits so AuditedNodeCa certificate
            // issuance audits (same default stage) do not consume the failure injection.
            if event.stage == AuditStage::ResponseComplete
                && event.resource.resource == ENROLLMENTS_RESOURCE
                && let Ok(mut g) = self.fail_next_response_complete.lock()
                && *g
            {
                *g = false;
                return Err(RustoraError::unavailable(
                    "simulated post-commit audit sink outage",
                ));
            }
            if let Ok(mut g) = self.events.lock() {
                g.push(event.clone());
            }
            Ok(())
        }
    }

    fn build_service(
        policy: BootstrapTokenPolicy,
    ) -> Result<(
        EnrollmentService,
        Arc<FaultInjectableStore>,
        Arc<TestAuditSink>,
    )> {
        let store = Arc::new(FaultInjectableStore::default());
        let audit = Arc::new(TestAuditSink::default());
        let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let audited_ca = Arc::new(AuditedNodeCa::new(
            Arc::new(ca),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        ));
        let svc = EnrollmentService::new(
            Arc::clone(&store) as Arc<dyn StateStore>,
            Keyspace::default_rustora(),
            audited_ca,
            Arc::clone(&audit) as Arc<dyn AuditSink>,
            policy,
        )?;
        Ok((svc, store, audit))
    }

    #[tokio::test]
    async fn failed_transaction_leaves_token_unconsumed_and_zero_orphan_enrollment() -> Result<()> {
        let (svc, store, audit) = build_service(BootstrapTokenPolicy::default())?;
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
        let minted = svc
            .create_bootstrap_token(
                "req-create-1",
                admin,
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: Some("worker-01".to_owned()),
                    auto_approve: false,
                },
            )
            .await?;

        // Inject an etcd transaction failure during consumption!
        store.inject_transact_error(RustoraError::unavailable(
            "simulated etcd disconnect during commit",
        ));
        let (_, csr) = generate_node_keypair_and_csr("worker-01")?;
        let res = svc
            .consume_bootstrap_token_and_enroll(
                "req-enroll-fail",
                &EnrollmentSubmitRequest {
                    raw_token: minted.raw_token.clone(),
                    node_name: "worker-01".to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: csr.clone(),
                },
            )
            .await;
        assert!(res.is_err());

        // Token MUST still be unconsumed and ZERO enrollment records created!
        let rec = svc
            .get_token_record(&minted.token_id)
            .await?
            .ok_or_else(|| RustoraError::internal("token missing"))?;
        assert!(!rec.consumed);
        assert!(rec.enrollment_id.is_none());
        assert_eq!(svc.list_enrollment_records(100).await?.len(), 0);

        // Subsequent retry after etcd recovers succeeds atomically!
        let ok = svc
            .consume_bootstrap_token_and_enroll(
                "req-enroll-ok",
                &EnrollmentSubmitRequest {
                    raw_token: minted.raw_token.clone(),
                    node_name: "worker-01".to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: csr,
                },
            )
            .await?;
        assert_eq!(ok.enrollment.state, EnrollmentState::Pending);

        // Verify zero raw secrets leaked into audit events!
        for event in audit.snapshot() {
            let json =
                serde_json::to_string(&event).map_err(|e| RustoraError::internal(e.to_string()))?;
            assert!(!json.contains(minted.raw_token.expose_secret()));
            assert!(!json.contains(ok.raw_poll_token.expose_secret()));
        }
        Ok(())
    }

    #[tokio::test]
    async fn audit_sink_failure_blocks_token_creation_and_consumption_fail_closed() -> Result<()> {
        let (svc, _store, audit) = build_service(BootstrapTokenPolicy::default())?;
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);

        audit.set_fail(true);
        assert!(
            svc.create_bootstrap_token(
                "req-audit-down-1",
                admin.clone(),
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: None,
                    auto_approve: false,
                },
            )
            .await
            .is_err()
        );

        audit.set_fail(false);
        let minted = svc
            .create_bootstrap_token(
                "req-create-ok",
                admin,
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: None,
                    auto_approve: false,
                },
            )
            .await?;

        audit.set_fail(true);
        let (_, csr) = generate_node_keypair_and_csr("worker-01")?;
        assert!(
            svc.consume_bootstrap_token_and_enroll(
                "req-audit-down-2",
                &EnrollmentSubmitRequest {
                    raw_token: minted.raw_token,
                    node_name: "worker-01".to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: csr,
                },
            )
            .await
            .is_err()
        );

        let rec = svc
            .get_token_record(&minted.token_id)
            .await?
            .ok_or_else(|| RustoraError::internal("token missing"))?;
        assert!(!rec.consumed);
        assert_eq!(svc.list_enrollment_records(100).await?.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn certificate_serial_collision_never_overwrites_cert_or_revocation_records() -> Result<()>
    {
        let (svc, store, _audit) = build_service(BootstrapTokenPolicy::default())?;
        let serial_a = "0123456789abcdef0123456789abcdef".to_owned();
        let serial_b = "1123456789abcdef0123456789abcdef".to_owned();

        let rec_a = IssuedCertificateRecord {
            serial_hex: serial_a.clone(),
            node_name: "worker-original".to_owned(),
            node_uid: Uuid::new_v4(),
            enrollment_id: Uuid::new_v4(),
            spki_sha256_hex: "aa".repeat(32),
            issuer_serial_hex: "bb".repeat(16),
            not_before_unix: 1000,
            not_after_unix: 5000,
            issued_at_unix: 1000,
        };
        svc.persist_issued_certificate_unique(&rec_a).await?;

        let mut colliding = rec_a.clone();
        colliding.node_name = "worker-attacker".to_owned();
        assert!(
            svc.persist_issued_certificate_unique(&colliding)
                .await
                .is_err()
        );
        let preserved = svc
            .get_issued_certificate_record(&serial_a)
            .await?
            .ok_or_else(|| RustoraError::internal("original cert missing"))?;
        assert_eq!(preserved.node_name, "worker-original");

        let rev_key = svc.revocation_key(&serial_b)?;
        let rev_payload = b"{\"revoked\":true,\"reason\":\"compromised\"}".to_vec();
        store.put_raw_for_test(&rev_key, rev_payload.clone());

        let mut rec_b = rec_a;
        rec_b.serial_hex = serial_b.clone();
        assert!(svc.persist_issued_certificate_unique(&rec_b).await.is_err());
        let rev_after = store
            .get(&rev_key)
            .await?
            .ok_or_else(|| RustoraError::internal("revocation missing"))?;
        assert_eq!(rev_after.payload, rev_payload);
        assert!(
            svc.get_issued_certificate_record(&serial_b)
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn unauthenticated_wrong_secret_never_reveals_token_id_existence_oracle() -> Result<()> {
        let (svc, _store, _audit) = build_service(BootstrapTokenPolicy::default())?;
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
        let minted = svc
            .create_bootstrap_token(
                "req-oracle-mint",
                admin,
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: None,
                    auto_approve: false,
                },
            )
            .await?;

        let wrong_secret = "A".repeat(43);
        let (_, csr) = generate_node_keypair_and_csr("worker-01")?;

        // Probe existing token_id with wrong secret AND invalid node_name.
        let err_existing = svc
            .consume_bootstrap_token_and_enroll(
                "req-oracle-1",
                &EnrollmentSubmitRequest {
                    raw_token: Redacted::new(format!("rbt_{}.{wrong_secret}", minted.token_id)),
                    node_name: "INVALID_NODE_NAME!".to_owned(),
                    node_uid: Uuid::nil(),
                    csr_pem: csr.clone(),
                },
            )
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("expected rejection"))?;

        // Probe non-existent token_id with wrong secret AND invalid node_name.
        let err_missing = svc
            .consume_bootstrap_token_and_enroll(
                "req-oracle-2",
                &EnrollmentSubmitRequest {
                    raw_token: Redacted::new(format!("rbt_{}.{wrong_secret}", "f".repeat(32))),
                    node_name: "INVALID_NODE_NAME!".to_owned(),
                    node_uid: Uuid::nil(),
                    csr_pem: csr,
                },
            )
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("expected rejection"))?;

        assert_eq!(err_existing.code(), ErrorCode::Unauthenticated);
        assert_eq!(err_missing.code(), ErrorCode::Unauthenticated);
        assert_eq!(err_existing.message(), err_missing.message());
        Ok(())
    }

    #[tokio::test]
    async fn post_commit_audit_failure_rolls_back_pending_enrollment_atomically() -> Result<()> {
        let (svc, _store, audit) = build_service(BootstrapTokenPolicy::default())?;
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
        let minted = svc
            .create_bootstrap_token(
                "req-rollback-mint",
                admin,
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: None,
                    auto_approve: false,
                },
            )
            .await?;

        let (_, csr) = generate_node_keypair_and_csr("worker-01")?;
        // Pre-flight RequestReceived succeeds; etcd commits; ResponseComplete fails!
        audit.fail_next_response_complete();
        let res = svc
            .consume_bootstrap_token_and_enroll(
                "req-post-commit-audit-fail",
                &EnrollmentSubmitRequest {
                    raw_token: minted.raw_token.clone(),
                    node_name: "worker-01".to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: csr,
                },
            )
            .await;
        assert!(res.is_err());

        // Guarded rollback MUST have restored the token and deleted the un-audited enrollment!
        let rec = svc
            .get_token_record(&minted.token_id)
            .await?
            .ok_or_else(|| RustoraError::internal("token missing"))?;
        assert!(!rec.consumed);
        assert!(rec.enrollment_id.is_none());
        assert_eq!(svc.list_enrollment_records(100).await?.len(), 0);
        Ok(())
    }

    async fn mint_and_enroll_pending(
        svc: &EnrollmentService,
        node_name: &str,
    ) -> Result<(MintedBootstrapToken, EnrollmentSubmitResponse)> {
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
        let minted = svc
            .create_bootstrap_token(
                &format!("req-mint-pending-{node_name}"),
                admin,
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: Some(node_name.to_owned()),
                    auto_approve: false,
                },
            )
            .await?;
        let (_, csr) = generate_node_keypair_and_csr(node_name)?;
        let enrolled = svc
            .consume_bootstrap_token_and_enroll(
                &format!("req-enroll-pending-{node_name}"),
                &EnrollmentSubmitRequest {
                    raw_token: minted.raw_token.clone(),
                    node_name: node_name.to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: csr,
                },
            )
            .await?;
        Ok((minted, enrolled))
    }

    #[tokio::test]
    async fn approve_reject_duplicate_and_poll_token_rules() -> Result<()> {
        use rustora_security::EnrollmentDecisionRequest;

        let (svc, _store, _audit) = build_service(BootstrapTokenPolicy {
            pending_enrollment_ttl_secs: 2,
            ..BootstrapTokenPolicy::default()
        })?;
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);

        // Distinct node names: Gate 2C.6.6 binds Issued names to a UID until admin revoke.
        let (_minted, enrolled) = mint_and_enroll_pending(&svc, "worker-approve").await?;
        let approved = svc
            .approve_enrollment(
                "req-approve-1",
                admin.clone(),
                enrolled.enrollment.enrollment_id,
                &EnrollmentDecisionRequest {
                    reason: Some("looks good".to_owned()),
                },
            )
            .await?;
        assert_eq!(approved.state, EnrollmentState::Issued);
        assert!(
            svc.approve_enrollment(
                "req-approve-dup",
                admin.clone(),
                enrolled.enrollment.enrollment_id,
                &EnrollmentDecisionRequest { reason: None },
            )
            .await
            .is_err()
        );
        let view = svc
            .get_enrollment_with_poll_token(
                "req-poll-ok",
                &enrolled.raw_poll_token,
                enrolled.enrollment.enrollment_id,
            )
            .await?;
        assert!(view.issued_cert_chain_pem.is_some());

        let (_m2, pending2) = mint_and_enroll_pending(&svc, "worker-reject").await?;
        let rejected = svc
            .reject_enrollment(
                "req-reject-1",
                admin.clone(),
                pending2.enrollment.enrollment_id,
                &EnrollmentDecisionRequest {
                    reason: Some("suspicious csr".to_owned()),
                },
            )
            .await?;
        assert_eq!(rejected.state, EnrollmentState::Rejected);
        assert!(
            svc.approve_enrollment(
                "req-approve-after-reject",
                admin.clone(),
                pending2.enrollment.enrollment_id,
                &EnrollmentDecisionRequest { reason: None },
            )
            .await
            .is_err()
        );
        assert!(
            svc.get_enrollment_with_poll_token(
                "req-poll-rejected",
                &pending2.raw_poll_token,
                pending2.enrollment.enrollment_id,
            )
            .await
            .is_err()
        );

        let (_m3, pending3) = mint_and_enroll_pending(&svc, "worker-expire").await?;
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert!(
            svc.approve_enrollment(
                "req-approve-expired",
                admin,
                pending3.enrollment.enrollment_id,
                &EnrollmentDecisionRequest { reason: None },
            )
            .await
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn auto_approve_post_commit_audit_failure_is_recoverable_without_serial_reuse()
    -> Result<()> {
        use rustora_security::EnrollmentDecisionRequest;

        let (svc, _store, audit) = build_service(BootstrapTokenPolicy {
            allow_global_auto_approve: true,
            ..BootstrapTokenPolicy::default()
        })?;
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
        let minted_auto = svc
            .create_bootstrap_token(
                "req-mint-auto",
                admin.clone(),
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: None,
                    auto_approve: true,
                },
            )
            .await?;
        let (_, csr_auto) = generate_node_keypair_and_csr("worker-auto")?;
        audit.fail_next_response_complete();
        let auto_err = svc
            .consume_bootstrap_token_and_enroll(
                "req-auto-audit-fail",
                &EnrollmentSubmitRequest {
                    raw_token: minted_auto.raw_token,
                    node_name: "worker-auto".to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: csr_auto,
                },
            )
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("expected auto-approve audit failure"))?;
        assert_eq!(auto_err.code(), ErrorCode::Unavailable);

        let pending_audit = svc
            .list_enrollment_records(100)
            .await?
            .into_iter()
            .find(|e| e.state == EnrollmentState::IssuedPendingAudit)
            .ok_or_else(|| RustoraError::internal("IssuedPendingAudit missing"))?;
        let serial_before = pending_audit
            .issued_serial_hex
            .clone()
            .ok_or_else(|| RustoraError::internal("serial missing"))?;
        let recovered = svc
            .recover_issuance_audit(
                "req-recover-1",
                admin,
                pending_audit.enrollment_id,
                &EnrollmentDecisionRequest {
                    reason: Some("audit sink restored".to_owned()),
                },
            )
            .await?;
        assert_eq!(recovered.state, EnrollmentState::Issued);
        assert_eq!(
            recovered.issued_serial_hex.as_deref(),
            Some(serial_before.as_str())
        );
        Ok(())
    }

    async fn seed_issued_for_renew(
        svc: &EnrollmentService,
    ) -> Result<(AuthenticatedNodeSession, String, String)> {
        let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
        let minted = svc
            .create_bootstrap_token(
                "req-renew-seed-token",
                admin.clone(),
                &BootstrapTokenCreateRequest {
                    ttl_secs: Some(300),
                    allowed_node_name: Some("renew-worker".to_owned()),
                    auto_approve: false,
                },
            )
            .await?;
        let node_uid = Uuid::new_v4();
        let (key_pem, csr) = generate_node_keypair_and_csr("renew-worker")?;
        let submitted = svc
            .consume_bootstrap_token_and_enroll(
                "req-renew-seed-enroll",
                &EnrollmentSubmitRequest {
                    raw_token: minted.raw_token,
                    node_name: "renew-worker".to_owned(),
                    node_uid,
                    csr_pem: csr,
                },
            )
            .await?;
        let approved = svc
            .approve_enrollment(
                "req-renew-seed-approve",
                admin,
                submitted.enrollment.enrollment_id,
                &EnrollmentDecisionRequest {
                    reason: Some("seed renew fixture".to_owned()),
                },
            )
            .await?;
        let serial = approved
            .issued_serial_hex
            .clone()
            .ok_or_else(|| RustoraError::internal("missing serial"))?;
        let identity = NodeIdentity::new("renew-worker", node_uid)?;
        let session = AuthenticatedNodeSession::for_tests_renew(
            identity,
            approved.enrollment_id,
            serial,
            approved.csr_spki_sha256_hex.clone(),
            approved.issued_not_before_unix.unwrap_or(0),
            approved.issued_not_after_unix.unwrap_or(1),
        );
        Ok((
            session,
            key_pem.expose_secret().clone(),
            approved.issued_cert_chain_pem.clone().unwrap_or_default(),
        ))
    }

    #[tokio::test]
    async fn renew_issues_fresh_serial_sets_previous_and_is_idempotent() -> Result<()> {
        let (svc, _store, audit) = build_service(BootstrapTokenPolicy::default())?;
        let (session, _old_key, _chain) = seed_issued_for_renew(&svc).await?;
        let (_new_key, fresh_csr) = generate_node_keypair_and_csr("renew-worker")?;

        let renewed = svc
            .renew_node_credentials("req-renew-ok", &session, &fresh_csr)
            .await?;
        assert_eq!(renewed.state, EnrollmentState::Issued);
        assert_eq!(renewed.rotation_generation, 1);
        assert_eq!(
            renewed.previous_serial_hex.as_deref(),
            Some(session.serial_hex())
        );
        assert!(renewed.previous_serial_valid_until_unix.is_some());
        assert_ne!(
            renewed.issued_serial_hex.as_deref(),
            Some(session.serial_hex())
        );
        assert!(
            renewed
                .issued_cert_chain_pem
                .as_deref()
                .is_some_and(|p| p.contains("BEGIN CERTIFICATE"))
        );
        assert!(!format!("{renewed:?}").contains("PRIVATE KEY"));

        // Idempotent retry with the same CSR returns the same active serial.
        let again = svc
            .renew_node_credentials("req-renew-idem", &session, &fresh_csr)
            .await?;
        assert_eq!(again.issued_serial_hex, renewed.issued_serial_hex);
        assert_eq!(again.rotation_generation, renewed.rotation_generation);

        let events = audit.snapshot();
        assert!(events.iter().any(|e| {
            e.outcome == AuditOutcome::Allowed
                && e.reason
                    .as_deref()
                    .is_some_and(|r| r.contains("certificate renewal succeeded"))
        }));
        Ok(())
    }

    #[tokio::test]
    async fn renew_rejects_private_key_reuse() -> Result<()> {
        let (svc, _store, _audit) = build_service(BootstrapTokenPolicy::default())?;
        let (session, _old_key, _chain) = seed_issued_for_renew(&svc).await?;
        let (_k, csr) = generate_node_keypair_and_csr("renew-worker")?;
        let validated = validate_node_csr(
            &csr,
            &NodeIdentity::new("renew-worker", session.node_uid())?,
        )?;
        let poisoned = AuthenticatedNodeSession::for_tests_renew(
            NodeIdentity::new("renew-worker", session.node_uid())?,
            session.enrollment_id(),
            session.serial_hex().to_owned(),
            validated.public_key_sha256_hex().to_owned(),
            session.not_before_unix(),
            session.not_after_unix(),
        );
        let err = svc
            .renew_node_credentials("req-renew-reuse", &poisoned, &csr)
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("key reuse must fail"))?;
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        Ok(())
    }

    #[tokio::test]
    async fn renew_post_commit_audit_failure_withholds_material() -> Result<()> {
        let (svc, _store, audit) = build_service(BootstrapTokenPolicy::default())?;
        let (session, _old_key, _chain) = seed_issued_for_renew(&svc).await?;
        let (_new_key, fresh_csr) = generate_node_keypair_and_csr("renew-worker")?;
        audit.fail_next_response_complete();
        let err = svc
            .renew_node_credentials("req-renew-audit-fail", &session, &fresh_csr)
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("audit failure must fail closed"))?;
        assert_eq!(err.code(), ErrorCode::Internal);
        let record = svc
            .get_enrollment_record(session.enrollment_id())
            .await?
            .ok_or_else(|| RustoraError::internal("enrollment missing"))?;
        assert_eq!(record.state, EnrollmentState::IssuedPendingAudit);
        assert!(record.previous_serial_hex.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn renew_ambiguous_transact_does_not_blind_retry() -> Result<()> {
        let (svc, store, _audit) = build_service(BootstrapTokenPolicy::default())?;
        let (session, _old_key, _chain) = seed_issued_for_renew(&svc).await?;
        let (_new_key, fresh_csr) = generate_node_keypair_and_csr("renew-worker")?;
        store.inject_transact_error(RustoraError::new(
            ErrorCode::Timeout,
            "simulated etcd timeout after propose",
        ));
        let err = svc
            .renew_node_credentials("req-renew-timeout", &session, &fresh_csr)
            .await
            .err()
            .ok_or_else(|| RustoraError::internal("ambiguous outcome must fail closed"))?;
        assert_eq!(err.code(), ErrorCode::Unavailable);
        let record = svc
            .get_enrollment_record(session.enrollment_id())
            .await?
            .ok_or_else(|| RustoraError::internal("enrollment missing"))?;
        // Transaction did not commit — serial unchanged.
        assert_eq!(
            record.issued_serial_hex.as_deref(),
            Some(session.serial_hex())
        );
        assert_eq!(record.rotation_generation, 0);
        Ok(())
    }

    #[tokio::test]
    async fn deliver_credentials_idempotent_and_binds_session() -> Result<()> {
        let (svc, _store, audit) = build_service(BootstrapTokenPolicy::default())?;
        let (session, _key, _chain) = seed_issued_for_renew(&svc).await?;
        let first = svc
            .deliver_current_credentials("req-deliv-1", &session)
            .await?;
        let second = svc
            .deliver_current_credentials("req-deliv-2", &session)
            .await?;
        assert_eq!(first.issued_serial_hex, second.issued_serial_hex);
        assert_eq!(first.rotation_generation, second.rotation_generation);
        assert!(
            first
                .issued_cert_chain_pem
                .as_deref()
                .is_some_and(|p| p.contains("BEGIN CERTIFICATE"))
        );
        let events = audit.snapshot();
        assert!(events.iter().any(|e| {
            e.reason
                .as_deref()
                .is_some_and(|r| r.contains("credential delivery succeeded"))
        }));
        Ok(())
    }

    #[tokio::test]
    async fn grace_completion_revokes_previous_and_is_idempotent() -> Result<()> {
        let (svc, store, audit) = build_service(BootstrapTokenPolicy::default())?;
        let (session, _key, _chain) = seed_issued_for_renew(&svc).await?;
        let (_new_key, fresh_csr) = generate_node_keypair_and_csr("renew-worker")?;
        let renewed = svc
            .renew_node_credentials("req-grace-renew", &session, &fresh_csr)
            .await?;
        let old_serial = renewed
            .previous_serial_hex
            .clone()
            .ok_or_else(|| RustoraError::internal("previous missing"))?;

        // Force grace elapsed via CAS update.
        let ek = svc.enrollment_key(session.enrollment_id())?;
        let stored = store
            .get(&ek)
            .await?
            .ok_or_else(|| RustoraError::internal("enrollment missing"))?;
        let mut record: EnrollmentRecord = serde_json::from_slice(&stored.payload)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        record.previous_serial_valid_until_unix = Some(Timestamp::now().as_second() - 1);
        store
            .put(
                &ek,
                serde_json::to_vec(&record).map_err(|e| RustoraError::internal(e.to_string()))?,
                CompareAndSwap::ExpectedVersion(stored.resource_version),
            )
            .await?;

        let cleared = svc
            .complete_rotation_grace_if_due("req-grace-done", session.enrollment_id())
            .await?;
        assert!(cleared.previous_serial_hex.is_none());
        assert!(cleared.previous_serial_valid_until_unix.is_none());
        assert!(svc.get_revocation_payload(&old_serial).await?.is_some());

        let again = svc
            .complete_rotation_grace_if_due("req-grace-again", session.enrollment_id())
            .await?;
        assert!(again.previous_serial_hex.is_none());
        let events = audit.snapshot();
        assert!(events.iter().any(|e| {
            e.reason
                .as_deref()
                .is_some_and(|r| r.contains("previous certificate superseded"))
        }));
        Ok(())
    }
}
