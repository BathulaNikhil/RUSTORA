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

use jiff::Timestamp;
use rustora_core::{ErrorCode, ResourceVersion, Result, RustoraError};
use rustora_security::{
    Action, AuditEvent, AuditOutcome, AuditSink, AuditStage, AuditedNodeCa,
    BootstrapTokenCreateRequest, BootstrapTokenPolicy, BootstrapTokenRecord, EnrollmentRecord,
    EnrollmentState, IssuedCertificateRecord, MAX_ENROLLMENT_REASON_LEN, MintedBootstrapToken,
    NodeCertIssueRequest, NodeIdentity, ParsedBootstrapToken, Principal, PrincipalKind, Redacted,
    ResourceRef, generate_bootstrap_token, generate_poll_token, parse_bootstrap_token,
    validate_bootstrap_token_id, validate_certificate_serial_hex, validate_node_csr,
    validate_node_uid_v4, verify_token_secret_constant_time,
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
        })?;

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
                })?;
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
                })?;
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
        });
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
        })?;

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
            })?;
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
        })?;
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
        })?;

        let (token_key, token_rv, token_record, identity, spki_sha256) = self
            .validate_enrollment_submission(request_id, &worker_actor, &base_resource, req)
            .await?;

        let now_unix = Timestamp::now().as_second();
        let auto_approve_effective =
            self.policy.allow_global_auto_approve && token_record.auto_approve_granted;
        let enrollment_id = Uuid::new_v4();
        let (raw_poll_token, poll_token_sha256_hex) = generate_poll_token(enrollment_id)?;

        let ctx = EnrollmentCommitContext {
            request_id,
            actor: &worker_actor,
            token_key: &token_key,
            token_rv,
            token_record: &token_record,
            identity: &identity,
            csr_pem: &req.csr_pem,
            csr_spki_sha256_hex: &spki_sha256,
            enrollment_id,
            poll_token_sha256_hex,
            now_unix,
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
                })?;
                return Err(err);
            }
        };

        self.audit_enrollment_complete_or_rollback(
            request_id,
            worker_actor,
            &token_key,
            &token_record,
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
        });
        if let Err(audit_err) = complete_audit {
            // Fail closed: if post-commit audit fails on a Pending enrollment (no cert signed),
            // atomically revert token + delete enrollment guarded by commit_rv. On Issued
            // auto-approved enrollments, NEVER delete issuedcertificates/<serial> (preserving CA
            // serial uniqueness) and still fail closed without returning the un-audited cert.
            if enrollment.state == EnrollmentState::Pending {
                let _ = self
                    .rollback_pending_enrollment(
                        token_key,
                        original_token,
                        enrollment.enrollment_id,
                        commit_rv,
                    )
                    .await;
            }
            return Err(audit_err);
        }
        Ok(())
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

    /// Lists all persisted enrollment records under the security keyspace.
    pub async fn list_enrollment_records(&self, limit: usize) -> Result<Vec<EnrollmentRecord>> {
        let prefix =
            self.keyspace
                .collection_prefix(SECURITY_API_GROUP, ENROLLMENTS_RESOURCE, None)?;
        let (objects, _) = self.store.list(&prefix, limit).await?;
        let mut records = Vec::with_capacity(objects.len());
        for obj in objects {
            records.push(deserialize_json(&obj.payload, "enrollment record")?);
        }
        Ok(records)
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
            })?;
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
            })?;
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
                )?;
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
                })?;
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
            )?;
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
                    )?;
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
                )?;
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
            )?;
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
                )?;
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
        let enrollment = build_pending_enrollment(&ctx);

        let txn = StateTransaction {
            conditions: vec![
                StateTxnCondition::ModRevisionEquals {
                    key: ctx.token_key.clone(),
                    revision: ctx.token_rv,
                },
                StateTxnCondition::KeyNotExists(enrollment_key.clone()),
            ],
            operations: vec![
                StateTxnOp::Put {
                    key: ctx.token_key.clone(),
                    payload: serialize_json(&consumed_token, "consumed token")?,
                },
                StateTxnOp::Put {
                    key: enrollment_key,
                    payload: serialize_json(&enrollment, "enrollment record")?,
                },
            ],
        };

        let commit_rv = self.store.transact(txn).await?;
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
            let enrollment = build_issued_enrollment(&ctx, issued);

            let txn = StateTransaction {
                conditions: vec![
                    StateTxnCondition::ModRevisionEquals {
                        key: ctx.token_key.clone(),
                        revision: ctx.token_rv,
                    },
                    StateTxnCondition::KeyNotExists(enrollment_key.clone()),
                    StateTxnCondition::KeyNotExists(cert_key.clone()),
                    StateTxnCondition::KeyNotExists(rev_key),
                ],
                operations: vec![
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
                ],
            };

            match self.store.transact(txn).await {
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
                    // Token is untouched -> detected certificate serial or revocation collision;
                    // retry with a fresh CSPRNG serial without overwriting existing records.
                }
                Err(err) => return Err(err),
            }
        }

        Err(RustoraError::conflict(
            "exhausted retries resolving certificate serial uniqueness collision",
        ))
    }

    fn audit_denied(
        &self,
        request_id: &str,
        actor: &Principal,
        resource: &ResourceRef,
        reason: &str,
    ) -> Result<()> {
        self.emit_audit(AuditInput {
            request_id,
            stage: AuditStage::ResponseComplete,
            principal: actor.clone(),
            action: Action::Create,
            resource: resource.clone(),
            outcome: AuditOutcome::Denied,
            reason: reason.to_owned(),
        })
    }

    fn emit_audit(&self, input: AuditInput<'_>) -> Result<()> {
        let mut event = AuditEvent::new(
            input.request_id,
            input.principal,
            input.action,
            input.resource,
            input.outcome,
        )
        .with_reason(input.reason);
        event.stage = input.stage;
        self.audit_sink.record(&event)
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

fn build_pending_enrollment(ctx: &EnrollmentCommitContext<'_>) -> EnrollmentRecord {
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
        issued_serial_hex: None,
        issued_not_before_unix: None,
        issued_not_after_unix: None,
        issued_cert_chain_pem: None,
        issued_ca_bundle_pem: None,
        decision_by: None,
        decision_reason: None,
    }
}

fn build_issued_enrollment(
    ctx: &EnrollmentCommitContext<'_>,
    issued: rustora_security::IssuedNodeCertificate,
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
        issued_serial_hex: Some(issued.serial_hex),
        issued_not_before_unix: Some(issued.not_before_unix),
        issued_not_after_unix: Some(issued.not_after_unix),
        issued_cert_chain_pem: Some(issued.cert_chain_pem),
        issued_ca_bundle_pem: Some(issued.ca_bundle_pem),
        decision_by: Some("policy:auto-approve".to_owned()),
        decision_reason: Some("global policy and per-token autoApprove authorized".to_owned()),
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

    use rustora_security::{CaPolicy, LocalClusterCa, generate_node_keypair_and_csr};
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
                let st = self
                    .state
                    .lock()
                    .map_err(|_| RustoraError::internal("lock poisoned"))?;
                let items = st
                    .entries
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .take(if limit == 0 { usize::MAX } else { limit })
                    .map(|(_, v)| v.clone())
                    .collect();
                Ok((items, ResourceVersion(st.rev)))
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

    impl AuditSink for TestAuditSink {
        fn record(&self, event: &AuditEvent) -> Result<()> {
            if let Ok(g) = self.fail.lock()
                && *g
            {
                return Err(RustoraError::unavailable("audit sink offline"));
            }
            if event.stage == AuditStage::ResponseComplete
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
}
