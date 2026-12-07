//! Cryptographic bootstrap token generation, constant-time SHA-256 verification,
//! enrollment state records, and certificate serial uniqueness records (Gate 2C.3).
//!
//! Security invariants enforced:
//! - Bootstrap token format: `rbt_<token_id>.<secret>` where `<token_id>` is a 128-bit
//!   CSPRNG lowercase hex identifier (32 chars, valid RFC 1123 label) and `<secret>` is a
//!   256-bit CSPRNG secret encoded as unpadded base64url (43 chars).
//! - Poll token format: `ept_<enrollment_uuidv4>.<secret>` with 256-bit CSPRNG secret.
//! - Raw secrets are wrapped in [`Redacted`] and NEVER serialized into `etcd` records,
//!   `AuditEvent`s, error payloads, or `Debug` output; ONLY SHA-256 digests are persisted.
//! - Token digest comparison uses `subtle::ConstantTimeEq` over decoded 32-byte digests
//!   (constant-time comparison with compiler optimization barrier).
//! - Manual enrollment approval is the default (`allow_global_auto_approve = false`);
//!   automatic approval requires BOTH global policy authorization AND explicit per-token grant.

use std::fmt;

use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use rustora_core::{Result, RustoraError};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::ca::encode_hex_lower;
use crate::node_identity::{NodeIdentity, validate_node_uid_v4, validate_rfc1123_node_name};
use crate::secret::Redacted;

/// Canonical prefix for worker bootstrap tokens (`rbt_<token_id>.<secret>`).
pub const BOOTSTRAP_TOKEN_PREFIX: &str = "rbt_";
/// Canonical prefix for enrollment status polling tokens (`ept_<enrollment_id>.<secret>`).
pub const POLL_TOKEN_PREFIX: &str = "ept_";
/// Byte length of the random `token_id` component (128 bits = 32 lowercase hex chars).
const TOKEN_ID_BYTES: usize = 16;
/// Expected string length of canonical lowercase hex `token_id`.
pub const BOOTSTRAP_TOKEN_ID_HEX_LEN: usize = TOKEN_ID_BYTES * 2;
/// Byte length of the cryptographically random secret (256 bits).
pub const TOKEN_SECRET_BYTES: usize = 32;
/// Exact length of unpadded base64url encoding for 32 random bytes (`ceil(32 * 4 / 3) == 43`).
pub const TOKEN_SECRET_B64_LEN: usize = 43;
/// Default bootstrap token TTL (15 minutes).
pub const DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 15 * 60;
/// Minimum bootstrap token TTL (2 seconds to enable real-time expiry integration tests).
pub const MIN_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 2;
/// Maximum allowed bootstrap token TTL (24 hours).
pub const MAX_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;
/// Default pending-enrollment approval window (15 minutes).
pub const DEFAULT_PENDING_ENROLLMENT_TTL_SECS: u64 = 15 * 60;
/// Minimum pending-enrollment approval window (2 seconds for expiry integration tests).
pub const MIN_PENDING_ENROLLMENT_TTL_SECS: u64 = 2;
/// Maximum pending-enrollment approval window (24 hours).
pub const MAX_PENDING_ENROLLMENT_TTL_SECS: u64 = 24 * 60 * 60;
/// Maximum length of token revocation or enrollment decision reason strings.
pub const MAX_ENROLLMENT_REASON_LEN: usize = 256;

/// Cluster policy governing bootstrap token lifetimes and auto-approval authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapTokenPolicy {
    pub default_ttl_secs: u64,
    pub min_ttl_secs: u64,
    pub max_ttl_secs: u64,
    /// Global authorization gate for automatic enrollment approval (default: `false`).
    /// Auto-approval succeeds ONLY when BOTH this flag AND the per-token grant are `true`.
    pub allow_global_auto_approve: bool,
    /// Maximum age of a `Pending` enrollment before administrative approval is rejected.
    pub pending_enrollment_ttl_secs: u64,
}

impl Default for BootstrapTokenPolicy {
    fn default() -> Self {
        Self {
            default_ttl_secs: DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS,
            min_ttl_secs: MIN_BOOTSTRAP_TOKEN_TTL_SECS,
            max_ttl_secs: MAX_BOOTSTRAP_TOKEN_TTL_SECS,
            allow_global_auto_approve: false,
            pending_enrollment_ttl_secs: DEFAULT_PENDING_ENROLLMENT_TTL_SECS,
        }
    }
}

impl BootstrapTokenPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.min_ttl_secs < MIN_BOOTSTRAP_TOKEN_TTL_SECS {
            return Err(
                RustoraError::invalid_argument("invalid bootstrap token policy").with_detail(
                    "min_ttl_secs",
                    format!("must be >= {MIN_BOOTSTRAP_TOKEN_TTL_SECS}"),
                ),
            );
        }
        if self.max_ttl_secs > MAX_BOOTSTRAP_TOKEN_TTL_SECS || self.max_ttl_secs < self.min_ttl_secs
        {
            return Err(
                RustoraError::invalid_argument("invalid bootstrap token policy").with_detail(
                    "max_ttl_secs",
                    format!(
                        "must be between min_ttl_secs ({}) and {MAX_BOOTSTRAP_TOKEN_TTL_SECS}",
                        self.min_ttl_secs
                    ),
                ),
            );
        }
        if self.default_ttl_secs < self.min_ttl_secs || self.default_ttl_secs > self.max_ttl_secs {
            return Err(
                RustoraError::invalid_argument("invalid bootstrap token policy").with_detail(
                    "default_ttl_secs",
                    "must fall within [min_ttl_secs, max_ttl_secs]",
                ),
            );
        }
        if self.pending_enrollment_ttl_secs < MIN_PENDING_ENROLLMENT_TTL_SECS
            || self.pending_enrollment_ttl_secs > MAX_PENDING_ENROLLMENT_TTL_SECS
        {
            return Err(
                RustoraError::invalid_argument("invalid bootstrap token policy").with_detail(
                    "pending_enrollment_ttl_secs",
                    format!(
                        "must be between {MIN_PENDING_ENROLLMENT_TTL_SECS} and {MAX_PENDING_ENROLLMENT_TTL_SECS}"
                    ),
                ),
            );
        }
        Ok(())
    }
}

/// Request payload for minting a single-use bootstrap token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapTokenCreateRequest {
    pub ttl_secs: Option<u64>,
    pub allowed_node_name: Option<String>,
    #[serde(default)]
    pub auto_approve: bool,
}

impl BootstrapTokenCreateRequest {
    /// Validates request parameters against the active [`BootstrapTokenPolicy`], failing closed
    /// on out-of-bounds TTL, invalid `allowed_node_name`, or unauthorized `auto_approve`.
    pub fn validate(&self, policy: &BootstrapTokenPolicy) -> Result<u64> {
        policy.validate()?;
        let ttl = self.ttl_secs.unwrap_or(policy.default_ttl_secs);
        if ttl < policy.min_ttl_secs || ttl > policy.max_ttl_secs {
            return Err(RustoraError::invalid_argument(
                "requested bootstrap token TTL is outside policy bounds",
            )
            .with_detail(
                "ttl_secs",
                format!(
                    "must be between {} and {} seconds",
                    policy.min_ttl_secs, policy.max_ttl_secs
                ),
            ));
        }

        if let Some(ref node_name) = self.allowed_node_name {
            validate_rfc1123_node_name(node_name)?;
        }

        if self.auto_approve && !policy.allow_global_auto_approve {
            return Err(RustoraError::permission_denied(
                "auto-approval bootstrap token creation is disabled by cluster policy",
            )
            .with_detail(
                "auto_approve",
                "requires global cluster allow_global_auto_approve=true",
            ));
        }

        Ok(ttl)
    }
}

/// One-time minted bootstrap token returned to an authorized operator.
///
/// The raw secret (`rbt_<token_id>.<secret>`) is wrapped in [`Redacted`] and NEVER persisted.
#[derive(Clone)]
pub struct MintedBootstrapToken {
    pub token_id: String,
    pub raw_token: Redacted<String>,
    pub expires_at_unix: i64,
    pub allowed_node_name: Option<String>,
    pub auto_approve_granted: bool,
}

impl fmt::Debug for MintedBootstrapToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedBootstrapToken")
            .field("token_id", &self.token_id)
            .field("raw_token", &self.raw_token)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("allowed_node_name", &self.allowed_node_name)
            .field("auto_approve_granted", &self.auto_approve_granted)
            .finish()
    }
}

/// Parsed components of a raw bootstrap token (`rbt_<token_id>.<secret>`).
#[derive(Clone)]
pub struct ParsedBootstrapToken {
    pub token_id: String,
    pub secret: Redacted<String>,
}

impl fmt::Debug for ParsedBootstrapToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedBootstrapToken")
            .field("token_id", &self.token_id)
            .field("secret", &self.secret)
            .finish()
    }
}

/// Parsed components of a raw enrollment poll token (`ept_<enrollment_id>.<secret>`).
#[derive(Clone)]
pub struct ParsedPollToken {
    pub enrollment_id: Uuid,
    pub secret: Redacted<String>,
}

impl fmt::Debug for ParsedPollToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedPollToken")
            .field("enrollment_id", &self.enrollment_id)
            .field("secret", &self.secret)
            .finish()
    }
}

/// Authoritative bootstrap token metadata persisted in `etcd`.
///
/// Stores ONLY `secret_sha256_hex` (SHA-256 digest of the 256-bit secret); raw token secrets
/// are NEVER persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapTokenRecord {
    pub token_id: String,
    pub secret_sha256_hex: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub created_by: String,
    pub allowed_node_name: Option<String>,
    pub auto_approve_granted: bool,
    pub consumed: bool,
    pub consumed_at_unix: Option<i64>,
    pub consumed_by_node_name: Option<String>,
    pub consumed_by_node_uid: Option<Uuid>,
    pub enrollment_id: Option<Uuid>,
    pub revoked: bool,
    pub revoked_at_unix: Option<i64>,
    pub revoked_by: Option<String>,
    pub revocation_reason: Option<String>,
}

impl BootstrapTokenRecord {
    /// Verifies that `candidate_secret` matches `secret_sha256_hex` in constant time, then
    /// verifies lifecycle state (not revoked, not consumed, not expired) and `allowed_node_name`.
    ///
    /// Constant-time digest verification ALWAYS runs first so unauthenticated callers cannot
    /// probe token expiration, consumption, revocation, or node restrictions.
    pub fn verify_usable_for_enrollment(
        &self,
        candidate_secret: &Redacted<String>,
        identity: &NodeIdentity,
        now_unix: i64,
    ) -> Result<()> {
        if !verify_token_secret_constant_time(
            candidate_secret.expose_secret(),
            &self.secret_sha256_hex,
        ) {
            return Err(RustoraError::unauthenticated(
                "invalid bootstrap token credentials",
            ));
        }

        if self.revoked {
            return Err(RustoraError::unauthenticated(
                "bootstrap token has been revoked",
            ));
        }

        if self.consumed {
            return Err(RustoraError::unauthenticated(
                "bootstrap token has already been consumed",
            ));
        }

        if now_unix >= self.expires_at_unix {
            return Err(RustoraError::unauthenticated("bootstrap token has expired"));
        }

        if let Some(ref allowed) = self.allowed_node_name
            && allowed != identity.node_name()
        {
            return Err(RustoraError::permission_denied(
                "bootstrap token is restricted to a different node name",
            )
            .with_detail("node_name", "does not match token allowed_node_name"));
        }

        Ok(())
    }
}

/// Authoritative lifecycle state of a worker node enrollment request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnrollmentState {
    Pending,
    Issued,
    /// Certificate material and serial registry entry are committed in `etcd`, but the
    /// required post-commit audit record could not be written. The signed certificate MUST
    /// NOT be returned to workers until an authorized administrator recovers the audit trail
    /// (`recover_issuance_audit`). The existing certificate serial is NEVER reused or reissued.
    IssuedPendingAudit,
    Rejected,
    Revoked,
}

impl EnrollmentState {
    pub const fn is_terminal_rejection(&self) -> bool {
        matches!(self, Self::Rejected | Self::Revoked)
    }

    pub const fn has_committed_certificate(&self) -> bool {
        matches!(self, Self::Issued | Self::IssuedPendingAudit)
    }

    pub const fn exposes_certificate_material(&self) -> bool {
        matches!(self, Self::Issued)
    }

    /// Gate 2C.5 WP3: only fully issued (audited) enrollments may authenticate via worker mTLS.
    ///
    /// `IssuedPendingAudit` is intentionally excluded until audit recovery completes.
    pub const fn is_eligible_for_worker_mtls_auth(&self) -> bool {
        matches!(self, Self::Issued)
    }
}

/// Administrative decision payload for approve/reject/recover operations (Gate 2C.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentDecisionRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Default dual-validity grace after successful renew before the prior serial is superseded
/// (`ADR-026` / `PROPOSAL-2C6-OVERLAP-01`). Gate 2C.6.3 performs grace-end supersession.
pub const DEFAULT_RENEWAL_OVERLAP_GRACE_SECS: i64 = 300;
/// Schema version for typed v1 rotation-grace revocation payloads (`ADR-028`).
pub const REVOCATION_RECORD_SCHEMA_VERSION: u32 = 1;
/// Schema version for typed v2 admin/emergency revocation payloads (`ADR-028`).
pub const REVOCATION_RECORD_SCHEMA_VERSION_V2: u32 = 2;
/// Maximum allowed renew overlap grace (`ADR-026`).
pub const MAX_RENEWAL_OVERLAP_GRACE_SECS: i64 = 3600;
/// Minimum `Idempotency-Key` / `operationId` length (`ADR-028`).
pub const MIN_REVOCATION_OPERATION_ID_LEN: usize = 8;
/// Maximum `Idempotency-Key` / `operationId` length (`ADR-028`).
pub const MAX_REVOCATION_OPERATION_ID_LEN: usize = 128;

/// Authoritative worker enrollment record persisted atomically in `etcd` in the same
/// transaction that marks the bootstrap token consumed.
///
/// Gate 2C.6 renew extends this record with optional previous-serial grace fields. Missing
/// fields deserialize as absent/`0` for forward-compatible reads of Gate 2C.3–2C.5 records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentRecord {
    pub enrollment_id: Uuid,
    pub token_id: String,
    pub node_name: String,
    pub node_uid: Uuid,
    pub csr_pem: String,
    pub csr_spki_sha256_hex: String,
    pub poll_token_sha256_hex: String,
    pub auto_approve_effective: bool,
    pub state: EnrollmentState,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
    /// Absolute unix expiry after which `Pending` enrollments can no longer be approved.
    pub expires_at_unix: i64,
    pub issued_serial_hex: Option<String>,
    pub issued_not_before_unix: Option<i64>,
    pub issued_not_after_unix: Option<i64>,
    pub issued_cert_chain_pem: Option<String>,
    pub issued_ca_bundle_pem: Option<String>,
    pub decision_by: Option<String>,
    pub decision_reason: Option<String>,
    /// Prior leaf serial retained during post-renew dual-validity grace (`ADR-026`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_serial_hex: Option<String>,
    /// Exclusive unix end of previous-serial authentication eligibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_serial_valid_until_unix: Option<i64>,
    /// Monotonic renew counter (CAS concurrency / observability).
    #[serde(default)]
    pub rotation_generation: u64,
}

impl EnrollmentRecord {
    /// Returns true when a `Pending` enrollment has exceeded its approval window.
    pub fn is_pending_expired(&self, now_unix: i64) -> bool {
        self.state == EnrollmentState::Pending && now_unix >= self.expires_at_unix
    }

    /// Whether `serial_hex` may authenticate: active issued serial (`Issued` only) or
    /// previous serial still inside grace (`Issued` or renew-audit `IssuedPendingAudit`).
    #[must_use]
    pub fn accepts_serial_for_mtls(&self, serial_hex: &str, now_unix: i64) -> bool {
        if self.state == EnrollmentState::Issued
            && self.issued_serial_hex.as_deref() == Some(serial_hex)
        {
            return true;
        }
        self.previous_serial_in_grace(serial_hex, now_unix)
    }

    /// Previous serial is eligible only while `now_unix < previous_serial_valid_until_unix`.
    ///
    /// Allowed for `Issued` and for `IssuedPendingAudit` after a renew whose post-commit audit
    /// failed, so the worker can keep authenticating with the prior leaf until audit recovery.
    #[must_use]
    pub fn previous_serial_in_grace(&self, serial_hex: &str, now_unix: i64) -> bool {
        matches!(
            (
                self.state,
                self.previous_serial_hex.as_deref(),
                self.previous_serial_valid_until_unix,
            ),
            (
                EnrollmentState::Issued | EnrollmentState::IssuedPendingAudit,
                Some(prev),
                Some(until),
            ) if prev == serial_hex && now_unix < until
        )
    }

    /// True when a previous serial is present and its grace window has elapsed (exclusive end).
    #[must_use]
    pub fn previous_grace_elapsed(&self, now_unix: i64) -> bool {
        matches!(
            (
                self.previous_serial_hex.as_ref(),
                self.previous_serial_valid_until_unix
            ),
            (Some(_), Some(until)) if now_unix >= until
        )
    }

    /// True when the active issued leaf is past `notAfter` (exclusive end, server time).
    #[must_use]
    pub fn is_issued_certificate_expired(&self, now_unix: i64) -> bool {
        matches!(self.issued_not_after_unix, Some(not_after) if now_unix >= not_after)
    }

    /// Whether this enrollment may be retired by a same-name / same-UID bootstrap recovery.
    ///
    /// Recoverable when revoked, rejected, expired-pending, or Issued with an expired leaf.
    /// Live (unexpired) Issued enrollments are **not** recoverable — admin revoke first.
    #[must_use]
    pub fn is_recoverable_for_bootstrap_reenroll(&self, now_unix: i64) -> bool {
        match self.state {
            EnrollmentState::Revoked | EnrollmentState::Rejected => true,
            EnrollmentState::Pending => self.is_pending_expired(now_unix),
            EnrollmentState::Issued | EnrollmentState::IssuedPendingAudit => {
                self.is_issued_certificate_expired(now_unix)
            }
        }
    }

    /// Validates that this Issued enrollment may renew at `now_unix` for `presenting_serial`.
    pub fn assert_renewable(&self, presenting_serial: &str, now_unix: i64) -> Result<()> {
        match self.state {
            EnrollmentState::Issued => {}
            EnrollmentState::IssuedPendingAudit => {
                return Err(RustoraError::failed_precondition(
                    "enrollment issuance audit is incomplete; renew is blocked until recovery",
                ));
            }
            EnrollmentState::Pending => {
                return Err(RustoraError::failed_precondition(
                    "pending enrollment has no issued certificate to renew",
                ));
            }
            EnrollmentState::Rejected => {
                return Err(RustoraError::conflict(
                    "rejected enrollment cannot renew credentials",
                ));
            }
            EnrollmentState::Revoked => {
                return Err(RustoraError::unauthenticated(
                    "revoked enrollment cannot renew credentials",
                ));
            }
        }
        if self.issued_cert_chain_pem.is_none() || self.issued_ca_bundle_pem.is_none() {
            return Err(RustoraError::internal(
                "issued enrollment is missing committed certificate material",
            ));
        }
        if self.is_issued_certificate_expired(now_unix) {
            return Err(RustoraError::unauthenticated(
                "expired worker certificate cannot renew; bootstrap re-enrollment is required",
            ));
        }
        let Some(active) = self.issued_serial_hex.as_deref() else {
            return Err(RustoraError::internal(
                "issued enrollment is missing issued_serial_hex",
            ));
        };
        if presenting_serial == active {
            return Ok(());
        }
        if self.previous_serial_in_grace(presenting_serial, now_unix) {
            return Ok(());
        }
        Err(RustoraError::unauthenticated(
            "presenting certificate serial is not the active or grace-eligible serial for this enrollment",
        ))
    }

    /// Validates that this enrollment may still be approved at `now_unix`.
    pub fn assert_approvable(&self, now_unix: i64) -> Result<()> {
        match self.state {
            EnrollmentState::Pending => {
                if now_unix >= self.expires_at_unix {
                    return Err(RustoraError::failed_precondition(
                        "pending enrollment has expired and can no longer be approved",
                    ));
                }
                Ok(())
            }
            EnrollmentState::Issued | EnrollmentState::IssuedPendingAudit => {
                Err(RustoraError::conflict(
                    "enrollment has already been approved; duplicate certificate issuance is forbidden",
                ))
            }
            EnrollmentState::Rejected => Err(RustoraError::conflict(
                "enrollment was rejected and cannot be approved",
            )),
            EnrollmentState::Revoked => Err(RustoraError::conflict(
                "enrollment was revoked and cannot be approved",
            )),
        }
    }

    /// Validates that this enrollment may still be rejected at `now_unix`.
    pub fn assert_rejectable(&self) -> Result<()> {
        match self.state {
            EnrollmentState::Pending => Ok(()),
            EnrollmentState::Issued | EnrollmentState::IssuedPendingAudit => {
                Err(RustoraError::conflict(
                    "enrollment already has a committed certificate and cannot be rejected",
                ))
            }
            EnrollmentState::Rejected => {
                Err(RustoraError::conflict("enrollment is already rejected"))
            }
            EnrollmentState::Revoked => {
                Err(RustoraError::conflict("enrollment is already revoked"))
            }
        }
    }

    /// Validates that this enrollment is eligible for authorized issuance-audit recovery.
    pub fn assert_recoverable_issuance_audit(&self) -> Result<()> {
        match self.state {
            EnrollmentState::IssuedPendingAudit => {
                if self.issued_serial_hex.is_none()
                    || self.issued_cert_chain_pem.is_none()
                    || self.issued_ca_bundle_pem.is_none()
                {
                    return Err(RustoraError::internal(
                        "IssuedPendingAudit enrollment is missing committed certificate material",
                    ));
                }
                Ok(())
            }
            EnrollmentState::Issued => Err(RustoraError::conflict(
                "enrollment audit trail is already complete",
            )),
            EnrollmentState::Pending => Err(RustoraError::failed_precondition(
                "pending enrollment has no committed certificate to recover",
            )),
            EnrollmentState::Rejected | EnrollmentState::Revoked => Err(RustoraError::conflict(
                "rejected or revoked enrollments cannot recover issuance audit",
            )),
        }
    }

    /// Builds a worker-visible poll view that NEVER returns certificate material for
    /// `IssuedPendingAudit` (recoverable but un-audited) states.
    pub fn to_poll_view(&self) -> EnrollmentPollView {
        let expose_certs = self.state.exposes_certificate_material();
        EnrollmentPollView {
            enrollment_id: self.enrollment_id,
            node_name: self.node_name.clone(),
            node_uid: self.node_uid,
            state: self.state,
            created_at_unix: self.created_at_unix,
            updated_at_unix: self.updated_at_unix,
            expires_at_unix: self.expires_at_unix,
            issued_serial_hex: if expose_certs {
                self.issued_serial_hex.clone()
            } else {
                None
            },
            issued_not_before_unix: if expose_certs {
                self.issued_not_before_unix
            } else {
                None
            },
            issued_not_after_unix: if expose_certs {
                self.issued_not_after_unix
            } else {
                None
            },
            issued_cert_chain_pem: if expose_certs {
                self.issued_cert_chain_pem.clone()
            } else {
                None
            },
            issued_ca_bundle_pem: if expose_certs {
                self.issued_ca_bundle_pem.clone()
            } else {
                None
            },
            decision_reason: self.decision_reason.clone(),
        }
    }
}

/// Worker-safe enrollment status view returned by poll-token authenticated retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentPollView {
    pub enrollment_id: Uuid,
    pub node_name: String,
    pub node_uid: Uuid,
    pub state: EnrollmentState,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
    pub expires_at_unix: i64,
    pub issued_serial_hex: Option<String>,
    pub issued_not_before_unix: Option<i64>,
    pub issued_not_after_unix: Option<i64>,
    pub issued_cert_chain_pem: Option<String>,
    pub issued_ca_bundle_pem: Option<String>,
    pub decision_reason: Option<String>,
}

/// Closed admin-selectable / system revocation reason codes (`ADR-028`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum RevocationReasonCode {
    Compromised,
    Decommissioned,
    Admin,
    Emergency,
    Other,
    /// System / v1 grace only — not selectable by the admin API.
    RotatedSuperseded,
}

impl RevocationReasonCode {
    /// Whether this reason may appear in the administrator revoke request body.
    #[must_use]
    pub const fn is_admin_selectable(self) -> bool {
        !matches!(self, Self::RotatedSuperseded)
    }

    /// Emergency/Compromised force previous-in-grace revocation (`ADR-028`).
    #[must_use]
    pub const fn forces_previous_in_grace_revoke(self) -> bool {
        matches!(self, Self::Emergency | Self::Compromised)
    }
}

/// Derived revocation source (`ADR-028`); never trusted from the client body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationSource {
    AdminApi,
    EmergencyApi,
    RotationGrace,
}

impl RevocationSource {
    #[must_use]
    pub const fn from_admin_reason(reason: RevocationReasonCode) -> Self {
        match reason {
            RevocationReasonCode::Emergency => Self::EmergencyApi,
            _ => Self::AdminApi,
        }
    }
}

/// Typed create-only v1 revocation payload (WP 2C.6.3 rotation grace supersession).
///
/// Key presence under `revocations/<serial>` remains the fail-closed authn authority.
/// v1 records are immutable and must not be rewritten to v2 (`ADR-028`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationRecord {
    pub schema_version: u32,
    pub serial_hex: String,
    pub revoked_at_unix: i64,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_generation: Option<u64>,
}

impl RevocationRecord {
    #[must_use]
    pub fn rotation_grace_superseded(
        serial_hex: impl Into<String>,
        revoked_at_unix: i64,
        enrollment_id: Uuid,
        node_uid: Uuid,
        rotation_generation: u64,
    ) -> Self {
        Self {
            schema_version: REVOCATION_RECORD_SCHEMA_VERSION,
            serial_hex: serial_hex.into(),
            revoked_at_unix,
            reason: "rotation_grace_superseded".to_owned(),
            enrollment_id: Some(enrollment_id),
            node_uid: Some(node_uid),
            rotation_generation: Some(rotation_generation),
        }
    }

    /// Read-only interpretive mapping (`ADR-028`): v1 grace reason ≡ `RotatedSuperseded`.
    #[must_use]
    pub fn interpretive_reason_code(&self) -> Option<RevocationReasonCode> {
        if self.schema_version == REVOCATION_RECORD_SCHEMA_VERSION
            && self.reason == "rotation_grace_superseded"
        {
            Some(RevocationReasonCode::RotatedSuperseded)
        } else {
            None
        }
    }
}

/// Typed create-only v2 admin/emergency revocation payload (`ADR-028`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRevocationRecord {
    pub schema_version: u32,
    pub serial_hex: String,
    pub node_name: String,
    pub node_uid: Uuid,
    pub enrollment_id: Uuid,
    pub issuer_serial_hex: String,
    pub spki_sha256_hex: String,
    pub revoked_at_unix: i64,
    pub revoked_by: String,
    pub revoked_by_kind: crate::identity::PrincipalKind,
    pub reason_code: RevocationReasonCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_detail: Option<String>,
    pub source: RevocationSource,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_generation: Option<u64>,
}

impl AdminRevocationRecord {
    /// Validates required v2 invariants after construction / deserialization.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != REVOCATION_RECORD_SCHEMA_VERSION_V2 {
            return Err(RustoraError::failed_precondition(format!(
                "unsupported admin revocation schema version {}",
                self.schema_version
            )));
        }
        validate_certificate_serial_hex(&self.serial_hex)?;
        validate_rfc1123_node_name(&self.node_name)?;
        validate_node_uid_v4(self.node_uid)?;
        if self.issuer_serial_hex.is_empty() || !is_lowercase_hex(&self.issuer_serial_hex) {
            return Err(RustoraError::invalid_argument(
                "issuerSerialHex must be non-empty lowercase hex",
            ));
        }
        if self.spki_sha256_hex.len() != 64 || !is_lowercase_hex(&self.spki_sha256_hex) {
            return Err(RustoraError::invalid_argument(
                "spkiSha256Hex must be 64 lowercase hex characters",
            ));
        }
        validate_revocation_operation_id(&self.operation_id)?;
        if self.revoked_by.is_empty() || self.revoked_by.len() > 128 {
            return Err(RustoraError::invalid_argument(
                "revokedBy must be a non-empty sanitized subject <= 128 chars",
            ));
        }
        if matches!(self.reason_code, RevocationReasonCode::Other)
            && self
                .reason_detail
                .as_ref()
                .is_none_or(|d| d.trim().is_empty())
        {
            return Err(RustoraError::invalid_argument(
                "reasonDetail is required when reasonCode is Other",
            ));
        }
        if let Some(detail) = &self.reason_detail
            && detail.len() > MAX_ENROLLMENT_REASON_LEN
        {
            return Err(RustoraError::invalid_argument(format!(
                "reasonDetail exceeds maximum length {MAX_ENROLLMENT_REASON_LEN}"
            )));
        }
        Ok(())
    }
}

/// Discriminated revocation payload for admin typed decode (`ADR-028`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedRevocationRecord {
    V1(RevocationRecord),
    V2(AdminRevocationRecord),
}

/// Parses a revocation etcd payload for admin inspection. Unknown versions fail closed.
pub fn parse_revocation_record_payload(payload: &[u8]) -> Result<ParsedRevocationRecord> {
    let value: serde_json::Value = serde_json::from_slice(payload).map_err(|err| {
        RustoraError::failed_precondition(format!("corrupt revocation payload: {err}"))
    })?;
    let version = value
        .get("schemaVersion")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            RustoraError::failed_precondition("revocation payload missing schemaVersion")
        })?;
    match version {
        1 => {
            let record: RevocationRecord = serde_json::from_value(value).map_err(|err| {
                RustoraError::failed_precondition(format!("invalid v1 revocation record: {err}"))
            })?;
            if record.schema_version != REVOCATION_RECORD_SCHEMA_VERSION {
                return Err(RustoraError::failed_precondition(
                    "v1 revocation schemaVersion mismatch",
                ));
            }
            Ok(ParsedRevocationRecord::V1(record))
        }
        2 => {
            let record: AdminRevocationRecord = serde_json::from_value(value).map_err(|err| {
                RustoraError::failed_precondition(format!("invalid v2 revocation record: {err}"))
            })?;
            record.validate()?;
            Ok(ParsedRevocationRecord::V2(record))
        }
        other => Err(RustoraError::failed_precondition(format!(
            "unsupported revocation schema version {other}"
        ))),
    }
}

/// Validates `Idempotency-Key` / operation ID (`ADR-028`: printable, 8..=128).
pub fn validate_revocation_operation_id(operation_id: &str) -> Result<()> {
    let len = operation_id.len();
    if !(MIN_REVOCATION_OPERATION_ID_LEN..=MAX_REVOCATION_OPERATION_ID_LEN).contains(&len) {
        return Err(RustoraError::invalid_argument(format!(
            "Idempotency-Key must be {MIN_REVOCATION_OPERATION_ID_LEN}..={MAX_REVOCATION_OPERATION_ID_LEN} characters"
        )));
    }
    if !operation_id
        .chars()
        .all(|c| c.is_ascii_graphic() && c != ' ')
    {
        return Err(RustoraError::invalid_argument(
            "Idempotency-Key must be printable ASCII without spaces",
        ));
    }
    Ok(())
}

fn is_lowercase_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Authoritative issued certificate serial registry entry persisted in `etcd` with
/// `KeyNotExists` CAS preconditions to enforce cluster-wide certificate serial uniqueness
/// without ever overwriting existing certificate or revocation records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedCertificateRecord {
    pub serial_hex: String,
    pub node_name: String,
    pub node_uid: Uuid,
    pub enrollment_id: Uuid,
    pub spki_sha256_hex: String,
    pub issuer_serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub issued_at_unix: i64,
}

/// Validates a canonical bootstrap `token_id` (32 lowercase hexadecimal ASCII characters).
pub fn validate_bootstrap_token_id(token_id: &str) -> Result<()> {
    if token_id.len() != BOOTSTRAP_TOKEN_ID_HEX_LEN
        || !token_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RustoraError::invalid_argument("invalid bootstrap token ID")
            .with_detail("token_id", "must be 32 lowercase hexadecimal characters"));
    }
    Ok(())
}

/// Validates a canonical X.509 certificate `serial_hex` (16..=40 lowercase hex characters,
/// non-zero, valid RFC 1123 DNS label for `etcd` keyspace safety).
pub fn validate_certificate_serial_hex(serial_hex: &str) -> Result<()> {
    if serial_hex.len() < 16
        || serial_hex.len() > 40
        || !serial_hex.len().is_multiple_of(2)
        || !serial_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || serial_hex.bytes().all(|b| b == b'0')
    {
        return Err(
            RustoraError::invalid_argument("invalid certificate serial_hex").with_detail(
                "serial_hex",
                "must be 16..=40 even-length non-zero lowercase hexadecimal characters",
            ),
        );
    }
    Ok(())
}

/// Generates a cryptographically secure single-use bootstrap token in the approved format
/// `rbt_<token_id>.<secret>` using `ring::rand::SystemRandom` (128-bit ID + 256-bit secret).
///
/// Returns `(token_id, raw_token_redacted, secret_sha256_hex)`.
pub fn generate_bootstrap_token() -> Result<(String, Redacted<String>, String)> {
    let rng = SystemRandom::new();
    let mut id_bytes = [0u8; TOKEN_ID_BYTES];
    let mut secret_bytes = [0u8; TOKEN_SECRET_BYTES];
    rng.fill(&mut id_bytes)
        .map_err(|_| RustoraError::internal("OS CSPRNG failed while generating token_id"))?;
    rng.fill(&mut secret_bytes).map_err(|_| {
        RustoraError::internal("OS CSPRNG failed while generating bootstrap secret")
    })?;

    let token_id = encode_hex_lower(&id_bytes);
    let mut secret = encode_base64url_no_pad(&secret_bytes);
    secret_bytes.zeroize();
    let secret_sha256_hex = sha256_token_secret_hex(&secret);
    let raw_token = format!("{BOOTSTRAP_TOKEN_PREFIX}{token_id}.{secret}");
    secret.zeroize();

    Ok((token_id, Redacted::new(raw_token), secret_sha256_hex))
}

/// Strictly parses a raw bootstrap token (`rbt_<token_id>.<secret>`), rejecting malformed
/// framing, invalid IDs, wrong secret lengths, whitespace, or non-base64url characters.
pub fn parse_bootstrap_token(raw: &str) -> Result<ParsedBootstrapToken> {
    let Some(rest) = raw.strip_prefix(BOOTSTRAP_TOKEN_PREFIX) else {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    };
    let mut parts = rest.split('.');
    let Some(token_id) = parts.next() else {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    };
    let Some(secret) = parts.next() else {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    };
    if parts.next().is_some() {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    }

    if validate_bootstrap_token_id(token_id).is_err() || !is_valid_token_secret_b64(secret) {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    }

    Ok(ParsedBootstrapToken {
        token_id: token_id.to_owned(),
        secret: Redacted::new(secret.to_owned()),
    })
}

/// Generates a cryptographically secure 256-bit enrollment poll token (`ept_<enrollment_id>.<secret>`).
///
/// Returns `(raw_poll_token_redacted, secret_sha256_hex)`.
pub fn generate_poll_token(enrollment_id: Uuid) -> Result<(Redacted<String>, String)> {
    validate_node_uid_v4(enrollment_id)?;
    let rng = SystemRandom::new();
    let mut secret_bytes = [0u8; TOKEN_SECRET_BYTES];
    rng.fill(&mut secret_bytes)
        .map_err(|_| RustoraError::internal("OS CSPRNG failed while generating poll secret"))?;

    let mut secret = encode_base64url_no_pad(&secret_bytes);
    secret_bytes.zeroize();
    let secret_sha256_hex = sha256_token_secret_hex(&secret);
    let raw_token = format!("{POLL_TOKEN_PREFIX}{enrollment_id}.{secret}");
    secret.zeroize();
    Ok((Redacted::new(raw_token), secret_sha256_hex))
}

/// Strictly parses an enrollment poll token (`ept_<enrollment_id>.<secret>`).
pub fn parse_poll_token(raw: &str) -> Result<ParsedPollToken> {
    let Some(rest) = raw.strip_prefix(POLL_TOKEN_PREFIX) else {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    };
    let mut parts = rest.split('.');
    let (Some(raw_id), Some(secret), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    };
    let Ok(enrollment_id) = Uuid::parse_str(raw_id) else {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    };
    if raw_id.len() != 36
        || enrollment_id.hyphenated().to_string() != raw_id
        || validate_node_uid_v4(enrollment_id).is_err()
        || !is_valid_token_secret_b64(secret)
    {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    }
    Ok(ParsedPollToken {
        enrollment_id,
        secret: Redacted::new(secret.to_owned()),
    })
}

/// Computes the canonical lowercase SHA-256 hex digest of a token secret.
pub fn sha256_token_secret_hex(secret: &str) -> String {
    let digest_bytes = digest::digest(&digest::SHA256, secret.as_bytes());
    encode_hex_lower(digest_bytes.as_ref())
}

/// Compares `candidate_secret`'s SHA-256 digest against `expected_sha256_hex` in constant time
/// using `subtle::ConstantTimeEq` over raw 32-byte digests.
pub fn verify_token_secret_constant_time(
    candidate_secret: &str,
    expected_sha256_hex: &str,
) -> bool {
    let Some(expected_bytes) = decode_sha256_hex(expected_sha256_hex) else {
        return false;
    };
    let candidate_digest = digest::digest(&digest::SHA256, candidate_secret.as_bytes());
    bool::from(candidate_digest.as_ref().ct_eq(&expected_bytes))
}

fn is_valid_token_secret_b64(secret: &str) -> bool {
    let bytes = secret.as_bytes();
    if bytes.len() != TOKEN_SECRET_B64_LEN
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    // For 32 bytes (256 bits) encoded in unpadded base64url (43 chars = 258 bits),
    // the bottom 2 padding bits of the 43rd character MUST be zero (canonical encoding).
    matches!(
        bytes[TOKEN_SECRET_B64_LEN - 1],
        b'A' | b'E'
            | b'I'
            | b'M'
            | b'Q'
            | b'U'
            | b'Y'
            | b'c'
            | b'g'
            | b'k'
            | b'o'
            | b's'
            | b'w'
            | b'0'
            | b'4'
            | b'8'
    )
}

fn encode_base64url_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let (chunks, rem) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn generates_parses_and_verifies_256bit_bootstrap_and_poll_tokens() -> Result<()> {
        let mut seen_ids = HashSet::new();
        let mut seen_digests = HashSet::new();
        for _ in 0..32 {
            let (token_id, raw, digest_hex) = generate_bootstrap_token()?;
            assert_eq!(token_id.len(), BOOTSTRAP_TOKEN_ID_HEX_LEN);
            assert_eq!(digest_hex.len(), 64);
            assert!(raw.expose_secret().starts_with(BOOTSTRAP_TOKEN_PREFIX));
            assert!(seen_ids.insert(token_id.clone()));
            assert!(seen_digests.insert(digest_hex.clone()));

            let parsed = parse_bootstrap_token(raw.expose_secret())?;
            assert_eq!(parsed.token_id, token_id);
            assert_eq!(parsed.secret.expose_secret().len(), TOKEN_SECRET_B64_LEN);
            assert!(verify_token_secret_constant_time(
                parsed.secret.expose_secret(),
                &digest_hex
            ));

            // Flip one character in secret -> constant-time check rejects.
            let mut wrong = parsed.secret.expose_secret().clone();
            let replacement = if wrong.starts_with('A') { "B" } else { "A" };
            wrong.replace_range(0..1, replacement);
            assert!(!verify_token_secret_constant_time(&wrong, &digest_hex));

            // Redaction check: Debug never leaks raw secret.
            let minted = MintedBootstrapToken {
                token_id: token_id.clone(),
                raw_token: raw.clone(),
                expires_at_unix: 1_900_000_000,
                allowed_node_name: None,
                auto_approve_granted: false,
            };
            assert!(
                !format!("{minted:?}").contains(parsed.secret.expose_secret()),
                "MintedBootstrapToken Debug leaked secret"
            );
            assert!(
                !format!("{parsed:?}").contains(parsed.secret.expose_secret()),
                "ParsedBootstrapToken Debug leaked secret"
            );
        }

        // Poll token round-trip & negative cases.
        let enrollment_id = Uuid::new_v4();
        let (raw_poll, poll_digest) = generate_poll_token(enrollment_id)?;
        let parsed_poll = parse_poll_token(raw_poll.expose_secret())?;
        assert_eq!(parsed_poll.enrollment_id, enrollment_id);
        assert!(verify_token_secret_constant_time(
            parsed_poll.secret.expose_secret(),
            &poll_digest
        ));

        // Malformed tokens rejected fail-closed.
        for bad in [
            "",
            "rbt_short.secret",
            "wrong_0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "rbt_0123456789abcdef0123456789abcdef.short",
            "rbt_0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.extra",
            "rbt_0123456789ABCDEF0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            // Non-canonical trailing bits on 43rd base64url char ('B' has bit 0 set).
            "rbt_0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
        ] {
            assert!(parse_bootstrap_token(bad).is_err());
        }
        assert!(!verify_token_secret_constant_time(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "not-a-valid-sha256-hex"
        ));
        Ok(())
    }

    #[test]
    fn enforces_bootstrap_token_policy_and_record_lifecycle_checks() -> Result<()> {
        let default_policy = BootstrapTokenPolicy::default();
        assert!(!default_policy.allow_global_auto_approve);
        default_policy.validate()?;

        // Auto-approve request rejected when global policy disables it.
        let auto_req = BootstrapTokenCreateRequest {
            ttl_secs: Some(600),
            allowed_node_name: Some("worker-01".to_owned()),
            auto_approve: true,
        };
        assert!(auto_req.validate(&default_policy).is_err());

        // Out-of-bounds TTL & invalid RFC 1123 node name rejected.
        assert!(
            BootstrapTokenCreateRequest {
                ttl_secs: Some(MAX_BOOTSTRAP_TOKEN_TTL_SECS + 1),
                allowed_node_name: None,
                auto_approve: false,
            }
            .validate(&default_policy)
            .is_err()
        );
        assert!(
            BootstrapTokenCreateRequest {
                ttl_secs: Some(600),
                allowed_node_name: Some("UPPERCASE_BAD".to_owned()),
                auto_approve: false,
            }
            .validate(&default_policy)
            .is_err()
        );

        // Record verification order: digest mismatch, revoked, consumed, expired, wrong node.
        let (token_id, raw, secret_sha256_hex) = generate_bootstrap_token()?;
        let parsed = parse_bootstrap_token(raw.expose_secret())?;
        let worker1 = NodeIdentity::new("worker-01", Uuid::new_v4())?;
        let worker2 = NodeIdentity::new("worker-02", Uuid::new_v4())?;
        let mut record = BootstrapTokenRecord {
            token_id,
            secret_sha256_hex,
            created_at_unix: 1000,
            expires_at_unix: 2000,
            created_by: "admin@rustora.io".to_owned(),
            allowed_node_name: Some("worker-01".to_owned()),
            auto_approve_granted: false,
            consumed: false,
            consumed_at_unix: None,
            consumed_by_node_name: None,
            consumed_by_node_uid: None,
            enrollment_id: None,
            revoked: false,
            revoked_at_unix: None,
            revoked_by: None,
            revocation_reason: None,
        };

        // Valid case passes.
        record.verify_usable_for_enrollment(&parsed.secret, &worker1, 1500)?;
        // Wrong node name rejected with PermissionDenied.
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker2, 1500)
                .is_err()
        );
        // Expired rejected.
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker1, 2000)
                .is_err()
        );
        // Consumed rejected.
        record.consumed = true;
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker1, 1500)
                .is_err()
        );
        record.consumed = false;
        // Revoked rejected.
        record.revoked = true;
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker1, 1500)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn enrollment_state_machine_enforces_approval_rejection_and_recovery_rules() -> Result<()> {
        let enrollment_id = Uuid::new_v4();
        let pending = EnrollmentRecord {
            enrollment_id,
            token_id: "aa".repeat(16),
            node_name: "worker-01".to_owned(),
            node_uid: Uuid::new_v4(),
            csr_pem: "csr".to_owned(),
            csr_spki_sha256_hex: "bb".repeat(32),
            poll_token_sha256_hex: "cc".repeat(32),
            auto_approve_effective: false,
            state: EnrollmentState::Pending,
            created_at_unix: 1000,
            updated_at_unix: 1000,
            expires_at_unix: 2000,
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
        };
        pending.assert_approvable(1500)?;
        pending.assert_rejectable()?;
        assert!(pending.assert_approvable(2000).is_err());
        assert!(pending.assert_recoverable_issuance_audit().is_err());

        let mut rejected = pending.clone();
        rejected.state = EnrollmentState::Rejected;
        assert!(rejected.assert_approvable(1500).is_err());
        assert!(rejected.assert_rejectable().is_err());

        let mut issued = pending.clone();
        issued.state = EnrollmentState::Issued;
        issued.issued_serial_hex = Some("dd".repeat(16));
        issued.issued_cert_chain_pem = Some("CERT".to_owned());
        issued.issued_ca_bundle_pem = Some("CA".to_owned());
        assert!(issued.assert_approvable(1500).is_err());
        assert!(issued.assert_rejectable().is_err());
        assert!(issued.to_poll_view().issued_cert_chain_pem.is_some());

        assert!(
            issued
                .assert_renewable("dd".repeat(16).as_str(), 1500)
                .is_ok()
        );
        assert!(
            issued
                .assert_renewable("ee".repeat(16).as_str(), 1500)
                .is_err()
        );
        let mut with_prev = issued.clone();
        with_prev.previous_serial_hex = Some("ee".repeat(16));
        with_prev.previous_serial_valid_until_unix = Some(1600);
        assert!(with_prev.accepts_serial_for_mtls("ee".repeat(16).as_str(), 1500));
        assert!(!with_prev.accepts_serial_for_mtls("ee".repeat(16).as_str(), 1600));
        assert!(
            with_prev
                .assert_renewable("ee".repeat(16).as_str(), 1500)
                .is_ok()
        );

        // Gate 2C.6.6 — expiry blocks renew; expired Issued is recoverable for bootstrap.
        let mut expired = issued.clone();
        expired.issued_not_after_unix = Some(1400);
        assert!(expired.is_issued_certificate_expired(1400));
        assert!(expired.is_recoverable_for_bootstrap_reenroll(1400));
        assert!(!expired.is_recoverable_for_bootstrap_reenroll(1399));
        let renew_err = expired
            .assert_renewable("dd".repeat(16).as_str(), 1400)
            .expect_err("expired must not renew");
        assert_eq!(
            renew_err.code(),
            rustora_core::ErrorCode::Unauthenticated,
            "{}",
            renew_err.message()
        );
        assert!(renew_err.message().contains("bootstrap re-enrollment"));

        let mut revoked = issued.clone();
        revoked.state = EnrollmentState::Revoked;
        assert!(revoked.is_recoverable_for_bootstrap_reenroll(1500));
        assert!(
            revoked
                .assert_renewable("dd".repeat(16).as_str(), 1500)
                .is_err()
        );

        let mut pending_audit = issued.clone();
        pending_audit.state = EnrollmentState::IssuedPendingAudit;
        pending_audit.assert_recoverable_issuance_audit()?;
        assert!(pending_audit.assert_approvable(1500).is_err());
        assert!(pending_audit.assert_rejectable().is_err());
        assert!(pending_audit.to_poll_view().issued_cert_chain_pem.is_none());
        Ok(())
    }

    #[test]
    fn parses_v1_and_v2_revocation_records_and_rejects_unknown() -> Result<()> {
        let v1 = RevocationRecord::rotation_grace_superseded(
            "aa".repeat(16),
            100,
            Uuid::new_v4(),
            Uuid::new_v4(),
            1,
        );
        let bytes = serde_json::to_vec(&v1).expect("serialize v1");
        match parse_revocation_record_payload(&bytes)? {
            ParsedRevocationRecord::V1(parsed) => {
                assert_eq!(
                    parsed.interpretive_reason_code(),
                    Some(RevocationReasonCode::RotatedSuperseded)
                );
            }
            ParsedRevocationRecord::V2(_) => {
                return Err(RustoraError::internal("expected v1 revocation parse"));
            }
        }

        let v2 = AdminRevocationRecord {
            schema_version: REVOCATION_RECORD_SCHEMA_VERSION_V2,
            serial_hex: "bb".repeat(16),
            node_name: "worker-01".to_owned(),
            node_uid: Uuid::new_v4(),
            enrollment_id: Uuid::new_v4(),
            issuer_serial_hex: "cc".repeat(16),
            spki_sha256_hex: "dd".repeat(32),
            revoked_at_unix: 200,
            revoked_by: "admin@rustora.io".to_owned(),
            revoked_by_kind: crate::identity::PrincipalKind::HumanOidc,
            reason_code: RevocationReasonCode::Admin,
            reason_detail: None,
            source: RevocationSource::AdminApi,
            operation_id: "operation-123456".to_owned(),
            rotation_generation: Some(2),
        };
        v2.validate()?;
        let bytes = serde_json::to_vec(&v2).expect("serialize v2");
        assert!(matches!(
            parse_revocation_record_payload(&bytes)?,
            ParsedRevocationRecord::V2(_)
        ));

        let unknown = br#"{"schemaVersion":99,"serialHex":"aa"}"#;
        assert!(parse_revocation_record_payload(unknown).is_err());
        assert!(validate_revocation_operation_id("short").is_err());
        assert!(validate_revocation_operation_id("long-enough-key").is_ok());
        assert!(!RevocationReasonCode::RotatedSuperseded.is_admin_selectable());
        assert!(RevocationReasonCode::Emergency.forces_previous_in_grace_revoke());
        Ok(())
    }
}
