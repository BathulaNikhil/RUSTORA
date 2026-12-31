//! Gate 2C.5 WP3 — worker mTLS authentication from trusted [`PeerClientCertificate`] (`ADR-025`).
//!
//! Transport TLS verification (WP1) and Axum extension propagation (WP2) are prerequisites.
//! This module additionally enforces the RUSTORA node identity profile, issued-certificate
//! directory binding, enrollment eligibility, and fail-closed revocation lookup.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use rustora_core::{Result, RustoraError};
use uuid::Uuid;

use crate::audit::{AuditEvent, AuditOutcome, AuditSink, AuditStage};
use crate::authz::{Action, ResourceRef};
use crate::enrollment::{EnrollmentRecord, IssuedCertificateRecord};
use crate::identity::{Principal, PrincipalKind};
use crate::node_identity::{NodeIdentity, VerifiedNodeCertificate, verify_node_certificate_der};
use crate::tls::PeerClientCertificate;

const AUTH_API_GROUP: &str = "security.rustora.io";
const AUTH_RESOURCE: &str = "issuedcertificates";
const UNAUTHENTICATED_SUBJECT: &str = "system:unauthenticated";

/// Authoritative revocation decision from a successful lookup (`ADR-025` / PROPOSAL-2C5-REV-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationStatus {
    /// Successful etcd read proved no revocation object exists for the serial.
    NotRevoked,
    /// A revocation object exists for the serial (presence is authoritative).
    Revoked,
}

/// Fail-closed certificate revocation lookup. Gate 2C.5 uses etcd point-get; Gate 2C.6 may
/// implement a watch cache behind the same trait without weakening semantics.
#[async_trait]
pub trait RevocationLookup: Send + Sync + fmt::Debug {
    /// Returns [`RevocationStatus`] only when the authority was successfully consulted.
    ///
    /// Must return `Err` (typically `Unavailable` / `Internal`) for timeout, disconnect,
    /// ambiguous, or malformed state — never map those failures to [`RevocationStatus::NotRevoked`].
    async fn status(&self, serial_hex: &str) -> Result<RevocationStatus>;
}

/// Authoritative certificate→node directory (`IssuedCertificateRecord` + `EnrollmentRecord`).
#[async_trait]
pub trait WorkerCertificateDirectory: Send + Sync + fmt::Debug {
    async fn get_issued_certificate(
        &self,
        serial_hex: &str,
    ) -> Result<Option<IssuedCertificateRecord>>;

    async fn get_enrollment(&self, enrollment_id: Uuid) -> Result<Option<EnrollmentRecord>>;
}

/// Strongly typed authenticated worker session derived solely from verified TLS peer material
/// and authoritative etcd records. Not deserializable from HTTP input.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatedNodeSession {
    principal: Principal,
    identity: NodeIdentity,
    serial_hex: String,
    public_key_sha256_hex: String,
    enrollment_id: Uuid,
    authenticated_at_unix: i64,
    not_before_unix: i64,
    not_after_unix: i64,
}

impl AuthenticatedNodeSession {
    /// Harness-only trusted session builder. **Not** for production request paths and
    /// deliberately not available via serde deserialization.
    #[doc(hidden)]
    #[must_use]
    pub fn for_tests(identity: NodeIdentity) -> Self {
        let principal = identity.to_principal();
        Self {
            principal,
            identity,
            serial_hex: "ab".repeat(16),
            public_key_sha256_hex: "cd".repeat(32),
            enrollment_id: Uuid::new_v4(),
            authenticated_at_unix: 0,
            not_before_unix: 0,
            not_after_unix: 1,
        }
    }

    /// Harness-only session with explicit enrollment/serial/SPKI bindings for renew tests.
    #[doc(hidden)]
    #[must_use]
    pub fn for_tests_renew(
        identity: NodeIdentity,
        enrollment_id: Uuid,
        serial_hex: impl Into<String>,
        public_key_sha256_hex: impl Into<String>,
        not_before_unix: i64,
        not_after_unix: i64,
    ) -> Self {
        let principal = identity.to_principal();
        Self {
            principal,
            identity,
            serial_hex: serial_hex.into(),
            public_key_sha256_hex: public_key_sha256_hex.into(),
            enrollment_id,
            authenticated_at_unix: not_before_unix,
            not_before_unix,
            not_after_unix,
        }
    }

    /// Harness-only principal mutation for privilege-escalation negative tests.
    #[doc(hidden)]
    pub fn set_principal_for_tests(&mut self, principal: Principal) {
        self.principal = principal;
    }

    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    #[must_use]
    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    #[must_use]
    pub fn node_name(&self) -> &str {
        self.identity.node_name()
    }

    #[must_use]
    pub const fn node_uid(&self) -> Uuid {
        self.identity.node_uid()
    }

    #[must_use]
    pub fn serial_hex(&self) -> &str {
        &self.serial_hex
    }

    #[must_use]
    pub fn public_key_sha256_hex(&self) -> &str {
        &self.public_key_sha256_hex
    }

    #[must_use]
    pub const fn enrollment_id(&self) -> Uuid {
        self.enrollment_id
    }

    #[must_use]
    pub const fn authenticated_at_unix(&self) -> i64 {
        self.authenticated_at_unix
    }

    #[must_use]
    pub const fn not_before_unix(&self) -> i64 {
        self.not_before_unix
    }

    #[must_use]
    pub const fn not_after_unix(&self) -> i64 {
        self.not_after_unix
    }
}

impl fmt::Debug for AuthenticatedNodeSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedNodeSession")
            .field("node_name", &self.identity.node_name())
            .field("node_uid", &self.identity.node_uid())
            .field("serial_hex", &self.serial_hex)
            .field("public_key_sha256_hex", &self.public_key_sha256_hex)
            .field("enrollment_id", &self.enrollment_id)
            .field("authenticated_at_unix", &self.authenticated_at_unix)
            .finish_non_exhaustive()
    }
}

/// Authenticates workers from a trusted [`PeerClientCertificate`] (Gate 2C.5 WP3).
#[derive(Clone)]
pub struct ClientCertAuthenticator {
    issuing_ca_der: Arc<[u8]>,
    directory: Arc<dyn WorkerCertificateDirectory>,
    revocation: Arc<dyn RevocationLookup>,
    audit_sink: Arc<dyn AuditSink>,
}

impl fmt::Debug for ClientCertAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCertAuthenticator")
            .field("issuing_ca_der_len", &self.issuing_ca_der.len())
            .finish_non_exhaustive()
    }
}

impl ClientCertAuthenticator {
    /// Constructs an authenticator. `issuing_ca_der` must be the Node Issuing Intermediate
    /// (or configured client trust leaf used as issuer) public certificate DER.
    pub fn new(
        issuing_ca_der: impl Into<Arc<[u8]>>,
        directory: Arc<dyn WorkerCertificateDirectory>,
        revocation: Arc<dyn RevocationLookup>,
        audit_sink: Arc<dyn AuditSink>,
    ) -> Result<Self> {
        let issuing_ca_der = issuing_ca_der.into();
        if issuing_ca_der.is_empty() {
            return Err(RustoraError::invalid_argument(
                "issuing_ca_der must not be empty for ClientCertAuthenticator",
            ));
        }
        Ok(Self {
            issuing_ca_der,
            directory,
            revocation,
            audit_sink,
        })
    }

    /// Authenticates a worker from the trusted WP2 peer certificate extension.
    ///
    /// Fail-closed: missing peer cert, profile failure, unknown/mismatched directory records,
    /// ineligible enrollment, revocation, unavailable revocation/directory, or audit failure
    /// all deny authentication.
    #[allow(clippy::too_many_lines)]
    pub async fn authenticate(
        &self,
        request_id: &str,
        peer: Option<&PeerClientCertificate>,
        now_unix: i64,
    ) -> Result<AuthenticatedNodeSession> {
        let Some(peer) = peer else {
            let err = RustoraError::unauthenticated(
                "worker authentication requires a verified TLS peer certificate",
            );
            return self
                .deny(
                    request_id,
                    unauthenticated_principal(),
                    "missing_peer_certificate",
                    &err,
                )
                .await;
        };

        let verified = match verify_node_certificate_der(
            peer.leaf_der(),
            Some(self.issuing_ca_der.as_ref()),
            None,
            None,
            now_unix,
        ) {
            Ok(v) => v,
            Err(err) => {
                let reason = profile_deny_reason(&err);
                let err = map_profile_error(err);
                return self
                    .deny(request_id, unauthenticated_principal(), reason, &err)
                    .await;
            }
        };

        let provisional = verified.identity.to_principal();

        match self.revocation.status(&verified.serial_hex).await {
            Ok(RevocationStatus::Revoked) => {
                let err = RustoraError::unauthenticated("worker client certificate is revoked");
                return self
                    .deny(request_id, provisional.clone(), "certificate_revoked", &err)
                    .await;
            }
            Ok(RevocationStatus::NotRevoked) => {}
            Err(err) => {
                let err = map_infra_error(&err, "revocation lookup unavailable");
                return self
                    .deny(
                        request_id,
                        provisional.clone(),
                        "revocation_status_unavailable",
                        &err,
                    )
                    .await;
            }
        }

        let issued = match self
            .directory
            .get_issued_certificate(&verified.serial_hex)
            .await
        {
            Ok(Some(record)) => record,
            Ok(None) => {
                let err =
                    RustoraError::unauthenticated("worker client certificate is not registered");
                return self
                    .deny(
                        request_id,
                        provisional.clone(),
                        "unknown_certificate_serial",
                        &err,
                    )
                    .await;
            }
            Err(err) => {
                let err = map_infra_error(&err, "certificate directory lookup unavailable");
                return self
                    .deny(
                        request_id,
                        provisional.clone(),
                        "certificate_directory_unavailable",
                        &err,
                    )
                    .await;
            }
        };

        if let Err(err) = assert_issued_matches_verified(&issued, &verified) {
            return self
                .deny(
                    request_id,
                    provisional.clone(),
                    "certificate_directory_mismatch",
                    &err,
                )
                .await;
        }

        let enrollment = match self.directory.get_enrollment(issued.enrollment_id).await {
            Ok(Some(record)) => record,
            Ok(None) => {
                let err = RustoraError::unauthenticated(
                    "worker enrollment record is missing for issued certificate",
                );
                return self
                    .deny(request_id, provisional.clone(), "enrollment_missing", &err)
                    .await;
            }
            Err(err) => {
                let err = map_infra_error(&err, "enrollment lookup unavailable");
                return self
                    .deny(
                        request_id,
                        provisional.clone(),
                        "enrollment_directory_unavailable",
                        &err,
                    )
                    .await;
            }
        };

        if let Err(err) = assert_enrollment_eligible(&enrollment, &issued, &verified, now_unix) {
            return self
                .deny(
                    request_id,
                    provisional.clone(),
                    "enrollment_not_eligible",
                    &err,
                )
                .await;
        }

        let session = AuthenticatedNodeSession {
            principal: provisional,
            identity: verified.identity,
            serial_hex: verified.serial_hex,
            public_key_sha256_hex: verified.public_key_sha256_hex,
            enrollment_id: issued.enrollment_id,
            authenticated_at_unix: now_unix,
            not_before_unix: verified.not_before_unix,
            not_after_unix: verified.not_after_unix,
        };

        self.record_audit(
            request_id,
            session.principal.clone(),
            AuditOutcome::Allowed,
            format!(
                "worker_mtls_authenticated serial={} enrollment={}",
                session.serial_hex, session.enrollment_id
            ),
        )
        .await?;

        Ok(session)
    }

    async fn deny(
        &self,
        request_id: &str,
        principal: Principal,
        reason_code: &str,
        err: &RustoraError,
    ) -> Result<AuthenticatedNodeSession> {
        self.record_audit(
            request_id,
            principal,
            AuditOutcome::Denied,
            format!("worker_mtls_denied:{reason_code}"),
        )
        .await?;
        Err(sanitize_auth_error(err))
    }

    async fn record_audit(
        &self,
        request_id: &str,
        principal: Principal,
        outcome: AuditOutcome,
        reason: String,
    ) -> Result<()> {
        let event = AuditEvent::new(
            request_id,
            principal,
            Action::Get,
            ResourceRef {
                api_group: AUTH_API_GROUP.to_owned(),
                resource: AUTH_RESOURCE.to_owned(),
                namespace: None,
                name: None,
            },
            outcome,
        )
        .with_stage(AuditStage::ResponseComplete)
        .with_source_component("mtls_authn")
        .with_reason(reason);
        // Fail closed: audit sink errors deny authentication.
        self.audit_sink.record(&event).await
    }
}

fn unauthenticated_principal() -> Principal {
    Principal::new(UNAUTHENTICATED_SUBJECT, PrincipalKind::ServiceAccount)
}

fn profile_deny_reason(err: &RustoraError) -> &'static str {
    let msg = err.message().to_ascii_lowercase();
    if msg.contains("expired") || msg.contains("not yet valid") {
        "certificate_expired_or_not_yet_valid"
    } else {
        "invalid_certificate_identity"
    }
}

fn map_profile_error(err: RustoraError) -> RustoraError {
    // Normalize to Unauthenticated for worker auth surface; keep internal message without secrets.
    if err.code() == rustora_core::ErrorCode::Unauthenticated
        || err.code() == rustora_core::ErrorCode::PermissionDenied
        || err.code() == rustora_core::ErrorCode::InvalidArgument
    {
        let msg = err.message().to_ascii_lowercase();
        if msg.contains("expired") || msg.contains("not yet valid") {
            RustoraError::unauthenticated("worker client certificate is expired or not yet valid")
        } else {
            RustoraError::unauthenticated("worker client certificate failed identity verification")
        }
    } else {
        err
    }
}

fn map_infra_error(_err: &RustoraError, public_msg: &str) -> RustoraError {
    // All directory/revocation infrastructure failures map to Unavailable externally.
    RustoraError::unavailable(public_msg)
}

fn sanitize_auth_error(err: &RustoraError) -> RustoraError {
    // Drop structured details that might reveal etcd keys / existence oracles.
    match err.code() {
        rustora_core::ErrorCode::Unauthenticated => {
            RustoraError::unauthenticated(err.message().to_owned())
        }
        rustora_core::ErrorCode::PermissionDenied => {
            RustoraError::permission_denied(err.message().to_owned())
        }
        rustora_core::ErrorCode::Unavailable | rustora_core::ErrorCode::Timeout => {
            RustoraError::unavailable(err.message().to_owned())
        }
        _ => RustoraError::unauthenticated("worker authentication failed"),
    }
}

fn assert_issued_matches_verified(
    issued: &IssuedCertificateRecord,
    verified: &VerifiedNodeCertificate,
) -> Result<()> {
    if issued.serial_hex != verified.serial_hex {
        return Err(RustoraError::unauthenticated(
            "issued certificate serial mismatch",
        ));
    }
    if issued.node_name != verified.identity.node_name()
        || issued.node_uid != verified.identity.node_uid()
    {
        return Err(RustoraError::unauthenticated(
            "issued certificate identity does not match peer certificate",
        ));
    }
    if issued.spki_sha256_hex != verified.public_key_sha256_hex {
        return Err(RustoraError::unauthenticated(
            "issued certificate public key fingerprint mismatch",
        ));
    }
    if issued.not_before_unix != verified.not_before_unix
        || issued.not_after_unix != verified.not_after_unix
    {
        return Err(RustoraError::unauthenticated(
            "issued certificate validity window mismatch",
        ));
    }
    Ok(())
}

fn assert_enrollment_eligible(
    enrollment: &EnrollmentRecord,
    issued: &IssuedCertificateRecord,
    verified: &VerifiedNodeCertificate,
    now_unix: i64,
) -> Result<()> {
    if enrollment.enrollment_id != issued.enrollment_id {
        return Err(RustoraError::unauthenticated(
            "enrollment identifier mismatch",
        ));
    }
    if enrollment.node_name != verified.identity.node_name()
        || enrollment.node_uid != verified.identity.node_uid()
    {
        return Err(RustoraError::unauthenticated(
            "enrollment identity does not match peer certificate",
        ));
    }
    if !enrollment.accepts_serial_for_mtls(&verified.serial_hex, now_unix) {
        return Err(RustoraError::unauthenticated(
            "enrollment is not eligible for worker authentication with this certificate serial",
        ));
    }
    if enrollment.issued_cert_chain_pem.is_none() || enrollment.issued_ca_bundle_pem.is_none() {
        return Err(RustoraError::unauthenticated(
            "enrollment is missing committed certificate material",
        ));
    }
    Ok(())
}

/// Returns current unix seconds for authentication timestamps.
#[must_use]
pub fn auth_now_unix() -> i64 {
    Timestamp::now().as_second()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    use crate::ca::{NODE_CN_PREFIX, NODE_SPIFFE_URI_PREFIX};
    use crate::enrollment::EnrollmentState;
    use crate::node_identity::{NODE_ORGANIZATION, NodeIdentity};

    #[derive(Debug, Default)]
    struct MemDirectory {
        issued: Mutex<HashMap<String, IssuedCertificateRecord>>,
        enrollments: Mutex<HashMap<Uuid, EnrollmentRecord>>,
        fail: Mutex<bool>,
    }

    #[async_trait]
    impl WorkerCertificateDirectory for MemDirectory {
        async fn get_issued_certificate(
            &self,
            serial_hex: &str,
        ) -> Result<Option<IssuedCertificateRecord>> {
            if *self.fail.lock().unwrap() {
                return Err(RustoraError::unavailable("directory down"));
            }
            Ok(self.issued.lock().unwrap().get(serial_hex).cloned())
        }

        async fn get_enrollment(&self, enrollment_id: Uuid) -> Result<Option<EnrollmentRecord>> {
            if *self.fail.lock().unwrap() {
                return Err(RustoraError::unavailable("directory down"));
            }
            Ok(self
                .enrollments
                .lock()
                .unwrap()
                .get(&enrollment_id)
                .cloned())
        }
    }

    #[derive(Debug, Default)]
    struct MemRevocation {
        revoked: Mutex<HashMap<String, bool>>,
        fail: Mutex<bool>,
    }

    #[async_trait]
    impl RevocationLookup for MemRevocation {
        async fn status(&self, serial_hex: &str) -> Result<RevocationStatus> {
            if *self.fail.lock().unwrap() {
                return Err(RustoraError::unavailable("revocation down"));
            }
            Ok(if self.revoked.lock().unwrap().contains_key(serial_hex) {
                RevocationStatus::Revoked
            } else {
                RevocationStatus::NotRevoked
            })
        }
    }

    #[derive(Debug, Default)]
    struct MemAudit {
        events: Mutex<Vec<AuditEvent>>,
        fail: Mutex<bool>,
    }

    #[async_trait]
    impl AuditSink for MemAudit {
        async fn record(&self, event: &AuditEvent) -> Result<()> {
            if *self.fail.lock().unwrap() {
                return Err(RustoraError::unavailable("audit down"));
            }
            self.events.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    struct IssuedFixture {
        ca_der: Vec<u8>,
        leaf_der: Vec<u8>,
        identity: NodeIdentity,
        verified: VerifiedNodeCertificate,
    }

    fn issue_fixture(node_name: &str) -> IssuedFixture {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "wp3-issuing-ca");
        ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let identity = NodeIdentity::new(node_name, Uuid::new_v4()).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::default();
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, identity.common_name());
        leaf_params
            .distinguished_name
            .push(DnType::OrganizationName, NODE_ORGANIZATION);
        leaf_params
            .subject_alt_names
            .push(SanType::URI(identity.spiffe_uri().try_into().unwrap()));
        leaf_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        leaf_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let ca_der = CertificateDer::from_pem_slice(ca_cert.pem().as_bytes())
            .expect("ca der")
            .as_ref()
            .to_vec();
        let leaf_der = CertificateDer::from_pem_slice(leaf.pem().as_bytes())
            .expect("leaf der")
            .as_ref()
            .to_vec();
        let now = auth_now_unix();
        let verified =
            verify_node_certificate_der(&leaf_der, Some(&ca_der), Some(&identity), None, now)
                .expect("profile");
        let _ = (NODE_CN_PREFIX, NODE_SPIFFE_URI_PREFIX);
        IssuedFixture {
            ca_der,
            leaf_der,
            identity,
            verified,
        }
    }

    fn seed_issued(
        dir: &MemDirectory,
        fx: &IssuedFixture,
        state: EnrollmentState,
    ) -> (IssuedCertificateRecord, EnrollmentRecord) {
        let enrollment_id = Uuid::new_v4();
        let issued = IssuedCertificateRecord {
            serial_hex: fx.verified.serial_hex.clone(),
            node_name: fx.identity.node_name().to_owned(),
            node_uid: fx.identity.node_uid(),
            enrollment_id,
            spki_sha256_hex: fx.verified.public_key_sha256_hex.clone(),
            issuer_serial_hex: "aa".repeat(8),
            not_before_unix: fx.verified.not_before_unix,
            not_after_unix: fx.verified.not_after_unix,
            issued_at_unix: fx.verified.not_before_unix,
        };
        let enrollment = EnrollmentRecord {
            enrollment_id,
            token_id: "a".repeat(32),
            node_name: fx.identity.node_name().to_owned(),
            node_uid: fx.identity.node_uid(),
            csr_pem:
                "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"
                    .to_owned(),
            csr_spki_sha256_hex: fx.verified.public_key_sha256_hex.clone(),
            poll_token_sha256_hex: "b".repeat(64),
            auto_approve_effective: false,
            state,
            created_at_unix: fx.verified.not_before_unix,
            updated_at_unix: fx.verified.not_before_unix,
            expires_at_unix: fx.verified.not_after_unix,
            issued_serial_hex: Some(fx.verified.serial_hex.clone()),
            issued_not_before_unix: Some(fx.verified.not_before_unix),
            issued_not_after_unix: Some(fx.verified.not_after_unix),
            issued_cert_chain_pem: Some(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned(),
            ),
            issued_ca_bundle_pem: Some(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned(),
            ),
            decision_by: Some("admin@rustora.io".to_owned()),
            decision_reason: Some("ok".to_owned()),
            previous_serial_hex: None,
            previous_serial_valid_until_unix: None,
            rotation_generation: 0,
        };
        dir.issued
            .lock()
            .unwrap()
            .insert(issued.serial_hex.clone(), issued.clone());
        dir.enrollments
            .lock()
            .unwrap()
            .insert(enrollment_id, enrollment.clone());
        (issued, enrollment)
    }

    #[tokio::test]
    async fn authenticates_valid_issued_non_revoked_worker() {
        let fx = issue_fixture("worker-ok");
        let dir = Arc::new(MemDirectory::default());
        let rev = Arc::new(MemRevocation::default());
        let audit = Arc::new(MemAudit::default());
        seed_issued(&dir, &fx, EnrollmentState::Issued);
        let auth = ClientCertAuthenticator::new(
            fx.ca_der.clone(),
            dir,
            rev,
            audit.clone() as Arc<dyn AuditSink>,
        )
        .unwrap();
        let peer = PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(
            fx.leaf_der.clone(),
        )])
        .unwrap();
        let session = auth
            .authenticate("req-ok", Some(&peer), auth_now_unix())
            .await
            .expect("auth");
        assert_eq!(session.node_name(), "worker-ok");
        assert_eq!(session.principal().kind, PrincipalKind::WorkerNode);
        assert!(
            audit
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.outcome == AuditOutcome::Allowed)
        );
    }

    #[tokio::test]
    async fn denies_expired_and_not_yet_valid_certificates() {
        let fx = issue_fixture("worker-exp");
        let dir = Arc::new(MemDirectory::default());
        let rev = Arc::new(MemRevocation::default());
        let audit = Arc::new(MemAudit::default());
        seed_issued(&dir, &fx, EnrollmentState::Issued);
        let auth = ClientCertAuthenticator::new(
            fx.ca_der.clone(),
            dir,
            rev,
            audit.clone() as Arc<dyn AuditSink>,
        )
        .unwrap();
        let peer = PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(
            fx.leaf_der.clone(),
        )])
        .unwrap();
        let expired_err = auth
            .authenticate("req-exp", Some(&peer), fx.verified.not_after_unix)
            .await
            .expect_err("expired");
        assert_eq!(expired_err.code(), rustora_core::ErrorCode::Unauthenticated);
        assert!(audit.events.lock().unwrap().iter().any(|e| {
            e.reason
                .as_deref()
                .is_some_and(|r| r.contains("certificate_expired_or_not_yet_valid"))
        }));

        let early_err = auth
            .authenticate(
                "req-nyv",
                Some(&peer),
                fx.verified.not_before_unix.saturating_sub(1),
            )
            .await
            .expect_err("not yet valid");
        assert_eq!(early_err.code(), rustora_core::ErrorCode::Unauthenticated);
    }

    #[tokio::test]
    async fn denies_missing_peer_certificate() {
        let fx = issue_fixture("worker-miss");
        let dir = Arc::new(MemDirectory::default());
        let rev = Arc::new(MemRevocation::default());
        let audit = Arc::new(MemAudit::default());
        let auth =
            ClientCertAuthenticator::new(fx.ca_der, dir, rev, audit as Arc<dyn AuditSink>).unwrap();
        let err = auth
            .authenticate("req-miss", None, auth_now_unix())
            .await
            .expect_err("deny");
        assert_eq!(err.code(), rustora_core::ErrorCode::Unauthenticated);
    }

    #[tokio::test]
    async fn denies_revoked_and_unavailable_revocation() {
        let fx = issue_fixture("worker-rev");
        let dir = Arc::new(MemDirectory::default());
        let rev = Arc::new(MemRevocation::default());
        let audit = Arc::new(MemAudit::default());
        seed_issued(&dir, &fx, EnrollmentState::Issued);
        rev.revoked
            .lock()
            .unwrap()
            .insert(fx.verified.serial_hex.clone(), true);
        let auth = ClientCertAuthenticator::new(
            fx.ca_der.clone(),
            Arc::clone(&dir) as Arc<dyn WorkerCertificateDirectory>,
            Arc::clone(&rev) as Arc<dyn RevocationLookup>,
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        )
        .unwrap();
        let peer = PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(
            fx.leaf_der.clone(),
        )])
        .unwrap();
        assert!(
            auth.authenticate("req-rev", Some(&peer), auth_now_unix())
                .await
                .is_err()
        );

        rev.revoked.lock().unwrap().clear();
        *rev.fail.lock().unwrap() = true;
        let err = auth
            .authenticate("req-rev-down", Some(&peer), auth_now_unix())
            .await
            .expect_err("unavailable");
        assert_eq!(err.code(), rustora_core::ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn denies_issued_pending_audit_and_unknown_serial() {
        let fx = issue_fixture("worker-pending-audit");
        let dir = Arc::new(MemDirectory::default());
        let rev = Arc::new(MemRevocation::default());
        let audit = Arc::new(MemAudit::default());
        seed_issued(&dir, &fx, EnrollmentState::IssuedPendingAudit);
        let auth = ClientCertAuthenticator::new(
            fx.ca_der.clone(),
            Arc::clone(&dir) as Arc<dyn WorkerCertificateDirectory>,
            Arc::clone(&rev) as Arc<dyn RevocationLookup>,
            audit as Arc<dyn AuditSink>,
        )
        .unwrap();
        let peer = PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(
            fx.leaf_der.clone(),
        )])
        .unwrap();
        assert!(
            auth.authenticate("req-ipa", Some(&peer), auth_now_unix())
                .await
                .is_err()
        );

        dir.issued.lock().unwrap().clear();
        assert!(
            auth.authenticate("req-unk", Some(&peer), auth_now_unix())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn denies_certificate_directory_identity_mismatch() {
        let fx = issue_fixture("worker-mismatch");
        let dir = Arc::new(MemDirectory::default());
        let rev = Arc::new(MemRevocation::default());
        let audit = Arc::new(MemAudit::default());
        let (mut issued, _) = seed_issued(&dir, &fx, EnrollmentState::Issued);
        issued.node_name = "other-worker".to_owned();
        dir.issued
            .lock()
            .unwrap()
            .insert(issued.serial_hex.clone(), issued);
        let auth = ClientCertAuthenticator::new(
            fx.ca_der.clone(),
            Arc::clone(&dir) as Arc<dyn WorkerCertificateDirectory>,
            Arc::clone(&rev) as Arc<dyn RevocationLookup>,
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        )
        .unwrap();
        let peer = PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(
            fx.leaf_der.clone(),
        )])
        .unwrap();
        let err = auth
            .authenticate("req-mismatch", Some(&peer), auth_now_unix())
            .await
            .expect_err("directory mismatch");
        assert_eq!(err.code(), rustora_core::ErrorCode::Unauthenticated);
        assert!(audit.events.lock().unwrap().iter().any(|e| {
            e.reason
                .as_deref()
                .is_some_and(|r| r.contains("certificate_directory_mismatch"))
        }));
    }

    #[tokio::test]
    async fn denies_when_audit_sink_fails() {
        let fx = issue_fixture("worker-audit");
        let dir = Arc::new(MemDirectory::default());
        let rev = Arc::new(MemRevocation::default());
        let audit = Arc::new(MemAudit::default());
        seed_issued(&dir, &fx, EnrollmentState::Issued);
        *audit.fail.lock().unwrap() = true;
        let auth =
            ClientCertAuthenticator::new(fx.ca_der, dir, rev, audit as Arc<dyn AuditSink>).unwrap();
        let peer = PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(
            fx.leaf_der,
        )])
        .unwrap();
        let err = auth
            .authenticate("req-audit", Some(&peer), auth_now_unix())
            .await
            .expect_err("fail closed");
        assert_eq!(err.code(), rustora_core::ErrorCode::Unavailable);
    }
}
