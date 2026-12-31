//! Security engineering foundations and enforcement for RUSTORA (`ADR-016`, `ADR-020`).
//!
//! Provides:
//! - [`Redacted`] wrapper preventing accidental secret leakage in logs or serialization.
//! - [`Principal`] and [`TenantScope`] identity models (OIDC, `ServiceAccount`, Node, Component).
//! - [`Authenticator`] and [`OidcJwtAuthenticator`] cryptographic JWT/JWKS verification.
//! - Deny-by-default [`Authorizer`] contract, [`DenyAllAuthorizer`], and [`RbacAuthorizer`].
//! - Real `rustls` TLS/mTLS server/client configuration builders and [`CertificateProvider`] lifecycle interfaces.
//! - Structured [`AuditEvent`] schema and [`TracingAuditSink`] / [`CompositeAuditSink`].

pub mod audit;
pub mod authn;
pub mod authz;
pub mod ca;
pub mod enrollment;
pub mod identity;
pub mod mtls_authn;
pub mod node_identity;
pub mod rbac;
pub mod secret;
pub mod tls;
pub mod worker_authz;

pub use audit::{
    AUDIT_EVENT_SCHEMA_VERSION, AuditEvent, AuditFailureClass, AuditOutcome, AuditSink, AuditStage,
    CompositeAuditSink, MAX_AUDIT_REASON_LEN, MAX_AUDIT_REQUEST_ID_LEN, TracingAuditSink,
    sanitize_audit_text,
};
pub use authn::{AuthCredentials, Authenticator, OidcConfig, OidcJwtAuthenticator};
pub use authz::{AccessRequest, Action, Authorizer, AuthzDecision, DenyAllAuthorizer, ResourceRef};
pub use ca::{
    CaHierarchyPolicy, CaPolicy, IntermediateCaBundle, IssuedNodeCertificate,
    IssuedServerCertificate, LocalClusterCa, NODE_CN_PREFIX, NODE_SPIFFE_URI_PREFIX,
    NodeCertIssueRequest, NodeCertificateAuthority, RootCaBundle, encode_hex_lower,
    generate_node_keypair_and_csr,
};
pub use enrollment::{
    AdminRevocationRecord, BOOTSTRAP_TOKEN_ID_HEX_LEN, BOOTSTRAP_TOKEN_PREFIX,
    BootstrapTokenCreateRequest, BootstrapTokenPolicy, BootstrapTokenRecord,
    DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS, DEFAULT_PENDING_ENROLLMENT_TTL_SECS,
    DEFAULT_RENEWAL_OVERLAP_GRACE_SECS, EnrollmentDecisionRequest, EnrollmentPollView,
    EnrollmentRecord, EnrollmentState, IssuedCertificateRecord, MAX_BOOTSTRAP_TOKEN_TTL_SECS,
    MAX_ENROLLMENT_REASON_LEN, MAX_PENDING_ENROLLMENT_TTL_SECS, MAX_RENEWAL_OVERLAP_GRACE_SECS,
    MAX_REVOCATION_OPERATION_ID_LEN, MIN_BOOTSTRAP_TOKEN_TTL_SECS, MIN_PENDING_ENROLLMENT_TTL_SECS,
    MIN_REVOCATION_OPERATION_ID_LEN, MintedBootstrapToken, POLL_TOKEN_PREFIX, ParsedBootstrapToken,
    ParsedPollToken, ParsedRevocationRecord, REVOCATION_RECORD_SCHEMA_VERSION,
    REVOCATION_RECORD_SCHEMA_VERSION_V2, RevocationReasonCode, RevocationRecord, RevocationSource,
    TOKEN_SECRET_B64_LEN, TOKEN_SECRET_BYTES, generate_bootstrap_token, generate_poll_token,
    parse_bootstrap_token, parse_poll_token, parse_revocation_record_payload,
    sha256_token_secret_hex, validate_bootstrap_token_id, validate_certificate_serial_hex,
    validate_revocation_operation_id, verify_token_secret_constant_time,
};
pub use identity::{Principal, PrincipalKind, TenantScope};
pub use mtls_authn::{
    AuthenticatedNodeSession, ClientCertAuthenticator, RevocationLookup, RevocationStatus,
    WorkerCertificateDirectory, auth_now_unix,
};
pub use node_identity::{
    ApprovedNodeKeyAlgorithm, AuditedNodeCa, MAX_NODE_CERT_PEM_BYTES, MAX_NODE_CSR_PEM_BYTES,
    NODE_ORGANIZATION, NodeIdentity, ValidatedNodeCsr, VerifiedNodeCertificate,
    generate_cryptographic_serial_128bit, validate_node_csr, validate_node_uid_v4,
    validate_rfc1123_node_name, verify_issued_node_certificate, verify_node_certificate_der,
};
pub use rbac::{
    ClusterRole, ClusterRoleBinding, PHASE3_CATALOG_RBAC_RESOURCES, PolicyRule, RbacAuthorizer,
    RbacPolicy, Role, RoleBinding, RoleRefKind, Subject, SubjectKind,
};
pub use secret::Redacted;
pub use tls::{
    CertificateMetadata, CertificateProvider, FileCertificateProvider, PeerClientCertificate,
    build_client_tls_config, build_server_tls_config, ensure_crypto_provider,
    inspect_pem_leaf_certificate,
};
pub use worker_authz::{
    WorkerIdentityAssertion, WorkerOwnedScope, WorkerSelfOperation,
    assert_resource_owned_by_session, authorize_worker_self_scope,
    reject_worker_privilege_escalation, require_worker_session,
};
