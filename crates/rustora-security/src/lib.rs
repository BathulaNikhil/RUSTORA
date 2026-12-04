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
pub mod node_identity;
pub mod rbac;
pub mod secret;
pub mod tls;

pub use audit::{
    AuditEvent, AuditOutcome, AuditSink, AuditStage, CompositeAuditSink, TracingAuditSink,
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
    BOOTSTRAP_TOKEN_ID_HEX_LEN, BOOTSTRAP_TOKEN_PREFIX, BootstrapTokenCreateRequest,
    BootstrapTokenPolicy, BootstrapTokenRecord, DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS, EnrollmentRecord,
    EnrollmentState, IssuedCertificateRecord, MAX_BOOTSTRAP_TOKEN_TTL_SECS,
    MAX_ENROLLMENT_REASON_LEN, MIN_BOOTSTRAP_TOKEN_TTL_SECS, MintedBootstrapToken,
    POLL_TOKEN_PREFIX, ParsedBootstrapToken, ParsedPollToken, TOKEN_SECRET_B64_LEN,
    TOKEN_SECRET_BYTES, generate_bootstrap_token, generate_poll_token, parse_bootstrap_token,
    parse_poll_token, sha256_token_secret_hex, validate_bootstrap_token_id,
    validate_certificate_serial_hex, verify_token_secret_constant_time,
};
pub use identity::{Principal, PrincipalKind, TenantScope};
pub use node_identity::{
    ApprovedNodeKeyAlgorithm, AuditedNodeCa, MAX_NODE_CERT_PEM_BYTES, MAX_NODE_CSR_PEM_BYTES,
    NODE_ORGANIZATION, NodeIdentity, ValidatedNodeCsr, VerifiedNodeCertificate,
    generate_cryptographic_serial_128bit, validate_node_csr, validate_node_uid_v4,
    validate_rfc1123_node_name, verify_issued_node_certificate, verify_node_certificate_der,
};
pub use rbac::{
    ClusterRole, ClusterRoleBinding, PolicyRule, RbacAuthorizer, RbacPolicy, Role, RoleBinding,
    RoleRefKind, Subject, SubjectKind,
};
pub use secret::Redacted;
pub use tls::{
    CertificateMetadata, CertificateProvider, FileCertificateProvider, build_client_tls_config,
    build_server_tls_config, ensure_crypto_provider, inspect_pem_leaf_certificate,
};
