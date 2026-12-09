//! Strict worker node identity, PKCS#10 CSR validation, proof-of-possession, X.509 signing-profile
//! verification, CSPRNG serial generation, and audited certificate issuance (Gate 2C.2).
//!
//! Enforces fail-closed validation across every security boundary:
//! - RFC 1123 lowercase DNS subdomain node names (`1..=253` bytes, labels `1..=63` bytes).
//! - Strict RFC 4122/9562 `UUIDv4` (`Version::Random` + `Variant::RFC4122`) immutable node UIDs.
//! - PKCS#10 CSR single-block PEM framing, exact DER length (zero trailing bytes), `ring`
//!   cryptographic proof-of-possession signature verification, strict RDN/extension allowlists,
//!   approved algorithm allowlist (`ECDSA P-256` / `Ed25519`), and SPKI SHA-256 binding.
//! - Direct `ring::rand::SystemRandom` 128-bit positive X.509 serial generation (126 random bits).
//! - Authoritative issued worker certificate verification (`BasicConstraints(CA=false)`,
//!   `KeyUsage(DigitalSignature)` only, `ExtendedKeyUsage(ClientAuth)` only, exact single `CN`,
//!   exact single `O=system:nodes`, exact single SPIFFE `URI` SAN with zero unexpected SANs,
//!   issuer cryptographic signature, and issuer validity containment).
//! - Cross-node impersonation prevention and fail-closed `AuditSink` recording without leaking
//!   private keys or secret material.

use std::fmt;
use std::sync::Arc;

use jiff::Timestamp;
use rcgen::{
    CertificateSigningRequestParams, PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PublicKeyData,
    SerialNumber,
};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use rustora_core::{Result, RustoraError, validate_dns_subdomain};
use serde::{Deserialize, Serialize};
use uuid::{Uuid, Variant, Version};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS9_EXTENSION_REQUEST, OID_SIG_ED25519,
    OID_X509_COMMON_NAME, OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_BASIC_CONSTRAINTS,
    OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_ALT_NAME,
    OID_X509_EXT_SUBJECT_KEY_IDENTIFIER, OID_X509_ORGANIZATION_NAME,
};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::audit::{AuditEvent, AuditOutcome, AuditSink};
use crate::authz::{Action, ResourceRef};
use crate::ca::{
    IssuedNodeCertificate, NODE_CN_PREFIX, NODE_SPIFFE_URI_PREFIX, NodeCertIssueRequest,
    NodeCertificateAuthority, encode_hex_lower,
};
use crate::identity::{Principal, PrincipalKind};

/// Canonical X.509 Subject `OrganizationName` (`O`) for all RUSTORA worker nodes.
pub const NODE_ORGANIZATION: &str = "system:nodes";
/// Maximum accepted PKCS#10 CSR PEM payload size (16 KiB).
pub const MAX_NODE_CSR_PEM_BYTES: usize = 16 * 1024;
/// Maximum accepted X.509 leaf certificate PEM payload size (16 KiB).
pub const MAX_NODE_CERT_PEM_BYTES: usize = 16 * 1024;
/// Minimum accepted X.509 serial byte length for RUSTORA-issued certificates (64-bit floor).
const MIN_NODE_CERT_SERIAL_BYTES: usize = 8;
/// Maximum accepted X.509 serial byte length per RFC 5280 §4.1.2.2 (20 octets).
const MAX_NODE_CERT_SERIAL_BYTES: usize = 20;

/// Strict RFC 1123 lowercase DNS subdomain validation for worker node names.
///
/// Rejects empty strings, names > 253 bytes, labels > 63 bytes, uppercase characters,
/// whitespace, control characters, leading/trailing hyphens or dots, consecutive dots,
/// and non-ASCII characters.
pub fn validate_rfc1123_node_name(node_name: &str) -> Result<()> {
    if node_name.is_empty() || node_name.len() > 253 {
        return Err(RustoraError::invalid_argument("invalid RFC 1123 node name")
            .with_detail("node_name", "must be between 1 and 253 ASCII characters"));
    }
    if node_name.starts_with('.') || node_name.ends_with('.') || node_name.contains("..") {
        return Err(
            RustoraError::invalid_argument("invalid RFC 1123 node name").with_detail(
                "node_name",
                "must not have leading, trailing, or empty labels",
            ),
        );
    }
    validate_dns_subdomain(node_name, "node_name")
}

/// Strict RFC 4122/9562 `UUIDv4` validation for immutable worker node UIDs.
///
/// Rejects nil, max, non-v4 versions (v1/v3/v5/v7/etc.), and non-RFC4122 variants.
pub fn validate_node_uid_v4(node_uid: Uuid) -> Result<()> {
    if node_uid.is_nil() || node_uid.is_max() {
        return Err(RustoraError::invalid_argument("invalid node UID")
            .with_detail("node_uid", "must not be nil or max UUID"));
    }
    if node_uid.get_version() != Some(Version::Random) || node_uid.get_variant() != Variant::RFC4122
    {
        return Err(RustoraError::invalid_argument("invalid node UID")
            .with_detail("node_uid", "must be an RFC 4122 UUIDv4"));
    }
    Ok(())
}

/// Validated, immutable RUSTORA worker node identity binding an RFC 1123 `node_name`
/// to an RFC 4122 `UUIDv4` `node_uid`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeIdentity {
    node_name: String,
    node_uid: Uuid,
}

impl NodeIdentity {
    /// Constructs a validated [`NodeIdentity`], failing closed on any RFC 1123 or `UUIDv4` violation.
    pub fn new(node_name: impl Into<String>, node_uid: Uuid) -> Result<Self> {
        let node_name = node_name.into();
        validate_rfc1123_node_name(&node_name)?;
        validate_node_uid_v4(node_uid)?;
        Ok(Self {
            node_name,
            node_uid,
        })
    }

    /// Validated RFC 1123 worker node name.
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// Validated immutable RFC 4122 `UUIDv4` worker node UID.
    pub const fn node_uid(&self) -> Uuid {
        self.node_uid
    }

    /// Canonical X.509 `CommonName` (`system:node:<node_name>`).
    pub fn common_name(&self) -> String {
        format!("{NODE_CN_PREFIX}{}", self.node_name)
    }

    /// Canonical X.509 `OrganizationName` (`system:nodes`).
    pub const fn organization(&self) -> &'static str {
        NODE_ORGANIZATION
    }

    /// Canonical SPIFFE URI SAN (`spiffe://rustora.local/node/<node_uid>`).
    pub fn spiffe_uri(&self) -> String {
        format!("{NODE_SPIFFE_URI_PREFIX}{}", self.node_uid)
    }

    /// Converts this validated worker identity into a [`Principal`] scoped to `system:nodes`.
    pub fn to_principal(&self) -> Principal {
        let mut principal = Principal::new(self.common_name(), PrincipalKind::WorkerNode);
        principal.groups.push(NODE_ORGANIZATION.to_owned());
        principal
    }

    /// Enforces exact identity match (`node_name` AND `node_uid`), failing closed with
    /// `PermissionDenied` to block cross-node impersonation or UID rebinding.
    pub fn assert_matches(&self, expected: &Self) -> Result<()> {
        if self.node_name != expected.node_name || self.node_uid != expected.node_uid {
            return Err(RustoraError::permission_denied(
                "node identity mismatch: cross-node impersonation rejected",
            )
            .with_detail("authenticated_node", self.node_name.clone())
            .with_detail("target_node", expected.node_name.clone()));
        }
        Ok(())
    }

    /// Enforces strict self-scoping for node-name-targeted operations, rejecting cross-node calls.
    pub fn assert_matches_node_name(&self, target_node_name: &str) -> Result<()> {
        validate_rfc1123_node_name(target_node_name)?;
        if self.node_name != target_node_name {
            return Err(RustoraError::permission_denied(
                "cross-node access denied: certificate identity does not match target node",
            )
            .with_detail("authenticated_node", self.node_name.clone())
            .with_detail("target_node", target_node_name.to_owned()));
        }
        Ok(())
    }

    /// Enforces canonical ownership by node UID (Gate 2C.5 WP4). Name matching alone is insufficient.
    pub fn assert_matches_node_uid(&self, target_node_uid: Uuid) -> Result<()> {
        validate_node_uid_v4(target_node_uid)?;
        if self.node_uid != target_node_uid {
            return Err(RustoraError::permission_denied(
                "cross-node access denied: certificate node UID does not match target ownership",
            ));
        }
        Ok(())
    }

    /// Parses and validates a canonical `CommonName` (`system:node:<rfc1123-node-name>`).
    pub fn parse_common_name(cn: &str) -> Result<String> {
        let Some(name) = cn.strip_prefix(NODE_CN_PREFIX) else {
            return Err(RustoraError::invalid_argument(
                "worker certificate CommonName must start with 'system:node:'",
            )
            .with_detail("common_name", "missing required 'system:node:' prefix"));
        };
        validate_rfc1123_node_name(name)?;
        Ok(name.to_owned())
    }

    /// Parses and validates a canonical SPIFFE URI SAN (`spiffe://rustora.local/node/<uuidv4>`).
    ///
    /// Requires exact lowercase canonical hyphenated `UUIDv4` formatting with no trailing path,
    /// query string, or fragment.
    pub fn parse_spiffe_uri(uri: &str) -> Result<Uuid> {
        let Some(raw_uid) = uri.strip_prefix(NODE_SPIFFE_URI_PREFIX) else {
            return Err(RustoraError::invalid_argument(
                "worker certificate SPIFFE URI SAN has invalid trust domain or path",
            )
            .with_detail(
                "spiffe_uri",
                "must start with 'spiffe://rustora.local/node/'",
            ));
        };
        if raw_uid.len() != 36 {
            return Err(RustoraError::invalid_argument(
                "worker certificate SPIFFE URI SAN UUID must be 36-char canonical lowercase UUIDv4",
            )
            .with_detail("spiffe_uri", "invalid UUID length"));
        }
        let uid = Uuid::parse_str(raw_uid).map_err(|_| {
            RustoraError::invalid_argument(
                "worker certificate SPIFFE URI SAN contains invalid UUID",
            )
            .with_detail("spiffe_uri", "unparseable UUID")
        })?;
        validate_node_uid_v4(uid)?;
        // Enforce strict lowercase canonical hyphenated representation (no uppercase or alternate forms).
        if uid.hyphenated().to_string() != raw_uid {
            return Err(RustoraError::invalid_argument(
                "worker certificate SPIFFE URI SAN UUID must use lowercase canonical format",
            )
            .with_detail("spiffe_uri", "non-canonical UUID encoding"));
        }
        Ok(uid)
    }
}

/// Public-key algorithms explicitly permitted for worker node CSRs and client certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovedNodeKeyAlgorithm {
    EcdsaP256,
    Ed25519,
}

/// Cryptographically verified worker node PKCS#10 CSR bound to a validated [`NodeIdentity`]
/// and proven public key (`public_key_sha256_hex`).
pub struct ValidatedNodeCsr {
    identity: NodeIdentity,
    algorithm: ApprovedNodeKeyAlgorithm,
    public_key_sha256_hex: String,
    pub(crate) signing_params: CertificateSigningRequestParams,
}

impl fmt::Debug for ValidatedNodeCsr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedNodeCsr")
            .field("identity", &self.identity)
            .field("algorithm", &self.algorithm)
            .field("public_key_sha256_hex", &self.public_key_sha256_hex)
            .finish_non_exhaustive()
    }
}

impl ValidatedNodeCsr {
    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub const fn algorithm(&self) -> ApprovedNodeKeyAlgorithm {
        self.algorithm
    }

    /// Lowercase SHA-256 hex fingerprint of the proven DER `SubjectPublicKeyInfo`.
    pub fn public_key_sha256_hex(&self) -> &str {
        &self.public_key_sha256_hex
    }
}

/// Strictly parses, cryptographically verifies proof-of-possession, and validates a worker
/// node PKCS#10 CSR against `expected_identity`.
///
/// Security checks enforced (all fail closed):
/// 1. Size ceiling (`1..=16 KiB`) and strict single `CERTIFICATE REQUEST` PEM block with zero
///    leading or trailing non-whitespace bytes.
/// 2. Strict DER parsing with zero trailing bytes.
/// 3. Cryptographic proof-of-possession verification (`ring`) over `CertificationRequestInfo`.
/// 4. Strict Subject RDN allowlist: exact single UTF-8 `CN == system:node:<node_name>`,
///    optional single UTF-8 `O == system:nodes`, zero additional/unexpected RDN attributes.
/// 5. Strict requested-extensions allowlist: rejects `CA=true`, any `KeyUsage` bit other than
///    `DigitalSignature`, any `ExtendedKeyUsage` other than `ClientAuth`, any caller-supplied
///    `SubjectAlternativeName`, and any unrecognized/unparsed extension.
/// 6. Secondary `rcgen` CSR verification, approved key algorithm allowlist (`ECDSA P-256` or
///    `Ed25519`), raw public-key byte equality across parsers, and SPKI SHA-256 binding.
pub fn validate_node_csr(
    csr_pem: &str,
    expected_identity: &NodeIdentity,
) -> Result<ValidatedNodeCsr> {
    if csr_pem.trim().is_empty() || csr_pem.len() > MAX_NODE_CSR_PEM_BYTES {
        return Err(
            RustoraError::invalid_argument("invalid worker CSR PEM").with_detail(
                "csr_pem",
                format!("must be non-empty and <= {MAX_NODE_CSR_PEM_BYTES} bytes"),
            ),
        );
    }

    let der = parse_strict_single_pem_block(csr_pem, "CERTIFICATE REQUEST", "csr_pem")?;
    let (der_rem, raw_csr) = X509CertificationRequest::from_der(&der).map_err(|err| {
        RustoraError::invalid_argument(format!("failed to parse PKCS#10 CSR DER: {err}"))
            .with_detail("csr_pem", "malformed PKCS#10 DER")
    })?;
    if !der_rem.is_empty() {
        return Err(RustoraError::invalid_argument(
            "PKCS#10 CSR DER contains unexpected trailing bytes",
        )
        .with_detail("csr_pem", "trailing DER bytes rejected"));
    }

    // Proof-of-possession: verify CSR self-signature cryptographically via `ring`.
    raw_csr.verify_signature().map_err(|_| {
        RustoraError::invalid_argument(
            "CSR cryptographic proof-of-possession signature verification failed",
        )
        .with_detail("csr_pem", "invalid CSR signature")
    })?;

    validate_csr_subject(&raw_csr, expected_identity)?;
    validate_csr_extensions(&raw_csr)?;

    // Secondary verification and public key extraction via rcgen.
    let signing_params = CertificateSigningRequestParams::from_pem(csr_pem).map_err(|err| {
        RustoraError::invalid_argument(format!("rejected worker CSR: {err}"))
            .with_detail("csr_pem", "CSR signature or key verification failed")
    })?;

    let algorithm = if signing_params.public_key.algorithm() == &PKCS_ECDSA_P256_SHA256 {
        ApprovedNodeKeyAlgorithm::EcdsaP256
    } else if signing_params.public_key.algorithm() == &PKCS_ED25519 {
        ApprovedNodeKeyAlgorithm::Ed25519
    } else {
        return Err(RustoraError::invalid_argument(
            "unsupported CSR key algorithm (ECDSA P-256 or Ed25519 required)",
        )
        .with_detail("csr_pem", "unapproved public key algorithm"));
    };

    // Guard against parser-differential attacks: raw public key bytes must match byte-for-byte
    // across `x509-parser` and `rcgen`.
    let spki = &raw_csr.certification_request_info.subject_pki;
    if signing_params.public_key.der_bytes() != spki.subject_public_key.data.as_ref() {
        return Err(
            RustoraError::invalid_argument("CSR public key parser mismatch detected")
                .with_detail("csr_pem", "SPKI mismatch"),
        );
    }

    let public_key_sha256_hex = sha256_hex_lower(spki.raw);

    Ok(ValidatedNodeCsr {
        identity: expected_identity.clone(),
        algorithm,
        public_key_sha256_hex,
        signing_params,
    })
}

/// Generates a cryptographically random, strictly positive 128-bit X.509 serial number
/// directly from `ring::rand::SystemRandom` (126 random bits, fail-closed on RNG failure).
///
/// Forces the most-significant byte into `0x01..=0x7f` so ASN.1 DER integer encoding never
/// prepends a `0x00` sign byte and never strips leading zero bytes, keeping `rcgen` serial
/// bytes and `x509-parser` `raw_serial()` byte-for-byte identical across revocation lookups.
pub fn generate_cryptographic_serial_128bit() -> Result<SerialNumber> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).map_err(|_| {
        RustoraError::internal("OS CSPRNG failed while generating X.509 serial number")
    })?;
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

/// Verified metadata extracted from a cryptographically validated worker node X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedNodeCertificate {
    pub identity: NodeIdentity,
    pub serial_hex: String,
    pub public_key_sha256_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

/// Verifies a PEM-encoded worker node X.509 leaf certificate against strict RUSTORA signing
/// profile rules, an optional issuing intermediate CA PEM, optional expected [`NodeIdentity`],
/// optional expected CSR SPKI SHA-256 fingerprint, and an explicit verification Unix timestamp.
pub fn verify_issued_node_certificate(
    leaf_cert_pem: &str,
    issuing_ca_cert_pem: Option<&str>,
    expected_identity: Option<&NodeIdentity>,
    expected_public_key_sha256: Option<&str>,
    at_unix: i64,
) -> Result<VerifiedNodeCertificate> {
    if leaf_cert_pem.trim().is_empty() || leaf_cert_pem.len() > MAX_NODE_CERT_PEM_BYTES {
        return Err(
            RustoraError::invalid_argument("invalid worker certificate PEM").with_detail(
                "cert_pem",
                format!("must be non-empty and <= {MAX_NODE_CERT_PEM_BYTES} bytes"),
            ),
        );
    }

    let leaf_der = parse_strict_single_pem_block(leaf_cert_pem, "CERTIFICATE", "leaf_cert_pem")?;
    let issuer_der = match issuing_ca_cert_pem {
        Some(pem) => Some(parse_strict_single_pem_block(
            pem,
            "CERTIFICATE",
            "issuing_ca_cert_pem",
        )?),
        None => None,
    };

    verify_node_certificate_der(
        &leaf_der,
        issuer_der.as_deref(),
        expected_identity,
        expected_public_key_sha256,
        at_unix,
    )
}

/// Verifies a DER-encoded worker node X.509 leaf certificate against every RUSTORA security
/// profile invariant (suitable for both post-issuance self-checks and TLS peer cert validation).
pub fn verify_node_certificate_der(
    leaf_der: &[u8],
    issuing_ca_der: Option<&[u8]>,
    expected_identity: Option<&NodeIdentity>,
    expected_public_key_sha256: Option<&str>,
    at_unix: i64,
) -> Result<VerifiedNodeCertificate> {
    let (rem, x509) = X509Certificate::from_der(leaf_der).map_err(|err| {
        RustoraError::unauthenticated(format!("invalid worker X.509 certificate DER: {err}"))
    })?;
    if !rem.is_empty() {
        return Err(RustoraError::unauthenticated(
            "worker X.509 certificate DER contains trailing bytes",
        ));
    }

    let not_before_unix = x509.validity().not_before.timestamp();
    let not_after_unix = x509.validity().not_after.timestamp();
    if not_after_unix <= not_before_unix || at_unix < not_before_unix || at_unix >= not_after_unix {
        return Err(RustoraError::unauthenticated(
            "worker client certificate is expired or not yet valid",
        ));
    }

    if let Some(ca_der) = issuing_ca_der {
        verify_leaf_against_issuer(&x509, ca_der, not_before_unix, not_after_unix)?;
    }

    verify_leaf_public_key_algorithm(&x509)?;
    verify_leaf_constraints_and_usages(&x509)?;
    let node_name = extract_and_validate_leaf_subject(&x509)?;
    let node_uid = extract_and_validate_leaf_spiffe_san(&x509)?;
    let identity = NodeIdentity::new(node_name, node_uid)?;

    if let Some(expected) = expected_identity {
        identity.assert_matches(expected)?;
    }

    let serial_bytes = x509.raw_serial();
    if serial_bytes.len() < MIN_NODE_CERT_SERIAL_BYTES
        || serial_bytes.len() > MAX_NODE_CERT_SERIAL_BYTES
        || serial_bytes.iter().all(|&b| b == 0)
    {
        return Err(RustoraError::unauthenticated(
            "worker certificate serial number violates length or positivity bounds",
        ));
    }
    let serial_hex = encode_hex_lower(serial_bytes);

    let public_key_sha256_hex = sha256_hex_lower(x509.public_key().raw);
    if let Some(expected_fp) = expected_public_key_sha256
        && public_key_sha256_hex != expected_fp
    {
        return Err(RustoraError::invalid_argument(
            "issued certificate public key does not match CSR proof-of-possession key",
        ));
    }

    Ok(VerifiedNodeCertificate {
        identity,
        serial_hex,
        public_key_sha256_hex,
        not_before_unix,
        not_after_unix,
    })
}

/// Fail-closed audited wrapper around any [`NodeCertificateAuthority`].
///
/// Pre-validates node identity + CSR proof-of-possession before invoking the CA, post-verifies
/// the freshly signed certificate profile before returning, and records structured [`AuditEvent`]s
/// for every issuance decision without ever logging private keys or secrets.
#[derive(Debug, Clone)]
pub struct AuditedNodeCa {
    ca: Arc<dyn NodeCertificateAuthority>,
    audit_sink: Arc<dyn AuditSink>,
}

impl AuditedNodeCa {
    pub fn new(ca: Arc<dyn NodeCertificateAuthority>, audit_sink: Arc<dyn AuditSink>) -> Self {
        Self { ca, audit_sink }
    }

    pub fn authority(&self) -> &Arc<dyn NodeCertificateAuthority> {
        &self.ca
    }

    /// Validates, issues, post-verifies, and audits a worker node client certificate.
    ///
    /// Fails closed if validation fails, CA signing fails, post-issuance verification fails,
    /// OR if recording the audit event fails.
    pub async fn issue_node_certificate(
        &self,
        request_id: &str,
        actor: Principal,
        request: &NodeCertIssueRequest,
    ) -> Result<IssuedNodeCertificate> {
        if request_id.trim().is_empty()
            || request_id.len() > 128
            || request_id.chars().any(char::is_control)
        {
            return Err(RustoraError::invalid_argument(
                "audit request_id must be 1..=128 printable non-control characters",
            ));
        }

        let resource = ResourceRef {
            api_group: "security.rustora.io".to_owned(),
            resource: "nodecertificates".to_owned(),
            namespace: None,
            name: Some(sanitize_audit_name(&request.node_name)),
        };

        let (identity, validated_csr) = self
            .pre_validate_and_audit(request_id, &actor, &resource, request)
            .await?;

        let issued = match self.ca.issue_node_certificate(request).await {
            Ok(cert) => cert,
            Err(err) => {
                let outcome = match err.code() {
                    rustora_core::ErrorCode::InvalidArgument
                    | rustora_core::ErrorCode::PermissionDenied => AuditOutcome::Denied,
                    _ => AuditOutcome::Failed,
                };
                self.record_audit(
                    request_id,
                    actor,
                    resource,
                    outcome,
                    format!(
                        "node_uid={} spki_sha256={} issuance rejected: {}",
                        identity.node_uid(),
                        validated_csr.public_key_sha256_hex(),
                        err.message()
                    ),
                )
                .await?;
                return Err(err);
            }
        };

        let verified = self
            .post_verify_and_audit(
                request_id,
                &actor,
                &resource,
                &identity,
                validated_csr.public_key_sha256_hex(),
                &issued,
            )
            .await?;

        // Fail closed: never return an issued certificate if audit recording fails.
        self.record_audit(
            request_id,
            actor,
            resource,
            AuditOutcome::Allowed,
            format!(
                "issued worker certificate node_uid={} serial={} issuer_serial={} spki_sha256={} not_before={} not_after={}",
                verified.identity.node_uid(),
                verified.serial_hex,
                self.ca.issuing_ca_metadata().serial_hex,
                verified.public_key_sha256_hex,
                verified.not_before_unix,
                verified.not_after_unix,
            ),
        ).await?;

        Ok(issued)
    }

    async fn pre_validate_and_audit(
        &self,
        request_id: &str,
        actor: &Principal,
        resource: &ResourceRef,
        request: &NodeCertIssueRequest,
    ) -> Result<(NodeIdentity, ValidatedNodeCsr)> {
        let identity = match NodeIdentity::new(&request.node_name, request.node_uid) {
            Ok(id) => id,
            Err(err) => {
                self.record_audit(
                    request_id,
                    actor.clone(),
                    resource.clone(),
                    AuditOutcome::Denied,
                    format!("node identity validation failed: {}", err.message()),
                )
                .await?;
                return Err(err);
            }
        };

        let validated_csr = match validate_node_csr(&request.csr_pem, &identity) {
            Ok(csr) => csr,
            Err(err) => {
                self.record_audit(
                    request_id,
                    actor.clone(),
                    resource.clone(),
                    AuditOutcome::Denied,
                    format!(
                        "node_uid={} csr validation failed: {}",
                        identity.node_uid(),
                        err.message()
                    ),
                )
                .await?;
                return Err(err);
            }
        };

        Ok((identity, validated_csr))
    }

    async fn post_verify_and_audit(
        &self,
        request_id: &str,
        actor: &Principal,
        resource: &ResourceRef,
        identity: &NodeIdentity,
        expected_spki_sha256: &str,
        issued: &IssuedNodeCertificate,
    ) -> Result<VerifiedNodeCertificate> {
        let now_unix = Timestamp::now().as_second();
        let verified = match verify_issued_node_certificate(
            &issued.leaf_cert_pem,
            Some(self.ca.issuing_ca_cert_pem()),
            Some(identity),
            Some(expected_spki_sha256),
            now_unix,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.record_audit(
                    request_id,
                    actor.clone(),
                    resource.clone(),
                    AuditOutcome::Failed,
                    format!(
                        "node_uid={} post-issuance verification failed: {}",
                        identity.node_uid(),
                        err.message()
                    ),
                )
                .await?;
                return Err(err);
            }
        };

        if verified.serial_hex != issued.serial_hex {
            let err = RustoraError::internal(
                "post-issuance serial mismatch between CA output and signed X.509 DER",
            );
            self.record_audit(
                request_id,
                actor.clone(),
                resource.clone(),
                AuditOutcome::Failed,
                format!("node_uid={} {}", identity.node_uid(), err.message()),
            )
            .await?;
            return Err(err);
        }
        Ok(verified)
    }

    async fn record_audit(
        &self,
        request_id: &str,
        actor: Principal,
        resource: ResourceRef,
        outcome: AuditOutcome,
        reason: String,
    ) -> Result<()> {
        let event = AuditEvent::new(request_id, actor, Action::Create, resource, outcome)
            .with_source_component("audited_node_ca")
            .with_reason(reason);
        self.audit_sink.record(&event).await
    }
}

pub(crate) fn parse_strict_single_pem_block(
    pem_str: &str,
    expected_label: &str,
    field: &str,
) -> Result<Vec<u8>> {
    let trimmed_start = pem_str.trim_start();
    let expected_header = format!("-----BEGIN {expected_label}-----");
    if !trimmed_start.starts_with(&expected_header) {
        return Err(RustoraError::invalid_argument(format!(
            "{field} must start with '{expected_header}' without leading garbage"
        )));
    }

    let (remainder, pem) = parse_x509_pem(trimmed_start.as_bytes())
        .map_err(|err| RustoraError::invalid_argument(format!("invalid PEM in {field}: {err}")))?;
    if !remainder.iter().all(u8::is_ascii_whitespace) {
        return Err(RustoraError::invalid_argument(format!(
            "{field} must contain exactly one PEM block with no trailing content"
        )));
    }
    if pem.label != expected_label {
        return Err(RustoraError::invalid_argument(format!(
            "{field} expected PEM label '{expected_label}', got '{}'",
            pem.label
        )));
    }
    Ok(pem.contents)
}

fn validate_csr_subject(
    raw_csr: &X509CertificationRequest<'_>,
    expected_identity: &NodeIdentity,
) -> Result<()> {
    let expected_cn = expected_identity.common_name();
    let mut cn_count = 0usize;
    let mut org_count = 0usize;

    for rdn in raw_csr.certification_request_info.subject.iter_rdn() {
        if rdn.iter().count() != 1 {
            return Err(RustoraError::invalid_argument(
                "CSR Subject must not contain multi-valued RDNs",
            )
            .with_detail("csr_pem", "multi-valued RDN rejected"));
        }
    }

    for attr in raw_csr.certification_request_info.subject.iter_attributes() {
        let oid = attr.attr_type();
        if *oid == OID_X509_COMMON_NAME {
            let value = attr.as_str().map_err(|_| {
                RustoraError::invalid_argument("CSR CommonName is not valid UTF-8")
                    .with_detail("csr_pem", "non-UTF-8 CN rejected")
            })?;
            cn_count += 1;
            if value != expected_cn {
                return Err(RustoraError::invalid_argument(
                    "CSR CommonName does not match requested node identity",
                )
                .with_detail("csr_pem", format!("expected CN '{expected_cn}'")));
            }
        } else if *oid == OID_X509_ORGANIZATION_NAME {
            let value = attr.as_str().map_err(|_| {
                RustoraError::invalid_argument("CSR OrganizationName is not valid UTF-8")
                    .with_detail("csr_pem", "non-UTF-8 O rejected")
            })?;
            org_count += 1;
            if value != NODE_ORGANIZATION {
                return Err(RustoraError::invalid_argument(
                    "CSR OrganizationName must be 'system:nodes' when supplied",
                )
                .with_detail("csr_pem", "unexpected CSR organization rejected"));
            }
        } else {
            return Err(RustoraError::invalid_argument(
                "CSR Subject contains disallowed RDN attribute (only CN and optional O=system:nodes are permitted)",
            )
            .with_detail("csr_pem", format!("disallowed RDN OID {oid}")));
        }
    }

    if cn_count != 1 {
        return Err(RustoraError::invalid_argument(
            "CSR must contain exactly one CommonName matching the requested node identity",
        )
        .with_detail("csr_pem", format!("expected 1 CN, found {cn_count}")));
    }
    if org_count > 1 {
        return Err(RustoraError::invalid_argument(
            "CSR must not contain multiple OrganizationName entries",
        )
        .with_detail("csr_pem", format!("found {org_count} O entries")));
    }
    Ok(())
}

fn validate_csr_extensions(raw_csr: &X509CertificationRequest<'_>) -> Result<()> {
    // Reject any unexpected or duplicate PKCS#9 CSR attributes (e.g. challengePassword or
    // duplicate extensionRequest smuggling).
    let mut ext_request_attr_count = 0usize;
    for attr in raw_csr.certification_request_info.iter_attributes() {
        if attr.oid == OID_PKCS9_EXTENSION_REQUEST {
            ext_request_attr_count += 1;
        } else {
            return Err(RustoraError::invalid_argument(
                "CSR contains disallowed PKCS#9 attribute (only extensionRequest is permitted)",
            )
            .with_detail("csr_pem", format!("disallowed attribute OID {}", attr.oid)));
        }
    }
    if ext_request_attr_count > 1 {
        return Err(RustoraError::invalid_argument(
            "CSR must not contain multiple extensionRequest attributes",
        )
        .with_detail("csr_pem", "duplicate extensionRequest rejected"));
    }

    let Some(extensions) = raw_csr.requested_extensions() else {
        if ext_request_attr_count > 0 {
            return Err(RustoraError::invalid_argument(
                "CSR extensionRequest attribute could not be parsed",
            )
            .with_detail("csr_pem", "malformed extensionRequest rejected"));
        }
        return Ok(());
    };

    for ext in extensions {
        match ext {
            ParsedExtension::BasicConstraints(bc) => {
                if bc.ca || bc.path_len_constraint.is_some() {
                    return Err(RustoraError::invalid_argument(
                        "CSR must not request CA BasicConstraints",
                    )
                    .with_detail("csr_pem", "CA=true is forbidden for worker nodes"));
                }
            }
            ParsedExtension::KeyUsage(ku) => {
                if ku.key_cert_sign()
                    || ku.crl_sign()
                    || ku.key_encipherment()
                    || ku.data_encipherment()
                    || ku.key_agreement()
                    || ku.non_repudiation()
                    || ku.encipher_only()
                    || ku.decipher_only()
                {
                    return Err(RustoraError::invalid_argument(
                        "CSR requested disallowed KeyUsage (only DigitalSignature is permitted)",
                    )
                    .with_detail("csr_pem", "disallowed key usage rejected"));
                }
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                if eku.any
                    || eku.server_auth
                    || eku.code_signing
                    || eku.email_protection
                    || eku.time_stamping
                    || eku.ocsp_signing
                    || !eku.other.is_empty()
                {
                    return Err(RustoraError::invalid_argument(
                        "CSR requested disallowed ExtendedKeyUsage (only ClientAuth is permitted)",
                    )
                    .with_detail("csr_pem", "non-ClientAuth EKU rejected"));
                }
            }
            ParsedExtension::SubjectAlternativeName(_) => {
                return Err(RustoraError::invalid_argument(
                    "CSR must not supply SubjectAlternativeName extensions; SAN is control-plane assigned",
                )
                .with_detail("csr_pem", "caller-supplied SAN rejected"));
            }
            _ => {
                return Err(RustoraError::invalid_argument(
                    "CSR requested unsupported or disallowed X.509 extension",
                )
                .with_detail("csr_pem", "unrecognized CSR extension rejected"));
            }
        }
    }
    Ok(())
}

fn verify_leaf_against_issuer(
    leaf: &X509Certificate<'_>,
    ca_der: &[u8],
    leaf_not_before: i64,
    leaf_not_after: i64,
) -> Result<()> {
    let (ca_rem, issuer) = X509Certificate::from_der(ca_der)
        .map_err(|err| RustoraError::invalid_argument(format!("invalid issuing CA DER: {err}")))?;
    if !ca_rem.is_empty() {
        return Err(RustoraError::invalid_argument(
            "issuing CA DER contains trailing bytes",
        ));
    }
    leaf.verify_signature(Some(issuer.public_key()))
        .map_err(|_| {
            RustoraError::unauthenticated(
                "worker client certificate signature failed verification against issuing CA",
            )
        })?;

    let issuer_not_before = issuer.validity().not_before.timestamp();
    let issuer_not_after = issuer.validity().not_after.timestamp();
    if leaf_not_before < issuer_not_before || leaf_not_after > issuer_not_after {
        return Err(RustoraError::unauthenticated(
            "worker client certificate validity exceeds issuing CA validity window",
        ));
    }
    Ok(())
}

fn verify_leaf_public_key_algorithm(x509: &X509Certificate<'_>) -> Result<()> {
    let alg = &x509.public_key().algorithm;
    if alg.algorithm == OID_SIG_ED25519 {
        return Ok(());
    }
    if alg.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
        && alg
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .is_some_and(|curve| curve == OID_EC_P256)
    {
        return Ok(());
    }
    Err(RustoraError::unauthenticated(
        "worker client certificate uses unapproved public key algorithm (ECDSA P-256 or Ed25519 required)",
    ))
}

fn verify_leaf_constraints_and_usages(x509: &X509Certificate<'_>) -> Result<()> {
    // Reject any unexpected critical extensions (strict profile allowlist).
    for ext in x509.iter_extensions() {
        if ext.critical
            && ext.oid != OID_X509_EXT_BASIC_CONSTRAINTS
            && ext.oid != OID_X509_EXT_KEY_USAGE
            && ext.oid != OID_X509_EXT_EXTENDED_KEY_USAGE
            && ext.oid != OID_X509_EXT_SUBJECT_ALT_NAME
            && ext.oid != OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER
            && ext.oid != OID_X509_EXT_SUBJECT_KEY_IDENTIFIER
        {
            return Err(RustoraError::unauthenticated(format!(
                "worker client certificate carries disallowed critical extension OID {}",
                ext.oid
            )));
        }
    }

    let bc = x509
        .basic_constraints()
        .map_err(|err| {
            RustoraError::unauthenticated(format!("invalid worker BasicConstraints: {err}"))
        })?
        .ok_or_else(|| {
            RustoraError::unauthenticated(
                "worker certificate missing explicit BasicConstraints(CA=false)",
            )
        })?;
    if bc.value.ca || bc.value.path_len_constraint.is_some() {
        return Err(RustoraError::unauthenticated(
            "worker client certificate must have BasicConstraints CA=false",
        ));
    }

    let ku = x509
        .key_usage()
        .map_err(|err| RustoraError::unauthenticated(format!("invalid worker KeyUsage: {err}")))?
        .ok_or_else(|| {
            RustoraError::unauthenticated("worker client certificate missing KeyUsage extension")
        })?;
    if !ku.value.digital_signature()
        || ku.value.key_cert_sign()
        || ku.value.crl_sign()
        || ku.value.key_encipherment()
        || ku.value.data_encipherment()
        || ku.value.key_agreement()
        || ku.value.non_repudiation()
        || ku.value.encipher_only()
        || ku.value.decipher_only()
    {
        return Err(RustoraError::unauthenticated(
            "worker client certificate KeyUsage must be DigitalSignature only",
        ));
    }

    let eku = x509
        .extended_key_usage()
        .map_err(|err| RustoraError::unauthenticated(format!("invalid worker EKU: {err}")))?
        .ok_or_else(|| {
            RustoraError::unauthenticated("worker client certificate missing ExtendedKeyUsage")
        })?;
    if !eku.value.client_auth
        || eku.value.any
        || eku.value.server_auth
        || eku.value.code_signing
        || eku.value.email_protection
        || eku.value.time_stamping
        || eku.value.ocsp_signing
        || !eku.value.other.is_empty()
    {
        return Err(RustoraError::unauthenticated(
            "worker client certificate ExtendedKeyUsage must be ClientAuth only",
        ));
    }
    Ok(())
}

fn extract_and_validate_leaf_subject(x509: &X509Certificate<'_>) -> Result<String> {
    for rdn in x509.subject().iter_rdn() {
        if rdn.iter().count() != 1 {
            return Err(RustoraError::unauthenticated(
                "worker certificate Subject must not contain multi-valued RDNs",
            ));
        }
    }

    let mut node_name: Option<String> = None;
    let mut org_count = 0usize;

    for attr in x509.subject().iter_attributes() {
        let oid = attr.attr_type();
        if *oid == OID_X509_COMMON_NAME {
            if node_name.is_some() {
                return Err(RustoraError::unauthenticated(
                    "worker certificate must contain exactly one CommonName",
                ));
            }
            let cn = attr.as_str().map_err(|_| {
                RustoraError::unauthenticated("worker certificate CommonName is not valid UTF-8")
            })?;
            node_name = Some(NodeIdentity::parse_common_name(cn)?);
        } else if *oid == OID_X509_ORGANIZATION_NAME {
            let org = attr.as_str().map_err(|_| {
                RustoraError::unauthenticated(
                    "worker certificate OrganizationName is not valid UTF-8",
                )
            })?;
            if org != NODE_ORGANIZATION {
                return Err(RustoraError::unauthenticated(
                    "worker certificate OrganizationName must be 'system:nodes'",
                ));
            }
            org_count += 1;
        } else {
            return Err(RustoraError::unauthenticated(
                "worker certificate Subject contains unexpected RDN attribute",
            ));
        }
    }

    if org_count != 1 {
        return Err(RustoraError::unauthenticated(
            "worker certificate must contain exactly one OrganizationName 'system:nodes'",
        ));
    }

    node_name.ok_or_else(|| {
        RustoraError::unauthenticated("worker certificate missing required CommonName")
    })
}

fn extract_and_validate_leaf_spiffe_san(x509: &X509Certificate<'_>) -> Result<Uuid> {
    let san = x509
        .subject_alternative_name()
        .map_err(|err| RustoraError::unauthenticated(format!("invalid worker SAN: {err}")))?
        .ok_or_else(|| {
            RustoraError::unauthenticated(
                "worker certificate missing required SubjectAlternativeName",
            )
        })?;

    if san.value.general_names.len() != 1 {
        return Err(RustoraError::unauthenticated(
            "worker certificate must contain exactly one SPIFFE URI SAN (unexpected or additional SANs rejected)",
        ));
    }

    match &san.value.general_names[0] {
        GeneralName::URI(uri) => NodeIdentity::parse_spiffe_uri(uri),
        _ => Err(RustoraError::unauthenticated(
            "worker certificate SAN must be a SPIFFE URI (DNS/IP/email SANs rejected)",
        )),
    }
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, bytes);
    encode_hex_lower(hash.as_ref())
}

fn sanitize_audit_name(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(128).collect()
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use std::collections::HashSet;
    use std::sync::Mutex;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
        SanType,
    };

    use super::*;
    use crate::ca::{
        CaHierarchyPolicy, CaPolicy, LocalClusterCa, RootCaBundle, generate_node_keypair_and_csr,
    };

    #[derive(Debug, Default)]
    struct RecordingAuditSink {
        events: Mutex<Vec<AuditEvent>>,
        fail_next: Mutex<bool>,
    }

    impl RecordingAuditSink {
        fn snapshot(&self) -> Vec<AuditEvent> {
            match self.events.lock() {
                Ok(guard) => guard.clone(),
                Err(_) => Vec::new(),
            }
        }

        fn set_fail(&self, fail: bool) {
            if let Ok(mut guard) = self.fail_next.lock() {
                *guard = fail;
            }
        }
    }

    #[async_trait]
    impl AuditSink for RecordingAuditSink {
        async fn record(&self, event: &AuditEvent) -> Result<()> {
            if let Ok(guard) = self.fail_next.lock()
                && *guard
            {
                return Err(RustoraError::unavailable("audit sink unavailable"));
            }
            if let Ok(mut guard) = self.events.lock() {
                guard.push(event.clone());
            }
            Ok(())
        }
    }

    #[test]
    fn validates_rfc1123_node_names_and_strict_uuidv4_identities() -> Result<()> {
        let valid_uid = Uuid::new_v4();
        let id = NodeIdentity::new("worker-01.zone-a.cluster.local", valid_uid)?;
        assert_eq!(id.node_name(), "worker-01.zone-a.cluster.local");
        assert_eq!(id.node_uid(), valid_uid);
        assert_eq!(
            id.common_name(),
            "system:node:worker-01.zone-a.cluster.local"
        );
        assert_eq!(id.organization(), "system:nodes");
        assert_eq!(
            id.spiffe_uri(),
            format!("spiffe://rustora.local/node/{valid_uid}")
        );
        assert_eq!(
            NodeIdentity::parse_common_name(&id.common_name())?,
            "worker-01.zone-a.cluster.local"
        );
        assert_eq!(NodeIdentity::parse_spiffe_uri(&id.spiffe_uri())?, valid_uid);

        // RFC 1123 negative cases.
        let invalid_names = [
            "",
            "Worker-01",
            "-worker-01",
            "worker-01-",
            ".worker-01",
            "worker-01.",
            "worker..01",
            "worker_01",
            "worker 01",
            "worker/01",
            "../etc/passwd",
            &"a".repeat(64),
            &format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(63)
            ),
        ];
        for bad in invalid_names {
            assert!(
                validate_rfc1123_node_name(bad).is_err(),
                "expected invalid node_name '{bad}' to be rejected"
            );
        }

        // Strict UUIDv4 negative cases (nil, max, v1, v3, v5, v7, non-RFC4122 variant).
        let uuid_v1 = Uuid::parse_str("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let uuid_v3 = Uuid::parse_str("6ba7b810-9dad-31d1-80b4-00c04fd430c8")
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let uuid_v5 = Uuid::parse_str("6ba7b810-9dad-51d1-80b4-00c04fd430c8")
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let uuid_v7 = Uuid::parse_str("018f2d9b-7f00-7000-8000-000000000001")
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut bad_variant_bytes = *valid_uid.as_bytes();
        bad_variant_bytes[8] = (bad_variant_bytes[8] & 0x1f) | 0xc0; // Microsoft variant
        let bad_variant_uid = Uuid::from_bytes(bad_variant_bytes);

        for bad_uid in [
            Uuid::nil(),
            Uuid::max(),
            uuid_v1,
            uuid_v3,
            uuid_v5,
            uuid_v7,
            bad_variant_uid,
        ] {
            assert!(
                validate_node_uid_v4(bad_uid).is_err(),
                "expected non-v4 UUID {bad_uid} to be rejected"
            );
        }

        // SPIFFE URI negative cases (wrong trust domain, uppercase UUID, trailing path, non-v4).
        let bad_uris = [
            format!("spiffe://evil.local/node/{valid_uid}"),
            format!(
                "spiffe://rustora.local/node/{}",
                valid_uid.to_string().to_uppercase()
            ),
            format!("spiffe://rustora.local/node/{valid_uid}/extra"),
            format!("spiffe://rustora.local/node/{uuid_v1}"),
            "https://rustora.local/node/worker-01".to_owned(),
        ];
        for bad_uri in bad_uris {
            assert!(
                NodeIdentity::parse_spiffe_uri(&bad_uri).is_err(),
                "expected invalid SPIFFE URI '{bad_uri}' to be rejected"
            );
        }

        // Cross-node impersonation assertions.
        let other = NodeIdentity::new("worker-02", Uuid::new_v4())?;
        let rebound_uid = NodeIdentity::new("worker-01.zone-a.cluster.local", Uuid::new_v4())?;
        assert!(id.assert_matches(&id).is_ok());
        assert!(id.assert_matches(&other).is_err());
        assert!(id.assert_matches(&rebound_uid).is_err());
        assert!(
            id.assert_matches_node_name("worker-01.zone-a.cluster.local")
                .is_ok()
        );
        assert!(id.assert_matches_node_name("worker-02").is_err());
        Ok(())
    }

    #[test]
    fn validates_p256_and_ed25519_csrs_and_rejects_all_adversarial_csrs() -> Result<()> {
        let id = NodeIdentity::new("worker-01", Uuid::new_v4())?;

        // 1. Valid ECDSA P-256 CSR passes proof-of-possession.
        let (_, p256_csr) = generate_node_keypair_and_csr("worker-01")?;
        let validated = validate_node_csr(&p256_csr, &id)?;
        assert_eq!(validated.algorithm(), ApprovedNodeKeyAlgorithm::EcdsaP256);
        assert_eq!(validated.public_key_sha256_hex().len(), 64);

        // 2. Valid Ed25519 CSR passes proof-of-possession.
        let ed_key = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut ed_params = CertificateParams::default();
        ed_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        ed_params
            .distinguished_name
            .push(DnType::OrganizationName, "system:nodes");
        let ed_csr = ed_params
            .serialize_request(&ed_key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let validated_ed = validate_node_csr(&ed_csr, &id)?;
        assert_eq!(validated_ed.algorithm(), ApprovedNodeKeyAlgorithm::Ed25519);

        // 3. Leading or trailing PEM garbage rejected.
        let with_leading = format!("SMUGGLED_HEADER\n{p256_csr}");
        let with_trailing = format!("{p256_csr}\nTRAILING_GARBAGE");
        assert!(validate_node_csr(&with_leading, &id).is_err());
        assert!(validate_node_csr(&with_trailing, &id).is_err());

        // 4. Unsupported curve (P-384) rejected.
        let p384_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut p384_params = CertificateParams::default();
        p384_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        let p384_csr = p384_params
            .serialize_request(&p384_key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(validate_node_csr(&p384_csr, &id).is_err());

        // 5. Spoofed OrganizationName (system:masters) and disallowed RDN (OU) rejected.
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut masters_params = CertificateParams::default();
        masters_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        masters_params
            .distinguished_name
            .push(DnType::OrganizationName, "system:masters");
        let masters_csr = masters_params
            .serialize_request(&key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(validate_node_csr(&masters_csr, &id).is_err());

        let mut ou_params = CertificateParams::default();
        ou_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        ou_params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "admin");
        let ou_csr = ou_params
            .serialize_request(&key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(validate_node_csr(&ou_csr, &id).is_err());

        // 6. Disallowed KeyUsage (KeyEncipherment) rejected.
        let mut ku_params = CertificateParams::default();
        ku_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        ku_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        let ku_csr = ku_params
            .serialize_request(&key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(validate_node_csr(&ku_csr, &id).is_err());

        // 7. Cross-node CSR impersonation (CSR for worker-01 submitted for worker-02) rejected.
        let other_id = NodeIdentity::new("worker-02", Uuid::new_v4())?;
        assert!(validate_node_csr(&p256_csr, &other_id).is_err());
        Ok(())
    }

    #[test]
    fn generates_distinct_positive_128bit_csprng_serials() -> Result<()> {
        let mut seen = HashSet::new();
        for _ in 0..128 {
            let serial = generate_cryptographic_serial_128bit()?;
            let bytes = serial.to_bytes();
            assert_eq!(bytes.len(), 16);
            assert!((0x01..=0x7f).contains(&bytes[0]));
            assert!(seen.insert(encode_hex_lower(&bytes)));
        }
        Ok(())
    }

    fn build_valid_leaf_params(node_uid: Uuid, now_unix: i64) -> Result<CertificateParams> {
        let mut p = CertificateParams::default();
        p.is_ca = IsCa::ExplicitNoCa;
        p.not_before = time::OffsetDateTime::from_unix_timestamp(now_unix - 10)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        p.not_after = time::OffsetDateTime::from_unix_timestamp(now_unix + 3600)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.distinguished_name
            .push(DnType::OrganizationName, "system:nodes");
        p.distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        let uri = format!("{NODE_SPIFFE_URI_PREFIX}{node_uid}")
            .try_into()
            .map_err(|e: rcgen::Error| RustoraError::internal(e.to_string()))?;
        p.subject_alt_names = vec![SanType::URI(uri)];
        Ok(p)
    }

    #[test]
    fn verify_issued_node_certificate_rejects_extra_sans_wrong_eku_and_ca_flag() -> Result<()> {
        let hierarchy = CaHierarchyPolicy::default();
        let root = RootCaBundle::generate(&hierarchy)?;
        let inter = root.issue_intermediate_ca(&hierarchy)?;
        let inter_key = KeyPair::from_pem(inter.key_pem.expose_secret())
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let inter_issuer = Issuer::from_ca_cert_pem(&inter.cert_pem, inter_key)
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        let node_uid = Uuid::new_v4();
        let expected_id = NodeIdentity::new("worker-01", node_uid)?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let now_unix = Timestamp::now().as_second();

        let sign = |mut params: CertificateParams| -> Result<String> {
            params.serial_number = Some(generate_cryptographic_serial_128bit()?);
            let cert = params
                .signed_by(&leaf_key, &inter_issuer)
                .map_err(|e| RustoraError::internal(e.to_string()))?;
            Ok(cert.pem())
        };

        // Baseline valid cert passes.
        let valid_pem = sign(build_valid_leaf_params(node_uid, now_unix)?)?;
        let verified = verify_issued_node_certificate(
            &valid_pem,
            Some(&inter.cert_pem),
            Some(&expected_id),
            None,
            now_unix,
        )?;
        assert_eq!(verified.identity, expected_id);

        // 1. Additional unexpected SAN alongside valid SPIFFE URI -> REJECTED!
        let mut extra_san = build_valid_leaf_params(node_uid, now_unix)?;
        extra_san.subject_alt_names.push(SanType::DnsName(
            "worker-01.internal"
                .try_into()
                .map_err(|e: rcgen::Error| RustoraError::internal(e.to_string()))?,
        ));
        assert!(
            verify_issued_node_certificate(
                &sign(extra_san)?,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                now_unix,
            )
            .is_err()
        );

        // 2. ServerAuth EKU present -> REJECTED!
        let mut server_eku = build_valid_leaf_params(node_uid, now_unix)?;
        server_eku.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        assert!(
            verify_issued_node_certificate(
                &sign(server_eku)?,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                now_unix,
            )
            .is_err()
        );

        // 3. CA=true BasicConstraints -> REJECTED!
        let mut ca_leaf = build_valid_leaf_params(node_uid, now_unix)?;
        ca_leaf.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        assert!(
            verify_issued_node_certificate(
                &sign(ca_leaf)?,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                now_unix,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn verify_issued_node_certificate_rejects_impersonation_expiry_issuer_window_and_foreign_ca()
    -> Result<()> {
        let hierarchy = CaHierarchyPolicy::default();
        let root = RootCaBundle::generate(&hierarchy)?;
        let inter = root.issue_intermediate_ca(&hierarchy)?;
        let inter_key = KeyPair::from_pem(inter.key_pem.expose_secret())
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let inter_issuer = Issuer::from_ca_cert_pem(&inter.cert_pem, inter_key)
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        let node_uid = Uuid::new_v4();
        let expected_id = NodeIdentity::new("worker-01", node_uid)?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let now_unix = Timestamp::now().as_second();

        let mut valid_params = build_valid_leaf_params(node_uid, now_unix)?;
        valid_params.serial_number = Some(generate_cryptographic_serial_128bit()?);
        let valid_pem = valid_params
            .signed_by(&leaf_key, &inter_issuer)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem();
        let verified = verify_issued_node_certificate(
            &valid_pem,
            Some(&inter.cert_pem),
            Some(&expected_id),
            None,
            now_unix,
        )?;

        // 1. Cross-node expected identity check -> REJECTED!
        let other_node = NodeIdentity::new("worker-02", Uuid::new_v4())?;
        assert!(
            verify_issued_node_certificate(
                &valid_pem,
                Some(&inter.cert_pem),
                Some(&other_node),
                None,
                now_unix,
            )
            .is_err()
        );

        // 2. Expired or not-yet-valid verification timestamp -> REJECTED!
        assert!(
            verify_issued_node_certificate(
                &valid_pem,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                verified.not_after_unix + 1,
            )
            .is_err()
        );
        assert!(
            verify_issued_node_certificate(
                &valid_pem,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                verified.not_before_unix - 1,
            )
            .is_err()
        );

        // 3. Leaf validity exceeding issuing CA expiry -> REJECTED!
        let mut exceeds_issuer = build_valid_leaf_params(node_uid, now_unix)?;
        exceeds_issuer.serial_number = Some(generate_cryptographic_serial_128bit()?);
        exceeds_issuer.not_after =
            time::OffsetDateTime::from_unix_timestamp(inter.metadata.not_after_unix + 3600)
                .map_err(|e| RustoraError::internal(e.to_string()))?;
        let exceeds_pem = exceeds_issuer
            .signed_by(&leaf_key, &inter_issuer)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem();
        assert!(
            verify_issued_node_certificate(
                &exceeds_pem,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                now_unix,
            )
            .is_err()
        );

        // 4. Wrong issuing CA -> REJECTED!
        let foreign_root = RootCaBundle::generate(&hierarchy)?;
        let foreign_inter = foreign_root.issue_intermediate_ca(&hierarchy)?;
        assert!(
            verify_issued_node_certificate(
                &valid_pem,
                Some(&foreign_inter.cert_pem),
                Some(&expected_id),
                None,
                now_unix,
            )
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn audited_node_ca_records_allowed_and_denied_without_leaking_secrets_and_fails_closed()
    -> Result<()> {
        let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let sink = Arc::new(RecordingAuditSink::default());
        let audited_ca = AuditedNodeCa::new(Arc::new(ca), Arc::clone(&sink) as Arc<dyn AuditSink>);
        let actor = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);

        let node_uid = Uuid::new_v4();
        let (worker_key_pem, worker_csr_pem) = generate_node_keypair_and_csr("worker-01")?;

        // 1. Valid issuance -> Allowed audit record with serial & SPKI SHA-256, zero secret leakage.
        let issued = audited_ca
            .issue_node_certificate(
                "req-allow-1",
                actor.clone(),
                &NodeCertIssueRequest {
                    node_name: "worker-01".to_owned(),
                    node_uid,
                    csr_pem: worker_csr_pem.clone(),
                    requested_ttl_secs: Some(3600),
                },
            )
            .await?;
        assert_eq!(issued.node_name, "worker-01");
        assert_eq!(issued.node_uid, node_uid);

        // 2. Cross-node impersonation attempt -> Denied audit record, CA never signs.
        let impersonation = audited_ca
            .issue_node_certificate(
                "req-deny-1",
                actor.clone(),
                &NodeCertIssueRequest {
                    node_name: "worker-02".to_owned(),
                    node_uid: Uuid::new_v4(),
                    csr_pem: worker_csr_pem.clone(),
                    requested_ttl_secs: Some(3600),
                },
            )
            .await;
        assert!(impersonation.is_err());

        // 3. Non-v4 UUID attempt -> Denied audit record.
        let uuid_v1 = Uuid::parse_str("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let bad_uid_res = audited_ca
            .issue_node_certificate(
                "req-deny-2",
                actor.clone(),
                &NodeCertIssueRequest {
                    node_name: "worker-01".to_owned(),
                    node_uid: uuid_v1,
                    csr_pem: worker_csr_pem.clone(),
                    requested_ttl_secs: Some(3600),
                },
            )
            .await;
        assert!(bad_uid_res.is_err());

        // Verify recorded audit events & secret non-leakage.
        let events = sink.snapshot();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].outcome, AuditOutcome::Allowed);
        assert_eq!(events[1].outcome, AuditOutcome::Denied);
        assert_eq!(events[2].outcome, AuditOutcome::Denied);
        for event in &events {
            let serialized =
                serde_json::to_string(event).map_err(|e| RustoraError::internal(e.to_string()))?;
            assert!(!serialized.contains("PRIVATE KEY"));
            assert!(!serialized.contains("CERTIFICATE REQUEST"));
            assert!(!serialized.contains(worker_key_pem.expose_secret()));
        }
        assert!(
            events[0]
                .reason
                .as_deref()
                .is_some_and(|r| r.contains(&issued.serial_hex) && r.contains("spki_sha256="))
        );

        // 4. Audit sink failure MUST fail closed and withhold the certificate.
        sink.set_fail(true);
        let audit_fail = audited_ca
            .issue_node_certificate(
                "req-audit-fail",
                actor,
                &NodeCertIssueRequest {
                    node_name: "worker-01".to_owned(),
                    node_uid,
                    csr_pem: worker_csr_pem,
                    requested_ttl_secs: Some(3600),
                },
            )
            .await;
        assert!(audit_fail.is_err());
        Ok(())
    }

    #[test]
    fn forensic_hardening_rejects_p384_leaf_and_unexpected_critical_extension() -> Result<()> {
        let hierarchy = CaHierarchyPolicy::default();
        let root = RootCaBundle::generate(&hierarchy)?;
        let inter = root.issue_intermediate_ca(&hierarchy)?;
        let inter_key = KeyPair::from_pem(inter.key_pem.expose_secret())
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let inter_issuer = Issuer::from_ca_cert_pem(&inter.cert_pem, inter_key)
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        let node_uid = Uuid::new_v4();
        let expected_id = NodeIdentity::new("worker-01", node_uid)?;
        let now_unix = Timestamp::now().as_second();

        // 1. P-384 leaf cert signed by valid intermediate -> REJECTED by approved-algorithm check!
        let p384_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut p384_params = build_valid_leaf_params(node_uid, now_unix)?;
        p384_params.serial_number = Some(generate_cryptographic_serial_128bit()?);
        let p384_pem = p384_params
            .signed_by(&p384_key, &inter_issuer)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem();
        assert!(
            verify_issued_node_certificate(
                &p384_pem,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                now_unix,
            )
            .is_err()
        );

        // 2. Unexpected critical extension on leaf cert -> REJECTED!
        let p256_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut crit_params = build_valid_leaf_params(node_uid, now_unix)?;
        crit_params.serial_number = Some(generate_cryptographic_serial_128bit()?);
        let mut custom_ext = rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 99999, 1],
            vec![0x05, 0x00],
        );
        custom_ext.set_criticality(true);
        crit_params.custom_extensions.push(custom_ext);
        let crit_pem = crit_params
            .signed_by(&p256_key, &inter_issuer)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem();
        assert!(
            verify_issued_node_certificate(
                &crit_pem,
                Some(&inter.cert_pem),
                Some(&expected_id),
                None,
                now_unix,
            )
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn audited_node_ca_issues_ed25519_and_rejects_crlf_request_id() -> Result<()> {
        let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let sink = Arc::new(RecordingAuditSink::default());
        let audited_ca = AuditedNodeCa::new(Arc::new(ca), Arc::clone(&sink) as Arc<dyn AuditSink>);
        let actor = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
        let node_uid = Uuid::new_v4();

        let ed_key = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut ed_csr_params = CertificateParams::default();
        ed_csr_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        let ed_csr_pem = ed_csr_params
            .serialize_request(&ed_key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        // CRLF injection in request_id -> rejected fail-closed!
        assert!(
            audited_ca
                .issue_node_certificate(
                    "req-1\r\nforged=true",
                    actor.clone(),
                    &NodeCertIssueRequest {
                        node_name: "worker-01".to_owned(),
                        node_uid,
                        csr_pem: ed_csr_pem.clone(),
                        requested_ttl_secs: Some(3600),
                    },
                )
                .await
                .is_err()
        );

        // Live Ed25519 issuance passes full signing + post-issuance verification + audit.
        let issued_ed = audited_ca
            .issue_node_certificate(
                "req-ed25519-ok",
                actor,
                &NodeCertIssueRequest {
                    node_name: "worker-01".to_owned(),
                    node_uid,
                    csr_pem: ed_csr_pem,
                    requested_ttl_secs: Some(3600),
                },
            )
            .await?;
        assert_eq!(issued_ed.serial_hex.len(), 32);
        Ok(())
    }
}
