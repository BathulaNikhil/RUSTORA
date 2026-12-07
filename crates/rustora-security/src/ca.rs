//! Two-tier Cluster Certificate Authority (Root CA + Online Node Issuing Intermediate CA),
//! strict PKCS#10 CSR verification, and worker X.509 profile enforcement (`ADR-023`, Gate 2C.1).
//!
//! # PKI Hierarchy & Key Separation
//! - **Offline Cluster Root CA (`RootCaBundle`):** ECDSA P-256, `CA=true, pathLen=1`. Signs ONLY
//!   Intermediate Issuing CAs (and optional control-plane server TLS certs); its private key is
//!   wrapped in [`Redacted`] and MUST remain offline — never mounted onto online control-plane
//!   instances and never persisted in `etcd`.
//! - **Online Node Issuing Intermediate CA (`LocalClusterCa`):** ECDSA P-256, `CA=true, pathLen=0`,
//!   `EKU=ClientAuth`. Loaded from protected host PEM files (`0600` enforced on Unix, symlinks
//!   rejected) and NEVER stored in `etcd`. Signs short-lived worker node client certificates
//!   (`CA=false`, `EKU=ClientAuth` only) carrying:
//!   - Subject `CN = system:node:<node-name>`, `O = system:nodes`
//!   - SAN `URI = spiffe://rustora.local/node/<node-uid>`
//!   - Cryptographically random positive 128-bit serial number (32-char lowercase hex).

use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use async_trait::async_trait;
use jiff::Timestamp;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_ED25519, SanType,
};
use rustora_core::{Result, RustoraError};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::node_identity::{
    NODE_ORGANIZATION, NodeIdentity, generate_cryptographic_serial_128bit,
    parse_strict_single_pem_block, validate_node_csr, validate_rfc1123_node_name,
    verify_issued_node_certificate,
};
use crate::secret::Redacted;
use crate::tls::CertificateMetadata;

/// Hard size cap on PEM files loaded for CA certs/keys (64 KiB).
const MAX_CA_PEM_BYTES: u64 = 64 * 1024;
/// Default Cluster Root CA lifetime (10 years).
const DEFAULT_ROOT_CA_TTL_SECS: u64 = 10 * 365 * 24 * 60 * 60;
/// Default Node Issuing Intermediate CA lifetime (1 year).
const DEFAULT_INTERMEDIATE_CA_TTL_SECS: u64 = 365 * 24 * 60 * 60;
/// Default short-lived worker client certificate lifetime (24 hours).
const DEFAULT_NODE_LEAF_TTL_SECS: u64 = 24 * 60 * 60;
/// Minimum allowed worker client certificate TTL (2 seconds to support real expiry tests).
const MIN_NODE_LEAF_TTL_SECS: u64 = 2;
/// Maximum allowed worker client certificate TTL (7 days).
const MAX_NODE_LEAF_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Default clock-skew backdate margin on newly issued certificates (60 seconds).
const DEFAULT_CLOCK_SKEW_BACKDATE_SECS: u64 = 60;
/// Canonical SPIFFE trust domain prefix for RUSTORA worker node identities.
pub const NODE_SPIFFE_URI_PREFIX: &str = "spiffe://rustora.local/node/";
/// Canonical X.509 Subject `CommonName` prefix for RUSTORA worker nodes.
pub const NODE_CN_PREFIX: &str = "system:node:";

/// Policy governing certificate validity windows issued by [`LocalClusterCa`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaPolicy {
    pub default_leaf_ttl_secs: u64,
    pub min_leaf_ttl_secs: u64,
    pub max_leaf_ttl_secs: u64,
    pub clock_skew_backdate_secs: u64,
}

impl Default for CaPolicy {
    fn default() -> Self {
        Self {
            default_leaf_ttl_secs: DEFAULT_NODE_LEAF_TTL_SECS,
            min_leaf_ttl_secs: MIN_NODE_LEAF_TTL_SECS,
            max_leaf_ttl_secs: MAX_NODE_LEAF_TTL_SECS,
            clock_skew_backdate_secs: DEFAULT_CLOCK_SKEW_BACKDATE_SECS,
        }
    }
}

impl CaPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.min_leaf_ttl_secs < MIN_NODE_LEAF_TTL_SECS {
            return Err(
                RustoraError::invalid_argument("invalid CA policy").with_detail(
                    "ca.min_leaf_ttl_secs",
                    format!("must be >= {MIN_NODE_LEAF_TTL_SECS}"),
                ),
            );
        }
        if self.max_leaf_ttl_secs > MAX_NODE_LEAF_TTL_SECS
            || self.max_leaf_ttl_secs < self.min_leaf_ttl_secs
        {
            return Err(
                RustoraError::invalid_argument("invalid CA policy").with_detail(
                    "ca.max_leaf_ttl_secs",
                    format!(
                        "must be between min_leaf_ttl_secs ({}) and {MAX_NODE_LEAF_TTL_SECS}",
                        self.min_leaf_ttl_secs
                    ),
                ),
            );
        }
        if self.default_leaf_ttl_secs < self.min_leaf_ttl_secs
            || self.default_leaf_ttl_secs > self.max_leaf_ttl_secs
        {
            return Err(
                RustoraError::invalid_argument("invalid CA policy").with_detail(
                    "ca.default_leaf_ttl_secs",
                    "must fall within [min_leaf_ttl_secs, max_leaf_ttl_secs]",
                ),
            );
        }
        if self.clock_skew_backdate_secs > 300 {
            return Err(RustoraError::invalid_argument("invalid CA policy")
                .with_detail("ca.clock_skew_backdate_secs", "must be <= 300 seconds"));
        }
        Ok(())
    }
}

/// Offline hierarchy provisioning lifetimes for Root CA and Node Issuing Intermediate CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaHierarchyPolicy {
    pub root_ttl_secs: u64,
    pub intermediate_ttl_secs: u64,
    pub clock_skew_backdate_secs: u64,
}

impl Default for CaHierarchyPolicy {
    fn default() -> Self {
        Self {
            root_ttl_secs: DEFAULT_ROOT_CA_TTL_SECS,
            intermediate_ttl_secs: DEFAULT_INTERMEDIATE_CA_TTL_SECS,
            clock_skew_backdate_secs: DEFAULT_CLOCK_SKEW_BACKDATE_SECS,
        }
    }
}

impl CaHierarchyPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.root_ttl_secs < 3600 {
            return Err(
                RustoraError::invalid_argument("invalid CA hierarchy policy")
                    .with_detail("root_ttl_secs", "must be >= 3600"),
            );
        }
        if self.intermediate_ttl_secs < 60 || self.intermediate_ttl_secs > self.root_ttl_secs {
            return Err(
                RustoraError::invalid_argument("invalid CA hierarchy policy").with_detail(
                    "intermediate_ttl_secs",
                    "must be >= 60 and <= root_ttl_secs",
                ),
            );
        }
        if self.clock_skew_backdate_secs > 300 {
            return Err(
                RustoraError::invalid_argument("invalid CA hierarchy policy")
                    .with_detail("clock_skew_backdate_secs", "must be <= 300"),
            );
        }
        Ok(())
    }
}

/// Offline Cluster Root CA material (`CA=true, pathLen=1`).
///
/// The private key is wrapped in [`Redacted`] and MUST be stored offline (never mounted on
/// online control-plane instances and never written to `etcd`).
#[derive(Clone)]
pub struct RootCaBundle {
    pub cert_pem: String,
    pub key_pem: Redacted<String>,
    pub metadata: CertificateMetadata,
}

impl fmt::Debug for RootCaBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootCaBundle")
            .field("metadata", &self.metadata)
            .field("key_pem", &self.key_pem)
            .finish_non_exhaustive()
    }
}

/// Online Node Issuing Intermediate CA PEM bundle (`CA=true, pathLen=0, EKU=ClientAuth`).
#[derive(Clone)]
pub struct IntermediateCaBundle {
    pub cert_pem: String,
    pub key_pem: Redacted<String>,
    pub metadata: CertificateMetadata,
}

impl fmt::Debug for IntermediateCaBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntermediateCaBundle")
            .field("metadata", &self.metadata)
            .field("key_pem", &self.key_pem)
            .finish_non_exhaustive()
    }
}

/// Server TLS certificate signed by the Cluster Root CA (`ServerAuth` EKU only).
#[derive(Clone)]
pub struct IssuedServerCertificate {
    pub cert_pem: String,
    pub key_pem: Redacted<String>,
    pub ca_bundle_pem: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

impl fmt::Debug for IssuedServerCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedServerCertificate")
            .field("serial_hex", &self.serial_hex)
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("key_pem", &self.key_pem)
            .finish_non_exhaustive()
    }
}

/// Input parameters for issuing a worker node client certificate from a verified CSR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCertIssueRequest {
    pub node_name: String,
    pub node_uid: Uuid,
    pub csr_pem: String,
    pub requested_ttl_secs: Option<u64>,
}

/// Signed worker node client certificate, full chain, trust bundle, and lifecycle metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedNodeCertificate {
    pub leaf_cert_pem: String,
    pub cert_chain_pem: String,
    pub ca_bundle_pem: String,
    pub serial_hex: String,
    pub node_name: String,
    pub node_uid: Uuid,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

/// Pluggable Cluster CA interface (`ADR-023`) allowing Phase 2 built-in `LocalClusterCa`
/// and future Phase 8 external Vault PKI / SPIFFE-SPIRE / HSM-backed signers.
#[async_trait]
pub trait NodeCertificateAuthority: Send + Sync + fmt::Debug {
    /// Public Cluster Root CA trust bundle PEM used by clients and `WebPkiClientVerifier`.
    fn trust_bundle_pem(&self) -> &str;

    /// Public Node Issuing Intermediate CA certificate PEM.
    fn issuing_ca_cert_pem(&self) -> &str;

    /// Lifecycle metadata of the active Node Issuing Intermediate CA.
    fn issuing_ca_metadata(&self) -> &CertificateMetadata;

    /// Verifies a worker's PKCS#10 CSR and signs an authoritative `ClientAuth` X.509 certificate.
    async fn issue_node_certificate(
        &self,
        request: &NodeCertIssueRequest,
    ) -> Result<IssuedNodeCertificate>;
}

impl RootCaBundle {
    /// Generates a new offline Cluster Root CA (`ECDSA P-256`, `CA=true, pathLen=1`).
    pub fn generate(policy: &CaHierarchyPolicy) -> Result<Self> {
        policy.validate()?;
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            RustoraError::internal(format!("failed to generate root CA keypair: {err}"))
        })?;

        let now_unix = Timestamp::now().as_second();
        let (not_before, not_after) = compute_validity_window(
            now_unix,
            policy.root_ttl_secs,
            policy.clock_skew_backdate_secs,
        )?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.serial_number = Some(generate_cryptographic_serial_128bit()?);
        params.not_before = not_before;
        params.not_after = not_after;
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::OrganizationName, "RUSTORA");
        params
            .distinguished_name
            .push(DnType::CommonName, "RUSTORA Cluster Root CA");

        let cert = params.self_signed(&key_pair).map_err(|err| {
            RustoraError::internal(format!("failed to self-sign cluster root CA: {err}"))
        })?;
        let cert_pem = cert.pem();
        let key_pem = Redacted::new(key_pair.serialize_pem());
        let metadata = parse_single_cert_metadata(&cert_pem, "root_ca")?;

        Ok(Self {
            cert_pem,
            key_pem,
            metadata,
        })
    }

    /// Loads and cryptographically validates an existing offline Cluster Root CA cert + key pair.
    pub fn from_pem(cert_pem: String, key_pem: Redacted<String>) -> Result<Self> {
        let (_, der) = parse_single_pem_block(&cert_pem, "CERTIFICATE", "root_ca")?;
        let (_, x509) = X509Certificate::from_der(&der).map_err(|err| {
            RustoraError::invalid_argument(format!("invalid root CA certificate DER: {err}"))
        })?;
        validate_root_ca_x509(&x509)?;

        let key_pair = parse_approved_key_pair(key_pem.expose_secret(), "root_ca_key")?;
        verify_key_matches_x509(&key_pair, &x509, "root_ca")?;

        let metadata = metadata_from_x509(&x509);
        Ok(Self {
            cert_pem,
            key_pem,
            metadata,
        })
    }

    /// Signs a new online Node Issuing Intermediate CA (`CA=true, pathLen=0, EKU=ClientAuth`)
    /// chained to this offline Root CA. Supports both initial bootstrap and zero-downtime
    /// intermediate rotation/recovery without changing the cluster trust anchor.
    pub fn issue_intermediate_ca(
        &self,
        policy: &CaHierarchyPolicy,
    ) -> Result<IntermediateCaBundle> {
        policy.validate()?;
        let root_key = parse_approved_key_pair(self.key_pem.expose_secret(), "root_ca_key")?;
        let root_issuer = Issuer::from_ca_cert_pem(&self.cert_pem, root_key).map_err(|err| {
            RustoraError::internal(format!("failed to construct root CA issuer: {err}"))
        })?;

        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            RustoraError::internal(format!("failed to generate intermediate CA keypair: {err}"))
        })?;

        let now_unix = Timestamp::now().as_second();
        if now_unix >= self.metadata.not_after_unix {
            return Err(RustoraError::failed_precondition(
                "cannot issue intermediate CA: root CA certificate has expired",
            ));
        }

        let max_remaining =
            u64::try_from(self.metadata.not_after_unix.saturating_sub(now_unix).max(1))
                .unwrap_or(1);
        let effective_ttl = policy.intermediate_ttl_secs.min(max_remaining);
        let (not_before, not_after) =
            compute_validity_window(now_unix, effective_ttl, policy.clock_skew_backdate_secs)?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.serial_number = Some(generate_cryptographic_serial_128bit()?);
        params.not_before = not_before;
        params.not_after = not_after;
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params
            .distinguished_name
            .push(DnType::OrganizationName, "RUSTORA");
        params
            .distinguished_name
            .push(DnType::CommonName, "RUSTORA Node Issuing CA");

        let cert = params.signed_by(&inter_key, &root_issuer).map_err(|err| {
            RustoraError::internal(format!("failed to sign intermediate CA: {err}"))
        })?;
        let cert_pem = cert.pem();
        let key_pem = Redacted::new(inter_key.serialize_pem());
        let metadata = parse_single_cert_metadata(&cert_pem, "intermediate_ca")?;

        Ok(IntermediateCaBundle {
            cert_pem,
            key_pem,
            metadata,
        })
    }

    /// Issues a control-plane TLS server certificate (`CA=false`, `ServerAuth` EKU only)
    /// directly from the Cluster Root CA, keeping `ServerAuth` strictly separated from the
    /// `ClientAuth`-only Node Issuing Intermediate CA.
    pub fn issue_server_tls_certificate(
        &self,
        common_name: &str,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
        ttl_secs: u64,
    ) -> Result<IssuedServerCertificate> {
        if common_name.trim().is_empty() || common_name.len() > 253 {
            return Err(RustoraError::invalid_argument(
                "server certificate common_name must be 1..=253 bytes",
            ));
        }
        if dns_names.is_empty() && ip_addrs.is_empty() {
            return Err(RustoraError::invalid_argument(
                "server certificate requires at least one DNS name or IP SAN",
            ));
        }
        if ttl_secs < MIN_NODE_LEAF_TTL_SECS {
            return Err(RustoraError::invalid_argument(
                "server certificate ttl_secs must be >= 2",
            ));
        }

        let root_key = parse_approved_key_pair(self.key_pem.expose_secret(), "root_ca_key")?;
        let root_issuer = Issuer::from_ca_cert_pem(&self.cert_pem, root_key).map_err(|err| {
            RustoraError::internal(format!("failed to construct root CA issuer: {err}"))
        })?;

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            RustoraError::internal(format!("failed to generate server keypair: {err}"))
        })?;

        let now_unix = Timestamp::now().as_second();
        if now_unix >= self.metadata.not_after_unix {
            return Err(RustoraError::failed_precondition(
                "cannot issue server TLS certificate: root CA certificate has expired",
            ));
        }
        let max_remaining =
            u64::try_from(self.metadata.not_after_unix.saturating_sub(now_unix).max(1))
                .unwrap_or(1);
        let max_backdate = u64::try_from(
            now_unix
                .saturating_sub(self.metadata.not_before_unix)
                .max(0),
        )
        .unwrap_or(0);
        let effective_ttl = ttl_secs.min(max_remaining);
        let effective_backdate = DEFAULT_CLOCK_SKEW_BACKDATE_SECS.min(max_backdate);
        let (not_before, not_after) =
            compute_validity_window(now_unix, effective_ttl, effective_backdate)?;

        let mut params = CertificateParams::new(dns_names.to_vec()).map_err(|err| {
            RustoraError::invalid_argument(format!("invalid server DNS SAN: {err}"))
        })?;
        for ip in ip_addrs {
            params.subject_alt_names.push(SanType::IpAddress(*ip));
        }
        params.is_ca = IsCa::ExplicitNoCa;
        params.serial_number = Some(generate_cryptographic_serial_128bit()?);
        params.not_before = not_before;
        params.not_after = not_after;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(DnType::OrganizationName, "RUSTORA");
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);

        let cert = params.signed_by(&srv_key, &root_issuer).map_err(|err| {
            RustoraError::internal(format!("failed to sign server certificate: {err}"))
        })?;
        let cert_pem = cert.pem();
        let meta = parse_single_cert_metadata(&cert_pem, "server_cert")?;

        Ok(IssuedServerCertificate {
            cert_pem,
            key_pem: Redacted::new(srv_key.serialize_pem()),
            ca_bundle_pem: self.cert_pem.clone(),
            serial_hex: meta.serial_hex,
            not_before_unix: meta.not_before_unix,
            not_after_unix: meta.not_after_unix,
        })
    }
}

/// Online control-plane Cluster CA backed strictly by a Node Issuing Intermediate CA
/// (`CA=true, pathLen=0, EKU=ClientAuth`). Never holds the Root CA private key.
pub struct LocalClusterCa {
    root_ca_cert_pem: String,
    intermediate_cert_pem: String,
    intermediate_issuer: Issuer<'static, KeyPair>,
    intermediate_metadata: CertificateMetadata,
    policy: CaPolicy,
}

impl fmt::Debug for LocalClusterCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalClusterCa")
            .field("intermediate_metadata", &self.intermediate_metadata)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl LocalClusterCa {
    /// Generates an ephemeral two-tier Root CA + Node Issuing Intermediate CA hierarchy for
    /// tests and local bootstrap. The returned [`LocalClusterCa`] retains ONLY the online
    /// Intermediate CA signing key and public Root CA certificate; the offline [`RootCaBundle`]
    /// is returned separately so callers can discard or archive its private key.
    pub fn generate_ephemeral_two_tier(policy: CaPolicy) -> Result<(Self, RootCaBundle)> {
        policy.validate()?;
        let hierarchy = CaHierarchyPolicy::default();
        let root = RootCaBundle::generate(&hierarchy)?;
        let intermediate = root.issue_intermediate_ca(&hierarchy)?;
        let ca = Self::from_pem_material(
            root.cert_pem.clone(),
            intermediate.cert_pem,
            &intermediate.key_pem,
            policy,
        )?;
        Ok((ca, root))
    }

    /// Loads an online Node Issuing Intermediate CA from host PEM files with strict
    /// filesystem safety checks:
    /// - Rejects symlinks and non-regular files.
    /// - Enforces a 64 KiB file size ceiling.
    /// - On Unix, **fails closed** if `intermediate_key_path` has any group/world mode bits
    ///   (`mode & 0o077 != 0`).
    /// - Cryptographically verifies the Intermediate CA chains to `root_ca_cert_path`, carries
    ///   `CA=true, pathLen=0`, is unexpired, and matches `intermediate_key_path`.
    pub fn from_pem_files(
        root_ca_cert_path: &Path,
        intermediate_cert_path: &Path,
        intermediate_key_path: &Path,
        policy: CaPolicy,
    ) -> Result<Self> {
        let root_ca_cert_pem = read_safe_pem_file(root_ca_cert_path, false, "root_ca_cert")?;
        let intermediate_cert_pem =
            read_safe_pem_file(intermediate_cert_path, false, "intermediate_ca_cert")?;
        let intermediate_key_pem = Redacted::new(read_safe_pem_file(
            intermediate_key_path,
            true,
            "intermediate_ca_key",
        )?);

        Self::from_pem_material(
            root_ca_cert_pem,
            intermediate_cert_pem,
            &intermediate_key_pem,
            policy,
        )
    }

    /// Constructs a validated online [`LocalClusterCa`] from PEM material in memory.
    pub fn from_pem_material(
        root_ca_cert_pem: String,
        intermediate_cert_pem: String,
        intermediate_key_pem: &Redacted<String>,
        policy: CaPolicy,
    ) -> Result<Self> {
        policy.validate()?;

        let (_, root_der) = parse_single_pem_block(&root_ca_cert_pem, "CERTIFICATE", "root_ca")?;
        let (_, root_x509) = X509Certificate::from_der(&root_der).map_err(|err| {
            RustoraError::invalid_argument(format!("invalid root CA certificate: {err}"))
        })?;
        validate_root_ca_x509(&root_x509)?;

        let (_, inter_der) =
            parse_single_pem_block(&intermediate_cert_pem, "CERTIFICATE", "intermediate_ca")?;
        let (_, inter_x509) = X509Certificate::from_der(&inter_der).map_err(|err| {
            RustoraError::invalid_argument(format!("invalid intermediate CA certificate: {err}"))
        })?;
        validate_intermediate_ca_x509(&inter_x509, &root_x509)?;

        let key_pair =
            parse_approved_key_pair(intermediate_key_pem.expose_secret(), "intermediate_ca_key")?;
        verify_key_matches_x509(&key_pair, &inter_x509, "intermediate_ca")?;

        let intermediate_metadata = metadata_from_x509(&inter_x509);
        let intermediate_issuer = Issuer::from_ca_cert_pem(&intermediate_cert_pem, key_pair)
            .map_err(|err| {
                RustoraError::invalid_argument(format!(
                    "failed to initialize intermediate CA issuer: {err}"
                ))
            })?;

        Ok(Self {
            root_ca_cert_pem,
            intermediate_cert_pem,
            intermediate_issuer,
            intermediate_metadata,
            policy,
        })
    }

    pub const fn policy(&self) -> CaPolicy {
        self.policy
    }
}

#[async_trait]
impl NodeCertificateAuthority for LocalClusterCa {
    fn trust_bundle_pem(&self) -> &str {
        &self.root_ca_cert_pem
    }

    fn issuing_ca_cert_pem(&self) -> &str {
        &self.intermediate_cert_pem
    }

    fn issuing_ca_metadata(&self) -> &CertificateMetadata {
        &self.intermediate_metadata
    }

    async fn issue_node_certificate(
        &self,
        request: &NodeCertIssueRequest,
    ) -> Result<IssuedNodeCertificate> {
        let identity = NodeIdentity::new(&request.node_name, request.node_uid)?;

        let requested_ttl = request
            .requested_ttl_secs
            .unwrap_or(self.policy.default_leaf_ttl_secs);
        if requested_ttl < self.policy.min_leaf_ttl_secs
            || requested_ttl > self.policy.max_leaf_ttl_secs
        {
            return Err(RustoraError::invalid_argument(
                "requested certificate TTL out of policy bounds",
            )
            .with_detail(
                "requested_ttl_secs",
                format!(
                    "must be between {} and {} seconds",
                    self.policy.min_leaf_ttl_secs, self.policy.max_leaf_ttl_secs
                ),
            ));
        }

        let now_unix = Timestamp::now().as_second();
        if now_unix >= self.intermediate_metadata.not_after_unix {
            return Err(RustoraError::failed_precondition(
                "node issuing intermediate CA certificate has expired; rotate intermediate CA",
            ));
        }

        let validated_csr = validate_node_csr(&request.csr_pem, &identity)?;

        // Never issue a leaf certificate whose validity extends before or beyond the issuing intermediate CA.
        let remaining_issuer_secs = u64::try_from(
            self.intermediate_metadata
                .not_after_unix
                .saturating_sub(now_unix)
                .max(1),
        )
        .unwrap_or(1);
        let effective_ttl = requested_ttl.min(remaining_issuer_secs);
        let max_backdate = u64::try_from(
            now_unix
                .saturating_sub(self.intermediate_metadata.not_before_unix)
                .max(0),
        )
        .unwrap_or(0);
        let effective_backdate = self.policy.clock_skew_backdate_secs.min(max_backdate);
        let (not_before, not_after) =
            compute_validity_window(now_unix, effective_ttl, effective_backdate)?;

        // Construct a brand-new authoritative server-side profile; untrusted CSR extensions
        // are NEVER copied into the issued certificate.
        let mut leaf_params = CertificateParams::default();
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        let serial = generate_cryptographic_serial_128bit()?;
        let serial_hex = encode_hex_lower(&serial.to_bytes());
        leaf_params.serial_number = Some(serial);
        leaf_params.not_before = not_before;
        leaf_params.not_after = not_after;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        leaf_params
            .distinguished_name
            .push(DnType::OrganizationName, NODE_ORGANIZATION);
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, identity.common_name());

        let ia5_uri = identity.spiffe_uri().try_into().map_err(|err| {
            RustoraError::internal(format!("failed to encode SPIFFE URI SAN: {err}"))
        })?;
        leaf_params.subject_alt_names = vec![SanType::URI(ia5_uri)];

        let expected_spki_sha256 = validated_csr.public_key_sha256_hex().to_owned();
        let signing_req = CertificateSigningRequestParams {
            params: leaf_params,
            public_key: validated_csr.signing_params.public_key,
        };
        let leaf_cert = signing_req
            .signed_by(&self.intermediate_issuer)
            .map_err(|err| {
                RustoraError::internal(format!("failed to sign worker node certificate: {err}"))
            })?;

        let leaf_cert_pem = leaf_cert.pem();

        // Fail-closed defense-in-depth self-verification before releasing any signed certificate.
        let verified = verify_issued_node_certificate(
            &leaf_cert_pem,
            Some(&self.intermediate_cert_pem),
            Some(&identity),
            Some(&expected_spki_sha256),
            now_unix,
        )?;
        if verified.serial_hex != serial_hex {
            return Err(RustoraError::internal(
                "signed worker certificate serial does not match generated CSPRNG serial",
            ));
        }

        let cert_chain_pem = format!(
            "{}\n{}",
            leaf_cert_pem.trim_end(),
            self.intermediate_cert_pem.trim_end()
        );

        Ok(IssuedNodeCertificate {
            leaf_cert_pem,
            cert_chain_pem,
            ca_bundle_pem: self.root_ca_cert_pem.clone(),
            serial_hex,
            node_name: identity.node_name().to_owned(),
            node_uid: identity.node_uid(),
            not_before_unix: not_before.unix_timestamp(),
            not_after_unix: not_after.unix_timestamp(),
        })
    }
}

/// Generates a fresh ECDSA P-256 private key and PKCS#10 CSR bound to `system:node:<node_name>`.
///
/// The private key is returned wrapped in [`Redacted`] and stays strictly local to the worker.
pub fn generate_node_keypair_and_csr(node_name: &str) -> Result<(Redacted<String>, String)> {
    validate_rfc1123_node_name(node_name)?;
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
        RustoraError::internal(format!("failed to generate worker P-256 keypair: {err}"))
    })?;

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::OrganizationName, "system:nodes");
    params
        .distinguished_name
        .push(DnType::CommonName, format!("{NODE_CN_PREFIX}{node_name}"));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

    let csr = params.serialize_request(&key_pair).map_err(|err| {
        RustoraError::internal(format!("failed to serialize worker PKCS#10 CSR: {err}"))
    })?;
    let csr_pem = csr
        .pem()
        .map_err(|err| RustoraError::internal(format!("failed to encode worker CSR PEM: {err}")))?;

    Ok((Redacted::new(key_pair.serialize_pem()), csr_pem))
}

/// Encodes raw X.509 serial bytes as canonical colon-free lowercase hexadecimal.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn validate_root_ca_x509(x509: &X509Certificate<'_>) -> Result<()> {
    let now_unix = Timestamp::now().as_second();
    if now_unix < x509.validity().not_before.timestamp()
        || now_unix >= x509.validity().not_after.timestamp()
    {
        return Err(RustoraError::failed_precondition(
            "root CA certificate is expired or not yet valid",
        ));
    }

    let bc = x509
        .basic_constraints()
        .map_err(|err| {
            RustoraError::invalid_argument(format!("invalid root CA constraints: {err}"))
        })?
        .ok_or_else(|| {
            RustoraError::invalid_argument("root CA certificate missing BasicConstraints extension")
        })?;
    if !bc.value.ca {
        return Err(RustoraError::invalid_argument(
            "root CA certificate must have BasicConstraints CA=true",
        ));
    }
    if let Some(path_len) = bc.value.path_len_constraint
        && path_len < 1
    {
        return Err(RustoraError::invalid_argument(
            "root CA certificate must allow signing an intermediate CA (pathLen >= 1)",
        ));
    }
    let ku = x509
        .key_usage()
        .map_err(|err| RustoraError::invalid_argument(format!("invalid root CA key usage: {err}")))?
        .ok_or_else(|| {
            RustoraError::invalid_argument("root CA certificate missing KeyUsage extension")
        })?;
    if !ku.value.key_cert_sign() {
        return Err(RustoraError::invalid_argument(
            "root CA certificate must include KeyCertSign key usage",
        ));
    }
    x509.verify_signature(Some(x509.public_key()))
        .map_err(|_| {
            RustoraError::invalid_argument("root CA certificate self-signature verification failed")
        })?;
    Ok(())
}

fn validate_intermediate_ca_x509(
    inter: &X509Certificate<'_>,
    root: &X509Certificate<'_>,
) -> Result<()> {
    let now_unix = Timestamp::now().as_second();
    if now_unix < inter.validity().not_before.timestamp()
        || now_unix >= inter.validity().not_after.timestamp()
    {
        return Err(RustoraError::failed_precondition(
            "node issuing intermediate CA certificate is expired or not yet valid",
        ));
    }

    // Must be a CA strictly constrained to pathLen=0 so an offline Root CA can NEVER be
    // accidentally mounted as an online control-plane signer and the intermediate cannot
    // delegate sub-CAs.
    let bc = inter
        .basic_constraints()
        .map_err(|err| {
            RustoraError::invalid_argument(format!("invalid intermediate CA constraints: {err}"))
        })?
        .ok_or_else(|| {
            RustoraError::invalid_argument(
                "intermediate CA certificate missing BasicConstraints extension",
            )
        })?;
    if !bc.value.ca || bc.value.path_len_constraint != Some(0) {
        return Err(RustoraError::invalid_argument(
            "online node issuing intermediate CA must carry BasicConstraints CA=true, pathLen=0",
        ));
    }
    let ku = inter
        .key_usage()
        .map_err(|err| {
            RustoraError::invalid_argument(format!("invalid intermediate CA key usage: {err}"))
        })?
        .ok_or_else(|| {
            RustoraError::invalid_argument("intermediate CA certificate missing KeyUsage extension")
        })?;
    if !ku.value.key_cert_sign() {
        return Err(RustoraError::invalid_argument(
            "intermediate CA certificate must include KeyCertSign key usage",
        ));
    }
    if let Some(eku) = inter.extended_key_usage().map_err(|err| {
        RustoraError::invalid_argument(format!("invalid intermediate CA EKU: {err}"))
    })? && (eku.value.server_auth || eku.value.any)
    {
        return Err(RustoraError::invalid_argument(
            "node issuing intermediate CA must not carry ServerAuth or Any EKU",
        ));
    }

    // Cryptographically verify intermediate CA was signed by the configured Root CA.
    inter.verify_signature(Some(root.public_key())).map_err(|_| {
        RustoraError::invalid_argument(
            "intermediate CA certificate is not cryptographically signed by the configured Root CA",
        )
    })?;

    Ok(())
}

fn parse_approved_key_pair(key_pem: &str, label: &str) -> Result<KeyPair> {
    let key_pair = KeyPair::from_pem(key_pem).map_err(|err| {
        RustoraError::invalid_argument(format!("failed to parse {label} private key PEM: {err}"))
    })?;
    if key_pair.algorithm() != &PKCS_ECDSA_P256_SHA256 && key_pair.algorithm() != &PKCS_ED25519 {
        return Err(RustoraError::invalid_argument(format!(
            "{label} uses unsupported key algorithm (ECDSA P-256 or Ed25519 required)"
        )));
    }
    Ok(key_pair)
}

fn verify_key_matches_x509(
    key_pair: &KeyPair,
    x509: &X509Certificate<'_>,
    label: &str,
) -> Result<()> {
    let cert_pub_raw = x509.public_key().subject_public_key.data.as_ref();
    if key_pair.public_key_raw() != cert_pub_raw {
        return Err(RustoraError::invalid_argument(format!(
            "{label} private key does not match certificate public key"
        )));
    }
    Ok(())
}

fn parse_single_pem_block(
    pem_str: &str,
    expected_label: &str,
    field: &str,
) -> Result<(String, Vec<u8>)> {
    let contents = parse_strict_single_pem_block(pem_str, expected_label, field)?;
    Ok((expected_label.to_owned(), contents))
}

fn parse_single_cert_metadata(cert_pem: &str, label: &str) -> Result<CertificateMetadata> {
    let (_, der) = parse_single_pem_block(cert_pem, "CERTIFICATE", label)?;
    let (_, x509) = X509Certificate::from_der(&der).map_err(|err| {
        RustoraError::invalid_argument(format!("invalid {label} X.509 DER: {err}"))
    })?;
    Ok(metadata_from_x509(&x509))
}

fn metadata_from_x509(x509: &X509Certificate<'_>) -> CertificateMetadata {
    CertificateMetadata {
        subject: x509.subject().to_string(),
        issuer: x509.issuer().to_string(),
        serial_hex: encode_hex_lower(x509.raw_serial()),
        not_before_unix: x509.validity().not_before.timestamp(),
        not_after_unix: x509.validity().not_after.timestamp(),
    }
}

fn compute_validity_window(
    now_unix: i64,
    ttl_secs: u64,
    backdate_secs: u64,
) -> Result<(OffsetDateTime, OffsetDateTime)> {
    let ttl_i64 = i64::try_from(ttl_secs)
        .map_err(|_| RustoraError::invalid_argument("certificate TTL overflows i64"))?;
    let backdate_i64 = i64::try_from(backdate_secs)
        .map_err(|_| RustoraError::invalid_argument("backdate_secs overflows i64"))?;

    let not_before_unix = now_unix.saturating_sub(backdate_i64);
    let not_after_unix = now_unix.saturating_add(ttl_i64);
    if not_after_unix <= not_before_unix {
        return Err(RustoraError::invalid_argument(
            "computed certificate validity window is empty",
        ));
    }

    let not_before = OffsetDateTime::from_unix_timestamp(not_before_unix)
        .map_err(|err| RustoraError::internal(format!("invalid not_before timestamp: {err}")))?;
    let not_after = OffsetDateTime::from_unix_timestamp(not_after_unix)
        .map_err(|err| RustoraError::internal(format!("invalid not_after timestamp: {err}")))?;
    Ok((not_before, not_after))
}

fn read_safe_pem_file(path: &Path, require_private_mode: bool, label: &str) -> Result<String> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        RustoraError::invalid_argument(format!(
            "failed to inspect {label} file '{}': {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RustoraError::failed_precondition(format!(
            "{label} path '{}' must be a regular file (symlinks rejected)",
            path.display()
        )));
    }
    if meta.len() == 0 || meta.len() > MAX_CA_PEM_BYTES {
        return Err(RustoraError::invalid_argument(format!(
            "{label} file '{}' size must be 1..={MAX_CA_PEM_BYTES} bytes",
            path.display()
        )));
    }

    #[cfg(unix)]
    if require_private_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(RustoraError::failed_precondition(format!(
                "{label} private key '{}' has overly permissive Unix mode {mode:04o}; mode 0600 or stricter is required",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private_mode;

    fs::read_to_string(path).map_err(|err| {
        RustoraError::internal(format!(
            "failed to read {label} file '{}': {err}",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use x509_parser::extensions::GeneralName;

    use super::*;
    use crate::tls::{build_client_tls_config, build_server_tls_config};
    use rustora_core::TlsConfig;

    #[tokio::test]
    async fn issues_two_tier_worker_certificate_with_exact_profile_and_chain() -> Result<()> {
        let (ca, root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let node_uid = Uuid::new_v4();
        let (node_key_pem, csr_pem) = generate_node_keypair_and_csr("worker-01")?;

        // Verify Redacted secret never leaks via Debug/Display.
        assert_eq!(format!("{node_key_pem:?}"), "[REDACTED]");
        assert_eq!(format!("{node_key_pem}"), "[REDACTED]");
        assert!(!format!("{ca:?}").contains("PRIVATE KEY"));
        assert!(!format!("{root:?}").contains("PRIVATE KEY"));

        let issued = ca
            .issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem,
                requested_ttl_secs: Some(3600),
            })
            .await?;

        assert_eq!(issued.node_name, "worker-01");
        assert_eq!(issued.node_uid, node_uid);
        assert_eq!(issued.serial_hex.len(), 32);

        // Parse leaf, intermediate, and root certificates and verify full cryptographic chain.
        let (_, leaf_der) = parse_single_pem_block(&issued.leaf_cert_pem, "CERTIFICATE", "leaf")?;
        let (_, leaf_x509) = X509Certificate::from_der(&leaf_der)
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        let (_, inter_der) =
            parse_single_pem_block(ca.issuing_ca_cert_pem(), "CERTIFICATE", "inter")?;
        let (_, inter_x509) = X509Certificate::from_der(&inter_der)
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        let (_, root_der) = parse_single_pem_block(ca.trust_bundle_pem(), "CERTIFICATE", "root")?;
        let (_, root_x509) = X509Certificate::from_der(&root_der)
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        // Cryptographic signature chain: leaf -> intermediate -> root.
        leaf_x509
            .verify_signature(Some(inter_x509.public_key()))
            .map_err(|e| RustoraError::internal(format!("leaf sig invalid: {e}")))?;
        inter_x509
            .verify_signature(Some(root_x509.public_key()))
            .map_err(|e| RustoraError::internal(format!("intermediate sig invalid: {e}")))?;

        // Serial hex matches parsed x509 raw_serial byte-for-byte.
        assert_eq!(encode_hex_lower(leaf_x509.raw_serial()), issued.serial_hex);

        // Leaf BasicConstraints must be CA=false.
        let leaf_bc = leaf_x509
            .basic_constraints()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(leaf_bc.is_none_or(|ext| !ext.value.ca));

        // Leaf EKU must be ClientAuth ONLY.
        let leaf_eku = leaf_x509
            .extended_key_usage()
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .ok_or_else(|| RustoraError::internal("missing EKU"))?;
        assert!(leaf_eku.value.client_auth);
        assert!(!leaf_eku.value.server_auth);
        assert!(!leaf_eku.value.any);

        // Subject CN & SPIFFE URI SAN match authoritative node identity.
        let cn = leaf_x509
            .subject()
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok());
        assert_eq!(cn, Some("system:node:worker-01"));

        let san = leaf_x509
            .subject_alternative_name()
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .ok_or_else(|| RustoraError::internal("missing SAN"))?;
        let expected_uri = format!("spiffe://rustora.local/node/{node_uid}");
        assert!(
            san.value
                .general_names
                .iter()
                .any(|gn| matches!(gn, GeneralName::URI(uri) if *uri == expected_uri.as_str()))
        );

        // Verify Root pathLen=1 and Intermediate pathLen=0.
        let root_bc = root_x509
            .basic_constraints()
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .ok_or_else(|| RustoraError::internal("missing root bc"))?;
        assert!(root_bc.value.ca);
        assert_eq!(root_bc.value.path_len_constraint, Some(1));

        let inter_bc = inter_x509
            .basic_constraints()
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .ok_or_else(|| RustoraError::internal("missing inter bc"))?;
        assert!(inter_bc.value.ca);
        assert_eq!(inter_bc.value.path_len_constraint, Some(0));

        // Issuing a second cert yields a distinct 128-bit serial.
        let (_, csr2) = generate_node_keypair_and_csr("worker-01")?;
        let issued2 = ca
            .issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: csr2,
                requested_ttl_secs: Some(3600),
            })
            .await?;
        assert_ne!(issued.serial_hex, issued2.serial_hex);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_tampered_forged_cn_ca_extension_and_server_auth_csrs() -> Result<()> {
        let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let node_uid = Uuid::new_v4();

        // 1. Forged CN (worker-02 CSR submitted for worker-01) -> rejected.
        let (_, wrong_cn_csr) = generate_node_keypair_and_csr("worker-02")?;
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: wrong_cn_csr,
                requested_ttl_secs: None,
            })
            .await
            .is_err()
        );

        // 2. CSR requesting CA=true BasicConstraints -> rejected.
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let mut ca_csr_params = CertificateParams::default();
        ca_csr_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        ca_csr_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca_csr_pem = ca_csr_params
            .serialize_request(&key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: ca_csr_pem,
                requested_ttl_secs: None,
            })
            .await
            .is_err()
        );

        // 3. CSR requesting ServerAuth EKU -> rejected.
        let mut srv_csr_params = CertificateParams::default();
        srv_csr_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        srv_csr_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_csr_pem = srv_csr_params
            .serialize_request(&key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: srv_csr_pem,
                requested_ttl_secs: None,
            })
            .await
            .is_err()
        );

        // 4. Cryptographically tampered CSR signature -> rejected.
        let (_, valid_csr) = generate_node_keypair_and_csr("worker-01")?;
        let mut tampered = valid_csr.clone();
        if let Some(pos) = tampered.find("-----END CERTIFICATE REQUEST-----") {
            let idx = pos.saturating_sub(6);
            let replacement = if tampered.as_bytes().get(idx) == Some(&b'A') {
                "B"
            } else {
                "A"
            };
            tampered.replace_range(idx..=idx, replacement);
        }
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: tampered,
                requested_ttl_secs: None,
            })
            .await
            .is_err()
        );

        // 5. Nil node_uid and out-of-policy TTL -> rejected.
        let (_, good_csr) = generate_node_keypair_and_csr("worker-01")?;
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid: Uuid::nil(),
                csr_pem: good_csr.clone(),
                requested_ttl_secs: None,
            })
            .await
            .is_err()
        );
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: good_csr,
                requested_ttl_secs: Some(MAX_NODE_LEAF_TTL_SECS + 1),
            })
            .await
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_missing_cn_spoofed_san_and_redacts_ca_private_keys_in_debug() -> Result<()> {
        let (ca, root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let inter = root.issue_intermediate_ca(&CaHierarchyPolicy::default())?;
        let server = root.issue_server_tls_certificate(
            "rustora-control-plane",
            &["localhost".to_owned()],
            &[],
            3600,
        )?;

        // Verify Debug formatting NEVER exposes private key PEM headers or material.
        for rendered in [
            format!("{root:?}"),
            format!("{inter:?}"),
            format!("{server:?}"),
            format!("{ca:?}"),
        ] {
            assert!(!rendered.contains("BEGIN PRIVATE KEY"));
            assert!(!rendered.contains("BEGIN EC PRIVATE KEY"));
        }

        let node_uid = Uuid::new_v4();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        // Missing CN CSR -> rejected.
        let no_cn_csr_pem = CertificateParams::default()
            .serialize_request(&key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: no_cn_csr_pem,
                requested_ttl_secs: None,
            })
            .await
            .is_err()
        );

        // Caller-supplied SPIFFE SAN spoofing CSR -> rejected.
        let mut san_csr_params = CertificateParams::default();
        san_csr_params
            .distinguished_name
            .push(DnType::CommonName, "system:node:worker-01");
        let spoofed_uri = format!("{NODE_SPIFFE_URI_PREFIX}{}", Uuid::new_v4())
            .try_into()
            .map_err(|e: rcgen::Error| RustoraError::internal(e.to_string()))?;
        san_csr_params.subject_alt_names = vec![SanType::URI(spoofed_uri)];
        let san_csr_pem = san_csr_params
            .serialize_request(&key)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .pem()
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(
            ca.issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-01".to_owned(),
                node_uid,
                csr_pem: san_csr_pem,
                requested_ttl_secs: None,
            })
            .await
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_root_ca_mounted_as_online_intermediate_and_supports_intermediate_rotation()
    -> Result<()> {
        let hierarchy = CaHierarchyPolicy::default();
        let root = RootCaBundle::generate(&hierarchy)?;
        let other_root = RootCaBundle::generate(&hierarchy)?;
        let inter_v1 = root.issue_intermediate_ca(&hierarchy)?;
        let inter_v2 = root.issue_intermediate_ca(&hierarchy)?;

        // 1. Mounting the Root CA (pathLen=1) directly as an online Intermediate CA MUST FAIL!
        assert!(
            LocalClusterCa::from_pem_material(
                root.cert_pem.clone(),
                root.cert_pem.clone(),
                &root.key_pem,
                CaPolicy::default(),
            )
            .is_err()
        );

        // 2. Intermediate signed by a different Root CA MUST FAIL!
        assert!(
            LocalClusterCa::from_pem_material(
                other_root.cert_pem,
                inter_v1.cert_pem.clone(),
                &inter_v1.key_pem,
                CaPolicy::default(),
            )
            .is_err()
        );

        // 3. Mismatched intermediate key/cert pair MUST FAIL!
        assert!(
            LocalClusterCa::from_pem_material(
                root.cert_pem.clone(),
                inter_v1.cert_pem.clone(),
                &inter_v2.key_pem,
                CaPolicy::default(),
            )
            .is_err()
        );

        // 4. Valid rotation to inter_v2 under the SAME offline Root CA succeeds!
        let ca_v1 = LocalClusterCa::from_pem_material(
            root.cert_pem.clone(),
            inter_v1.cert_pem,
            &inter_v1.key_pem,
            CaPolicy::default(),
        )?;
        let ca_v2 = LocalClusterCa::from_pem_material(
            root.cert_pem,
            inter_v2.cert_pem,
            &inter_v2.key_pem,
            CaPolicy::default(),
        )?;
        assert_ne!(
            ca_v1.issuing_ca_metadata().serial_hex,
            ca_v2.issuing_ca_metadata().serial_hex
        );
        Ok(())
    }

    #[tokio::test]
    async fn two_tier_issued_node_cert_completes_real_mtls_handshake_and_rejects_foreign_ca()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let (ca, root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;

        // Issue control-plane ServerAuth TLS cert from Root CA.
        let srv_cert = root.issue_server_tls_certificate(
            "rustora-control-plane",
            &["localhost".to_owned()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            3600,
        )?;

        // Issue worker ClientAuth cert from Online Node Issuing Intermediate CA.
        let node_uid = Uuid::new_v4();
        let (node_key_pem, csr_pem) = generate_node_keypair_and_csr("worker-mtls-01")?;
        let node_cert = ca
            .issue_node_certificate(&NodeCertIssueRequest {
                node_name: "worker-mtls-01".to_owned(),
                node_uid,
                csr_pem,
                requested_ttl_secs: Some(3600),
            })
            .await?;

        let ca_path = dir.path().join("root-ca.crt");
        let srv_cert_path = dir.path().join("server.crt");
        let srv_key_path = dir.path().join("server.key");
        let node_chain_path = dir.path().join("node-chain.crt");
        let node_key_path = dir.path().join("node.key");

        fs::write(&ca_path, &node_cert.ca_bundle_pem)?;
        fs::write(&srv_cert_path, &srv_cert.cert_pem)?;
        fs::write(&srv_key_path, srv_cert.key_pem.expose_secret())?;
        fs::write(&node_chain_path, &node_cert.cert_chain_pem)?;
        fs::write(&node_key_path, node_key_pem.expose_secret())?;

        // Server verifies clients against Cluster Root CA only; client presents leaf + intermediate chain!
        let server_cfg = build_server_tls_config(&TlsConfig {
            enabled: true,
            cert_path: Some(srv_cert_path),
            key_path: Some(srv_key_path),
            client_ca_path: Some(ca_path.clone()),
            client_cert_mode: None,
        })?;
        let client_cfg =
            build_client_tls_config(&ca_path, Some(&node_chain_path), Some(&node_key_path))?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(server_cfg.clone());

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let mut tls_stream = acceptor.accept(stream).await?;
            let mut buf = [0u8; 4];
            tls_stream.read_exact(&mut buf).await?;
            tls_stream.write_all(b"mtls").await?;
            tls_stream.shutdown().await?;
            Ok::<[u8; 4], std::io::Error>(buf)
        });

        let connector = TlsConnector::from(client_cfg);
        let tcp = TcpStream::connect(addr).await?;
        let mut tls_client = connector
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?;
        tls_client.write_all(b"node").await?;
        let mut reply = [0u8; 4];
        tls_client.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"mtls");
        assert_eq!(&server_task.await??, b"node");

        // Foreign CA worker cert MUST be rejected at the TLS handshake!
        let (foreign_ca, _foreign_root) =
            LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let (foreign_key, foreign_csr) = generate_node_keypair_and_csr("rogue-worker")?;
        let foreign_cert = foreign_ca
            .issue_node_certificate(&NodeCertIssueRequest {
                node_name: "rogue-worker".to_owned(),
                node_uid: Uuid::new_v4(),
                csr_pem: foreign_csr,
                requested_ttl_secs: Some(3600),
            })
            .await?;

        let foreign_chain_path = dir.path().join("foreign-chain.crt");
        let foreign_key_path = dir.path().join("foreign.key");
        fs::write(&foreign_chain_path, &foreign_cert.cert_chain_pem)?;
        fs::write(&foreign_key_path, foreign_key.expose_secret())?;

        let foreign_client_cfg =
            build_client_tls_config(&ca_path, Some(&foreign_chain_path), Some(&foreign_key_path))?;

        let listener2 = TcpListener::bind("127.0.0.1:0").await?;
        let addr2 = listener2.local_addr()?;
        let acceptor2 = TlsAcceptor::from(server_cfg);
        let server_reject_task = tokio::spawn(async move {
            let (stream, _) = listener2.accept().await?;
            Ok::<bool, std::io::Error>(acceptor2.accept(stream).await.is_err())
        });

        let connector2 = TlsConnector::from(foreign_client_cfg);
        let tcp2 = TcpStream::connect(addr2).await?;
        let client_handshake = connector2
            .connect(ServerName::try_from("localhost")?, tcp2)
            .await;
        let server_rejected = server_reject_task.await??;
        assert!(server_rejected);
        if let Ok(mut s) = client_handshake {
            let mut probe = [0u8; 1];
            assert!(s.read(&mut probe).await.is_err() || s.read(&mut probe).await? == 0);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn from_pem_files_rejects_world_readable_intermediate_key_and_symlinks() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let hierarchy = CaHierarchyPolicy::default();
        let root = RootCaBundle::generate(&hierarchy)?;
        let inter = root.issue_intermediate_ca(&hierarchy)?;

        let root_path = dir.path().join("root.crt");
        let inter_cert_path = dir.path().join("inter.crt");
        let inter_key_path = dir.path().join("inter.key");

        fs::write(&root_path, &root.cert_pem).map_err(|e| RustoraError::internal(e.to_string()))?;
        fs::write(&inter_cert_path, &inter.cert_pem)
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        fs::write(&inter_key_path, inter.key_pem.expose_secret())
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        // Overly broad 0644 private key MUST be rejected.
        fs::set_permissions(&inter_key_path, fs::Permissions::from_mode(0o644))
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(
            LocalClusterCa::from_pem_files(
                &root_path,
                &inter_cert_path,
                &inter_key_path,
                CaPolicy::default(),
            )
            .is_err()
        );

        // Tightened 0600 private key succeeds.
        fs::set_permissions(&inter_key_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        let loaded = LocalClusterCa::from_pem_files(
            &root_path,
            &inter_cert_path,
            &inter_key_path,
            CaPolicy::default(),
        )?;
        assert_eq!(
            loaded.issuing_ca_metadata().serial_hex,
            inter.metadata.serial_hex
        );

        // Symlinked key path MUST be rejected.
        let key_link = dir.path().join("inter-link.key");
        symlink(&inter_key_path, &key_link).map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(
            LocalClusterCa::from_pem_files(
                &root_path,
                &inter_cert_path,
                &key_link,
                CaPolicy::default(),
            )
            .is_err()
        );
        Ok(())
    }
}
