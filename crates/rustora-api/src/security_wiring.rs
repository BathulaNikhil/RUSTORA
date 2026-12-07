//! Gate 2C.5 WP7 — control-plane worker mTLS + enrollment security composition.
//!
//! Builds a single shared [`EnrollmentService`] (directory + enrollment) and
//! [`ClientCertAuthenticator`] backed by [`EtcdRevocationCache`] (Gate 2C.6.5)
//! with authoritative point-get fallback. Used by the control-plane binary so
//! production wiring matches integration harnesses.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_core::Result;
use rustora_core::RustoraError;
use rustora_observability::PlatformMetrics;
use rustora_security::{
    AuditSink, AuditedNodeCa, BootstrapTokenPolicy, CaPolicy, ClientCertAuthenticator,
    LocalClusterCa, NodeCertificateAuthority, RevocationLookup, WorkerCertificateDirectory,
};
use rustora_state::{Keyspace, StateStore};

use crate::enrollment_store::EnrollmentService;
use crate::rest::ApiState;
use crate::revocation_cache::{EtcdRevocationCache, RevocationCacheConfig};

/// Worker mTLS + enrollment security stack composed for control-plane startup.
#[derive(Clone, Debug)]
pub struct WorkerMtlsSecurityStack {
    pub enrollment_service: EnrollmentService,
    pub client_cert_authenticator: Arc<ClientCertAuthenticator>,
    pub revocation_cache: Arc<EtcdRevocationCache>,
}

/// Loads [`LocalClusterCa`] from the approved Gate 2C PEM file layout and builds the
/// shared enrollment + worker authenticator stack.
///
/// Fail-closed: invalid PEM layout, filesystem policy violations, or empty issuing CA
/// DER abort construction (no silent anonymous worker auth).
#[allow(clippy::too_many_arguments)]
pub fn build_worker_mtls_security_from_ca_files(
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    audit_sink: Arc<dyn AuditSink>,
    metrics: PlatformMetrics,
    root_ca_cert_path: &Path,
    issuing_ca_cert_path: &Path,
    issuing_ca_key_path: &Path,
    bootstrap_policy: BootstrapTokenPolicy,
) -> Result<WorkerMtlsSecurityStack> {
    let ca = LocalClusterCa::from_pem_files(
        root_ca_cert_path,
        issuing_ca_cert_path,
        issuing_ca_key_path,
        CaPolicy::default(),
    )?;
    let issuing_ca_der = pem_certificate_to_der(ca.issuing_ca_cert_pem())?;
    let audited = Arc::new(AuditedNodeCa::new(
        Arc::new(ca) as Arc<dyn NodeCertificateAuthority>,
        Arc::clone(&audit_sink),
    ));
    build_worker_mtls_security(
        store,
        keyspace,
        audit_sink,
        metrics,
        audited,
        issuing_ca_der,
        bootstrap_policy,
        RevocationCacheConfig::default(),
    )
}

/// Constructs the shared enrollment service, revocation cache, and client-cert authenticator.
///
/// `EnrollmentService` remains the sole etcd-backed directory/enrollment adapter.
/// `EtcdRevocationCache` implements [`RevocationLookup`] with point-get fallback.
#[allow(clippy::too_many_arguments)]
pub fn build_worker_mtls_security(
    store: Arc<dyn StateStore>,
    keyspace: Keyspace,
    audit_sink: Arc<dyn AuditSink>,
    metrics: PlatformMetrics,
    ca: Arc<AuditedNodeCa>,
    issuing_ca_der: Vec<u8>,
    bootstrap_policy: BootstrapTokenPolicy,
    cache_config: RevocationCacheConfig,
) -> Result<WorkerMtlsSecurityStack> {
    let enrollment_service = EnrollmentService::new(
        Arc::clone(&store),
        keyspace.clone(),
        ca,
        Arc::clone(&audit_sink),
        bootstrap_policy,
    )?;
    let revocation_cache = EtcdRevocationCache::new(store, keyspace, cache_config, metrics)?;
    let client_cert_authenticator = Arc::new(ClientCertAuthenticator::new(
        issuing_ca_der,
        Arc::new(enrollment_service.clone()) as Arc<dyn WorkerCertificateDirectory>,
        Arc::clone(&revocation_cache) as Arc<dyn RevocationLookup>,
        audit_sink,
    )?);
    Ok(WorkerMtlsSecurityStack {
        enrollment_service,
        client_cert_authenticator,
        revocation_cache,
    })
}

/// Attaches the worker mTLS security stack onto [`ApiState`].
#[must_use]
pub fn apply_worker_mtls_security(state: ApiState, stack: WorkerMtlsSecurityStack) -> ApiState {
    state
        .with_enrollment_service(stack.enrollment_service)
        .with_client_cert_authenticator(stack.client_cert_authenticator)
}

/// Parses a single PEM certificate into DER for [`ClientCertAuthenticator`].
pub fn pem_certificate_to_der(pem: &str) -> Result<Vec<u8>> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(|d| d.as_ref().to_vec())
        .map_err(|e| RustoraError::invalid_argument(format!("invalid issuing CA PEM: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_certificate_to_der_accepts_ephemeral_issuing_ca() -> Result<()> {
        let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let der = pem_certificate_to_der(ca.issuing_ca_cert_pem())?;
        assert_ne!(der.len(), 0);
        Ok(())
    }

    #[test]
    fn empty_or_invalid_pem_fails_closed() {
        assert!(pem_certificate_to_der("").is_err());
        assert!(pem_certificate_to_der("not-a-pem").is_err());
    }
}
