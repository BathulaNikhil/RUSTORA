//! Real `rustls` TLS/mTLS builders and certificate lifecycle inspection (`ADR-020`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustora_core::{Result, RustoraError, TlsConfig};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::FromDer;

static CRYPTO_PROVIDER_INIT: OnceLock<()> = OnceLock::new();

/// Ensures the pure-Rust `ring` crypto provider is installed globally for `rustls`.
#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    CRYPTO_PROVIDER_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn load_certs_from_pem(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|err| {
        RustoraError::invalid_argument(format!(
            "failed to open TLS certificate file '{}': {err}",
            path.display()
        ))
    })?;
    let certs: Vec<CertificateDer<'static>> = iter
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| {
            RustoraError::invalid_argument(format!(
                "failed to parse PEM certificates from '{}': {err}",
                path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(RustoraError::invalid_argument(format!(
            "no PEM certificates found in '{}'",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_private_key_from_pem(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).map_err(|err| {
        RustoraError::invalid_argument(format!(
            "failed to load PEM private key from '{}': {err}",
            path.display()
        ))
    })
}

/// Builds a real `rustls::ServerConfig` supporting TLS 1.2/1.3 and optional mTLS client authentication.
///
/// When `tls.client_ca_path` is provided, every connecting peer MUST present a valid X.509 client
/// certificate chaining to that CA (`WebPkiClientVerifier`).
pub fn build_server_tls_config(tls: &TlsConfig) -> Result<Arc<ServerConfig>> {
    ensure_crypto_provider();
    tls.validate("tls")?;
    if !tls.enabled {
        return Err(RustoraError::failed_precondition(
            "cannot build server TLS config when tls.enabled is false",
        ));
    }

    let cert_path = tls
        .cert_path
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("tls.cert_path is required"))?;
    let key_path = tls
        .key_path
        .as_deref()
        .ok_or_else(|| RustoraError::invalid_argument("tls.key_path is required"))?;

    let certs = load_certs_from_pem(cert_path)?;
    let key = load_private_key_from_pem(key_path)?;

    let builder = ServerConfig::builder();
    let config = if let Some(ref ca_path) = tls.client_ca_path {
        let ca_certs = load_certs_from_pem(ca_path)?;
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|err| {
                RustoraError::invalid_argument(format!("invalid client CA certificate: {err}"))
            })?;
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|err| {
                RustoraError::internal(format!("failed to build mTLS client verifier: {err}"))
            })?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
    } else {
        builder.with_no_client_auth().with_single_cert(certs, key)
    }
    .map_err(|err| {
        RustoraError::invalid_argument(format!("failed to construct rustls ServerConfig: {err}"))
    })?;

    Ok(Arc::new(config))
}

/// Builds a real `rustls::ClientConfig` for outbound TLS or mTLS connections.
pub fn build_client_tls_config(
    ca_cert_path: &Path,
    client_cert_path: Option<&Path>,
    client_key_path: Option<&Path>,
) -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();

    let ca_certs = load_certs_from_pem(ca_cert_path)?;
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store.add(cert).map_err(|err| {
            RustoraError::invalid_argument(format!("invalid CA certificate: {err}"))
        })?;
    }

    let builder = ClientConfig::builder().with_root_certificates(root_store);
    let config = match (client_cert_path, client_key_path) {
        (Some(cert_p), Some(key_p)) => {
            let certs = load_certs_from_pem(cert_p)?;
            let key = load_private_key_from_pem(key_p)?;
            builder.with_client_auth_cert(certs, key).map_err(|err| {
                RustoraError::invalid_argument(format!(
                    "failed to configure client mTLS credentials: {err}"
                ))
            })?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(RustoraError::invalid_argument(
                "client_cert_path and client_key_path must either both be set or both be omitted",
            ));
        }
    };

    Ok(Arc::new(config))
}

/// Parsed X.509 leaf certificate metadata for lifecycle monitoring and automated rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateMetadata {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

impl CertificateMetadata {
    pub const fn is_expired_at(&self, now_unix: i64) -> bool {
        now_unix < self.not_before_unix || now_unix >= self.not_after_unix
    }

    pub const fn needs_rotation(&self, now_unix: i64, renew_before_secs: i64) -> bool {
        now_unix.saturating_add(renew_before_secs) >= self.not_after_unix
    }
}

/// Parses and returns X.509 lifecycle metadata from the first certificate in a PEM file.
pub fn inspect_pem_leaf_certificate(cert_path: &Path) -> Result<CertificateMetadata> {
    let certs = load_certs_from_pem(cert_path)?;
    let leaf = certs
        .first()
        .ok_or_else(|| RustoraError::invalid_argument("certificate chain is empty"))?;

    let (_, parsed) =
        x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()).map_err(|err| {
            RustoraError::invalid_argument(format!("invalid X.509 certificate: {err}"))
        })?;

    Ok(CertificateMetadata {
        subject: parsed.subject().to_string(),
        issuer: parsed.issuer().to_string(),
        serial_hex: parsed.raw_serial_as_string(),
        not_before_unix: parsed.validity().not_before.timestamp(),
        not_after_unix: parsed.validity().not_after.timestamp(),
    })
}

/// Lifecycle interface for pluggable certificate providers (file-backed, Vault/PKI, SPIFFE, ACME).
pub trait CertificateProvider: Send + Sync + std::fmt::Debug {
    fn load_server_config(&self) -> Result<Arc<ServerConfig>>;
    fn inspect_leaf(&self) -> Result<CertificateMetadata>;
}

/// Filesystem-backed certificate provider supporting live reloads from rotated PEM files.
#[derive(Debug, Clone)]
pub struct FileCertificateProvider {
    config: TlsConfig,
}

impl FileCertificateProvider {
    pub fn new(config: TlsConfig) -> Result<Self> {
        config.validate("tls")?;
        if !config.enabled {
            return Err(RustoraError::invalid_argument(
                "FileCertificateProvider requires tls.enabled = true",
            ));
        }
        Ok(Self { config })
    }

    pub fn cert_path(&self) -> Option<&PathBuf> {
        self.config.cert_path.as_ref()
    }
}

impl CertificateProvider for FileCertificateProvider {
    fn load_server_config(&self) -> Result<Arc<ServerConfig>> {
        build_server_tls_config(&self.config)
    }

    fn inspect_leaf(&self) -> Result<CertificateMetadata> {
        let path = self
            .config
            .cert_path
            .as_deref()
            .ok_or_else(|| RustoraError::invalid_argument("tls.cert_path is missing"))?;
        inspect_pem_leaf_certificate(path)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use jiff::Timestamp;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    #[tokio::test]
    async fn performs_real_mtls_handshake_and_inspects_certificate_lifecycle()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;

        // Generate ephemeral CA
        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "rustora-test-ca");
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        // Generate server cert signed by CA
        let srv_key = KeyPair::generate()?;
        let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()])?;
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "rustora-control-plane");
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer)?;

        // Generate client cert signed by CA
        let cli_key = KeyPair::generate()?;
        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "rustora-worker-01");
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer)?;

        let ca_path = dir.path().join("ca.crt");
        let srv_cert_path = dir.path().join("server.crt");
        let srv_key_path = dir.path().join("server.key");
        let cli_cert_path = dir.path().join("client.crt");
        let cli_key_path = dir.path().join("client.key");

        fs::write(&ca_path, ca_cert.pem())?;
        fs::write(&srv_cert_path, srv_cert.pem())?;
        fs::write(&srv_key_path, srv_key.serialize_pem())?;
        fs::write(&cli_cert_path, cli_cert.pem())?;
        fs::write(&cli_key_path, cli_key.serialize_pem())?;

        let provider = FileCertificateProvider::new(TlsConfig {
            enabled: true,
            cert_path: Some(srv_cert_path),
            key_path: Some(srv_key_path),
            client_ca_path: Some(ca_path.clone()),
        })?;

        let meta = provider.inspect_leaf()?;
        assert!(meta.subject.contains("rustora-control-plane"));
        let now = Timestamp::now().as_second();
        assert!(!meta.is_expired_at(now));

        let server_cfg = provider.load_server_config()?;
        let client_cfg =
            build_client_tls_config(&ca_path, Some(&cli_cert_path), Some(&cli_key_path))?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(server_cfg);

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let mut tls_stream = acceptor.accept(stream).await?;
            let mut buf = [0u8; 4];
            tls_stream.read_exact(&mut buf).await?;
            tls_stream.write_all(b"pong").await?;
            tls_stream.shutdown().await?;
            Ok::<[u8; 4], std::io::Error>(buf)
        });

        let connector = TlsConnector::from(client_cfg);
        let tcp = TcpStream::connect(addr).await?;
        let server_name = ServerName::try_from("localhost")?;
        let mut tls_client = connector.connect(server_name, tcp).await?;
        tls_client.write_all(b"ping").await?;
        let mut reply = [0u8; 4];
        tls_client.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"pong");

        let received = server_task.await??;
        assert_eq!(&received, b"ping");
        Ok(())
    }
}
