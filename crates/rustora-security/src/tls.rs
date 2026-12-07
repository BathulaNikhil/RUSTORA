//! Real `rustls` TLS/mTLS builders and certificate lifecycle inspection (`ADR-020`).
//!
//! Gate 2C.5 WP2: [`PeerClientCertificate`] carries verified peer leaf/chain DER from a
//! successful rustls handshake into trusted Axum request extensions (`ADR-025`).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use ring::digest;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustora_core::{ClientCertMode, Result, RustoraError, TlsConfig};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::FromDer;

use crate::ca::encode_hex_lower;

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

/// Builds a real `rustls::ServerConfig` supporting TLS 1.2/1.3 and client-certificate modes.
///
/// Client authentication modes (`ADR-025` / `PROPOSAL-2C5-TLS-01`):
/// - **No `client_ca_path`:** `with_no_client_auth()` (OIDC/Bearer HTTPS without mTLS).
/// - **[`ClientCertMode::Required`]:** `WebPkiClientVerifier` without
///   `allow_unauthenticated()` — peers must present a valid client certificate (Phase 1 default
///   when `client_ca_path` is set and `client_cert_mode` is unset).
/// - **[`ClientCertMode::OptionalVerified`]:** `WebPkiClientVerifier::builder(...).allow_unauthenticated().build()` —
///   missing client certificates may complete the handshake; **presented** certificates are still
///   fully chain-verified and invalid certificates fail the handshake (Gate 2C.5 shared listener).
///
/// This function never uses an accepting/noop client verifier and never derives identity from HTTP
/// headers. Verified peer certificates remain available on the rustls server connection via
/// `peer_certificates()` for WP2 extraction into request extensions.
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
    let client_mode = tls.effective_client_cert_mode()?;

    let builder = ServerConfig::builder();
    let config = match client_mode {
        None => builder.with_no_client_auth().with_single_cert(certs, key),
        Some(mode) => {
            let ca_path = tls.client_ca_path.as_ref().ok_or_else(|| {
                RustoraError::invalid_argument("tls.client_ca_path is required for client auth")
            })?;
            let ca_certs = load_certs_from_pem(ca_path)?;
            let mut root_store = RootCertStore::empty();
            for cert in ca_certs {
                root_store.add(cert).map_err(|err| {
                    RustoraError::invalid_argument(format!("invalid client CA certificate: {err}"))
                })?;
            }
            if root_store.is_empty() {
                return Err(RustoraError::invalid_argument(
                    "tls.client_ca_path trust store is empty after loading PEM certificates",
                ));
            }

            let mut verifier_builder = WebPkiClientVerifier::builder(Arc::new(root_store));
            if matches!(mode, ClientCertMode::OptionalVerified) {
                // rustls 0.23: allow missing client certs while still rejecting bad presented certs.
                verifier_builder = verifier_builder.allow_unauthenticated();
            }
            let verifier = verifier_builder.build().map_err(|err| {
                RustoraError::internal(format!("failed to build mTLS client verifier: {err}"))
            })?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
        }
    }
    .map_err(|err| {
        RustoraError::invalid_argument(format!("failed to construct rustls ServerConfig: {err}"))
    })?;

    Ok(Arc::new(config))
}

/// Verified TLS peer client certificate material extracted from a rustls server connection.
///
/// # Trust boundary (`ADR-025` / Gate 2C.5 WP2)
///
/// Construct **only** via [`PeerClientCertificate::from_rustls_peer_certificates`] using
/// `ServerConnection::peer_certificates()` after a successful handshake (see
/// `rustora-api::server::serve_http`).
///
/// This type:
/// - is **not** deserializable from JSON / HTTP bodies;
/// - must **not** be built from headers, query parameters, or request bodies;
/// - contains **no** private keys;
/// - does **not** assert node identity (CN / SPIFFE) — that is Gate 2C.5 WP3.
///
/// rustls presents the end-entity certificate first, followed by any intermediates the peer
/// sent. Authentication contracts must treat index 0 as the leaf.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerClientCertificate {
    /// DER-encoded end-entity (leaf) certificate — first entry from rustls `peer_certificates()`.
    leaf_der: Arc<[u8]>,
    /// Additional certificates presented after the leaf (typically intermediates), if any.
    intermediate_ders: Arc<[Arc<[u8]>]>,
}

impl PeerClientCertificate {
    /// Builds a trusted peer certificate view from rustls `peer_certificates()`.
    ///
    /// Returns [`None`] when the slice is empty or the leaf DER is empty. Callers must only
    /// invoke this with certificates obtained from a verified TLS server connection.
    pub fn from_rustls_peer_certificates(certs: &[CertificateDer<'_>]) -> Option<Self> {
        let leaf = certs.first()?;
        let leaf_bytes = leaf.as_ref();
        if leaf_bytes.is_empty() {
            return None;
        }
        let leaf_der: Arc<[u8]> = Arc::from(leaf_bytes);
        let intermediate_ders: Arc<[Arc<[u8]>]> = certs[1..]
            .iter()
            .map(|c| Arc::<[u8]>::from(c.as_ref()))
            .collect::<Vec<_>>()
            .into();
        Some(Self {
            leaf_der,
            intermediate_ders,
        })
    }

    /// DER bytes of the verified peer leaf certificate.
    #[must_use]
    pub fn leaf_der(&self) -> &[u8] {
        &self.leaf_der
    }

    /// DER bytes of peer-presented intermediates (may be empty).
    #[must_use]
    pub fn intermediate_ders(&self) -> &[Arc<[u8]>] {
        &self.intermediate_ders
    }

    /// Lowercase SHA-256 hex digest of the leaf DER (safe diagnostic fingerprint).
    #[must_use]
    pub fn leaf_sha256_hex(&self) -> String {
        let digest_bytes = digest::digest(&digest::SHA256, self.leaf_der.as_ref());
        encode_hex_lower(digest_bytes.as_ref())
    }
}

impl fmt::Debug for PeerClientCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerClientCertificate")
            .field("leaf_der_len", &self.leaf_der.len())
            .field("intermediate_count", &self.intermediate_ders.len())
            .field("leaf_sha256_hex", &self.leaf_sha256_hex())
            .finish()
    }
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
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::redundant_closure_for_method_calls,
    clippy::single_match
)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use jiff::Timestamp;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::ServerConfig;
    use rustls::pki_types::ServerName;
    use time::{Duration as TimeDuration, OffsetDateTime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    struct Fixture {
        dir: tempfile::TempDir,
        ca_path: PathBuf,
        srv_cert_path: PathBuf,
        srv_key_path: PathBuf,
        cli_cert_path: PathBuf,
        cli_key_path: PathBuf,
        ca_key: KeyPair,
        ca_params: CertificateParams,
    }

    fn ca_issuer(fx: &Fixture) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&fx.ca_params, &fx.ca_key)
    }

    fn write_pem(path: &Path, pem: &str) {
        fs::write(path, pem).expect("write pem");
    }

    fn build_fixture() -> std::result::Result<Fixture, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;

        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "rustora-test-ca");
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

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

        let cli_key = KeyPair::generate()?;
        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "rustora-worker-01");
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        cli_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer)?;

        let ca_path = dir.path().join("ca.crt");
        let srv_cert_path = dir.path().join("server.crt");
        let srv_key_path = dir.path().join("server.key");
        let cli_cert_path = dir.path().join("client.crt");
        let cli_key_path = dir.path().join("client.key");

        write_pem(&ca_path, &ca_cert.pem());
        write_pem(&srv_cert_path, &srv_cert.pem());
        write_pem(&srv_key_path, &srv_key.serialize_pem());
        write_pem(&cli_cert_path, &cli_cert.pem());
        write_pem(&cli_key_path, &cli_key.serialize_pem());

        Ok(Fixture {
            dir,
            ca_path,
            srv_cert_path,
            srv_key_path,
            cli_cert_path,
            cli_key_path,
            ca_key,
            ca_params,
        })
    }

    fn server_tls(
        fx: &Fixture,
        mode: Option<ClientCertMode>,
        client_ca: Option<&Path>,
    ) -> Result<Arc<ServerConfig>> {
        build_server_tls_config(&TlsConfig {
            enabled: true,
            cert_path: Some(fx.srv_cert_path.clone()),
            key_path: Some(fx.srv_key_path.clone()),
            client_ca_path: client_ca.map(Path::to_path_buf),
            client_cert_mode: mode,
        })
    }

    async fn handshake_once(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<rustls::ClientConfig>,
    ) -> std::result::Result<Option<usize>, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::from(server_cfg);

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let tls_stream = acceptor.accept(stream).await.map_err(|e| e.to_string())?;
            let peer_len = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .map(|certs| certs.len());
            let mut tls_stream = tls_stream;
            let mut buf = [0u8; 4];
            tls_stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            tls_stream
                .write_all(b"pong")
                .await
                .map_err(|e| e.to_string())?;
            let _ = tls_stream.shutdown().await;
            if &buf != b"ping" {
                return Err(format!("unexpected payload {buf:?}"));
            }
            Ok::<Option<usize>, String>(peer_len)
        });

        let connector = TlsConnector::from(client_cfg);
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let mut tls_client = connector
            .connect(
                ServerName::try_from("localhost").map_err(|e| e.to_string())?,
                tcp,
            )
            .await
            .map_err(|e| e.to_string())?;
        tls_client
            .write_all(b"ping")
            .await
            .map_err(|e| e.to_string())?;
        let mut reply = [0u8; 4];
        tls_client
            .read_exact(&mut reply)
            .await
            .map_err(|e| e.to_string())?;
        if &reply != b"pong" {
            return Err(format!("unexpected reply {reply:?}"));
        }
        server_task.await.map_err(|e| e.to_string())?
    }

    async fn expect_handshake_failure(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<rustls::ClientConfig>,
    ) {
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            handshake_once(server_cfg, client_cfg),
        )
        .await;
        match result {
            Ok(Ok(_)) => panic!("expected TLS handshake failure, but handshake succeeded"),
            Ok(Err(_)) | Err(_) => {}
        }
    }

    #[tokio::test]
    async fn performs_real_mtls_handshake_and_inspects_certificate_lifecycle()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let provider = FileCertificateProvider::new(TlsConfig {
            enabled: true,
            cert_path: Some(fx.srv_cert_path.clone()),
            key_path: Some(fx.srv_key_path.clone()),
            client_ca_path: Some(fx.ca_path.clone()),
            client_cert_mode: None, // Required (Phase 1 default)
        })?;

        let meta = provider.inspect_leaf()?;
        assert!(meta.subject.contains("rustora-control-plane"));
        let now = Timestamp::now().as_second();
        assert!(!meta.is_expired_at(now));

        let server_cfg = provider.load_server_config()?;
        let client_cfg =
            build_client_tls_config(&fx.ca_path, Some(&fx.cli_cert_path), Some(&fx.cli_key_path))?;
        let peer_len = handshake_once(server_cfg, client_cfg).await?;
        assert_eq!(peer_len, Some(1));
        Ok(())
    }

    #[tokio::test]
    async fn optional_verified_allows_missing_client_cert_without_granting_peer_identity()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let server_cfg = server_tls(
            &fx,
            Some(ClientCertMode::OptionalVerified),
            Some(&fx.ca_path),
        )?;
        let client_cfg = build_client_tls_config(&fx.ca_path, None, None)?;
        let peer_len = handshake_once(server_cfg, client_cfg).await?;
        assert_eq!(
            peer_len, None,
            "missing client cert must not produce peer_certificates()"
        );
        Ok(())
    }

    #[tokio::test]
    async fn optional_verified_accepts_valid_client_cert_and_preserves_peer_certificates()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let server_cfg = server_tls(
            &fx,
            Some(ClientCertMode::OptionalVerified),
            Some(&fx.ca_path),
        )?;
        let client_cfg =
            build_client_tls_config(&fx.ca_path, Some(&fx.cli_cert_path), Some(&fx.cli_key_path))?;
        let peer_len = handshake_once(server_cfg, client_cfg).await?;
        assert_eq!(
            peer_len,
            Some(1),
            "WP2 must be able to read verified peer_certificates() from the rustls server connection"
        );
        Ok(())
    }

    #[tokio::test]
    async fn optional_verified_rejects_foreign_ca_client_cert()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let foreign_key = KeyPair::generate()?;
        let mut foreign_ca_params = CertificateParams::default();
        foreign_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        foreign_ca_params
            .distinguished_name
            .push(DnType::CommonName, "attacker-ca");
        let foreign_ca = foreign_ca_params.self_signed(&foreign_key)?;
        let foreign_issuer = Issuer::from_params(&foreign_ca_params, &foreign_key);
        let bad_key = KeyPair::generate()?;
        let mut bad_params = CertificateParams::default();
        bad_params
            .distinguished_name
            .push(DnType::CommonName, "evil-worker");
        bad_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let bad_cert = bad_params.signed_by(&bad_key, &foreign_issuer)?;
        let bad_cert_path = fx.dir.path().join("evil.crt");
        let bad_key_path = fx.dir.path().join("evil.key");
        write_pem(&bad_cert_path, &bad_cert.pem());
        write_pem(&bad_key_path, &bad_key.serialize_pem());
        let _ = foreign_ca;

        let server_cfg = server_tls(
            &fx,
            Some(ClientCertMode::OptionalVerified),
            Some(&fx.ca_path),
        )?;
        let client_cfg =
            build_client_tls_config(&fx.ca_path, Some(&bad_cert_path), Some(&bad_key_path))?;
        expect_handshake_failure(server_cfg, client_cfg).await;
        Ok(())
    }

    #[tokio::test]
    async fn optional_verified_rejects_expired_client_cert()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let cli_key = KeyPair::generate()?;
        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "expired-worker");
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let now = OffsetDateTime::now_utc();
        cli_params.not_before = now - TimeDuration::hours(48);
        cli_params.not_after = now - TimeDuration::hours(1);
        let issuer = ca_issuer(&fx);
        let cli_cert = cli_params.signed_by(&cli_key, &issuer)?;
        let cert_path = fx.dir.path().join("expired.crt");
        let key_path = fx.dir.path().join("expired.key");
        write_pem(&cert_path, &cli_cert.pem());
        write_pem(&key_path, &cli_key.serialize_pem());

        let server_cfg = server_tls(
            &fx,
            Some(ClientCertMode::OptionalVerified),
            Some(&fx.ca_path),
        )?;
        let client_cfg = build_client_tls_config(&fx.ca_path, Some(&cert_path), Some(&key_path))?;
        expect_handshake_failure(server_cfg, client_cfg).await;
        Ok(())
    }

    #[tokio::test]
    async fn optional_verified_rejects_not_yet_valid_client_cert()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let cli_key = KeyPair::generate()?;
        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "future-worker");
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let now = OffsetDateTime::now_utc();
        cli_params.not_before = now + TimeDuration::hours(1);
        cli_params.not_after = now + TimeDuration::hours(24);
        let issuer = ca_issuer(&fx);
        let cli_cert = cli_params.signed_by(&cli_key, &issuer)?;
        let cert_path = fx.dir.path().join("future.crt");
        let key_path = fx.dir.path().join("future.key");
        write_pem(&cert_path, &cli_cert.pem());
        write_pem(&key_path, &cli_key.serialize_pem());

        let server_cfg = server_tls(
            &fx,
            Some(ClientCertMode::OptionalVerified),
            Some(&fx.ca_path),
        )?;
        let client_cfg = build_client_tls_config(&fx.ca_path, Some(&cert_path), Some(&key_path))?;
        expect_handshake_failure(server_cfg, client_cfg).await;
        Ok(())
    }

    #[tokio::test]
    async fn optional_verified_rejects_server_auth_only_eku()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let cli_key = KeyPair::generate()?;
        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "server-purpose");
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let issuer = ca_issuer(&fx);
        let cli_cert = cli_params.signed_by(&cli_key, &issuer)?;
        let cert_path = fx.dir.path().join("server-eku.crt");
        let key_path = fx.dir.path().join("server-eku.key");
        write_pem(&cert_path, &cli_cert.pem());
        write_pem(&key_path, &cli_key.serialize_pem());

        let server_cfg = server_tls(
            &fx,
            Some(ClientCertMode::OptionalVerified),
            Some(&fx.ca_path),
        )?;
        let client_cfg = build_client_tls_config(&fx.ca_path, Some(&cert_path), Some(&key_path))?;
        expect_handshake_failure(server_cfg, client_cfg).await;
        Ok(())
    }

    #[tokio::test]
    async fn optional_verified_rejects_invalid_client_cert_signature()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        // Leaf Issuer DN matches the trusted CA CN, but the leaf is signed by a different key.
        let fx = build_fixture()?;
        let spoof_key = KeyPair::generate()?;
        let mut spoof_ca_params = CertificateParams::default();
        spoof_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        spoof_ca_params
            .distinguished_name
            .push(DnType::CommonName, "rustora-test-ca");
        let spoof_issuer = Issuer::from_params(&spoof_ca_params, &spoof_key);
        let leaf_key = KeyPair::generate()?;
        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "sig-spoof-worker");
        leaf_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let leaf = leaf_params.signed_by(&leaf_key, &spoof_issuer)?;
        let cert_path = fx.dir.path().join("sig-spoof.crt");
        let key_path = fx.dir.path().join("sig-spoof.key");
        write_pem(&cert_path, &leaf.pem());
        write_pem(&key_path, &leaf_key.serialize_pem());

        let server_cfg = server_tls(
            &fx,
            Some(ClientCertMode::OptionalVerified),
            Some(&fx.ca_path),
        )?;
        let client_cfg = build_client_tls_config(&fx.ca_path, Some(&cert_path), Some(&key_path))?;
        expect_handshake_failure(server_cfg, client_cfg).await;
        Ok(())
    }

    #[tokio::test]
    async fn required_mode_still_rejects_anonymous_clients()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fx = build_fixture()?;
        let server_cfg = server_tls(&fx, Some(ClientCertMode::Required), Some(&fx.ca_path))?;
        let client_cfg = build_client_tls_config(&fx.ca_path, None, None)?;
        expect_handshake_failure(server_cfg, client_cfg).await;
        Ok(())
    }

    #[test]
    fn empty_client_ca_file_fails_closed_for_optional_verified() {
        let fx = build_fixture().expect("fixture");
        let empty_ca = fx.dir.path().join("empty.crt");
        fs::write(&empty_ca, "").expect("write");
        let err = build_server_tls_config(&TlsConfig {
            enabled: true,
            cert_path: Some(fx.srv_cert_path.clone()),
            key_path: Some(fx.srv_key_path.clone()),
            client_ca_path: Some(empty_ca),
            client_cert_mode: Some(ClientCertMode::OptionalVerified),
        });
        assert!(err.is_err(), "empty client CA trust store must fail closed");
    }

    #[test]
    fn malformed_client_ca_pem_fails_closed() {
        let fx = build_fixture().expect("fixture");
        let bad_ca = fx.dir.path().join("bad-ca.crt");
        fs::write(&bad_ca, "not-a-pem-certificate").expect("write");
        let err = build_server_tls_config(&TlsConfig {
            enabled: true,
            cert_path: Some(fx.srv_cert_path.clone()),
            key_path: Some(fx.srv_key_path.clone()),
            client_ca_path: Some(bad_ca),
            client_cert_mode: Some(ClientCertMode::OptionalVerified),
        });
        assert!(err.is_err());
    }

    #[test]
    fn peer_client_certificate_from_rustls_slice_uses_first_as_leaf() {
        let leaf = CertificateDer::from(vec![0x01, 0x02, 0x03]);
        let intermediate = CertificateDer::from(vec![0x0a, 0x0b]);
        let peer = PeerClientCertificate::from_rustls_peer_certificates(&[leaf, intermediate])
            .expect("peer");
        assert_eq!(peer.leaf_der(), &[0x01, 0x02, 0x03]);
        assert_eq!(peer.intermediate_ders().len(), 1);
        assert_eq!(peer.intermediate_ders()[0].as_ref(), &[0x0a, 0x0b]);
        let debug = format!("{peer:?}");
        assert!(
            debug.contains("leaf_sha256_hex") && !debug.contains("leaf_der:"),
            "Debug must expose fingerprint metadata without raw DER field dumps: {debug}"
        );
        assert!(PeerClientCertificate::from_rustls_peer_certificates(&[]).is_none());
    }
}
