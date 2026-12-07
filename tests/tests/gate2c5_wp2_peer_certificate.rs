//! Gate 2C.5 WP2 — verified rustls peer certificate → trusted Axum extension propagation.
//!
//! These tests exercise the real `serve_http` TLS path. They do **not** implement
//! ClientCertAuthenticator / node identity (WP3).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::many_single_char_names
)]

use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::get;
use http::StatusCode;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_api::serve_http;
use rustora_core::{ClientCertMode, TlsConfig};
use rustora_security::{
    PeerClientCertificate, build_client_tls_config, build_server_tls_config, ensure_crypto_provider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

const PROBE_PATH: &str = "/__gate2c5_wp2_peer_probe";

async fn peer_probe(req: Request) -> impl IntoResponse {
    match req.extensions().get::<PeerClientCertificate>() {
        Some(cert) => (
            StatusCode::OK,
            format!("present:{}", cert.leaf_sha256_hex()),
        ),
        None => (StatusCode::OK, "absent".to_owned()),
    }
}

fn probe_router() -> Router {
    Router::new().route(PROBE_PATH, get(peer_probe))
}

struct TlsFixture {
    dir: tempfile::TempDir,
    ca_path: std::path::PathBuf,
    srv_cert_path: std::path::PathBuf,
    srv_key_path: std::path::PathBuf,
    cli_a_cert_path: std::path::PathBuf,
    cli_a_key_path: std::path::PathBuf,
    cli_a_leaf_der: Vec<u8>,
    cli_b_cert_path: std::path::PathBuf,
    cli_b_key_path: std::path::PathBuf,
    cli_b_leaf_der: Vec<u8>,
}

fn write_pem(path: &std::path::Path, pem: &str) {
    std::fs::write(path, pem).expect("write pem");
}

fn leaf_der_from_pem(path: &std::path::Path) -> Vec<u8> {
    CertificateDer::from_pem_file(path)
        .expect("parse leaf pem")
        .as_ref()
        .to_vec()
}

fn build_fixture() -> Result<TlsFixture, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "rustora-wp2-test-ca");
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate()?;
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()])?;
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "rustora-control-plane");
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer)?;

    let mk_client = |name: &str| -> Result<(KeyPair, String), Box<dyn std::error::Error>> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let cert = params.signed_by(&key, &ca_issuer)?;
        Ok((key, cert.pem()))
    };

    let (cli_a_key, cli_a_pem) = mk_client("worker-a")?;
    let (cli_b_key, cli_b_pem) = mk_client("worker-b")?;

    let ca_path = dir.path().join("ca.crt");
    let srv_cert_path = dir.path().join("server.crt");
    let srv_key_path = dir.path().join("server.key");
    let cli_a_cert_path = dir.path().join("client-a.crt");
    let cli_a_key_path = dir.path().join("client-a.key");
    let cli_b_cert_path = dir.path().join("client-b.crt");
    let cli_b_key_path = dir.path().join("client-b.key");

    write_pem(&ca_path, &ca_cert.pem());
    write_pem(&srv_cert_path, &srv_cert.pem());
    write_pem(&srv_key_path, &srv_key.serialize_pem());
    write_pem(&cli_a_cert_path, &cli_a_pem);
    write_pem(&cli_a_key_path, &cli_a_key.serialize_pem());
    write_pem(&cli_b_cert_path, &cli_b_pem);
    write_pem(&cli_b_key_path, &cli_b_key.serialize_pem());

    Ok(TlsFixture {
        dir,
        ca_path,
        srv_cert_path,
        srv_key_path,
        cli_a_leaf_der: leaf_der_from_pem(&cli_a_cert_path),
        cli_a_cert_path,
        cli_a_key_path,
        cli_b_leaf_der: leaf_der_from_pem(&cli_b_cert_path),
        cli_b_cert_path,
        cli_b_key_path,
    })
}

fn expected_leaf_sha256(leaf_der: &[u8]) -> String {
    PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(leaf_der.to_vec())])
        .expect("leaf")
        .leaf_sha256_hex()
}

async fn spawn_tls_server(
    fx: &TlsFixture,
    mode: ClientCertMode,
) -> Result<
    (
        std::net::SocketAddr,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let server_tls = build_server_tls_config(&TlsConfig {
        enabled: true,
        cert_path: Some(fx.srv_cert_path.clone()),
        key_path: Some(fx.srv_key_path.clone()),
        client_ca_path: Some(fx.ca_path.clone()),
        client_cert_mode: Some(mode),
    })?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_http(listener, probe_router(), Some(server_tls), async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });
    // Brief settle for accept loop.
    tokio::time::sleep(Duration::from_millis(20)).await;
    Ok((addr, shutdown_tx, handle))
}

async fn http_get_over_tls(
    connector: &TlsConnector,
    addr: std::net::SocketAddr,
    request: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    tls.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// True when TLS rejects the peer or no Axum HTTP 200 probe body is observed.
async fn tls_request_rejected(
    connector: &TlsConnector,
    addr: std::net::SocketAddr,
    request: &str,
) -> bool {
    let outcome = async {
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost")
                    .map_err(|e| std::io::Error::other(e.to_string()))?,
                tcp,
            )
            .await?;
        tls.write_all(request.as_bytes()).await?;
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await?;
        Ok::<Vec<u8>, std::io::Error>(buf)
    }
    .await;
    match outcome {
        Err(_) => true,
        Ok(buf) => {
            let text = String::from_utf8_lossy(&buf);
            buf.is_empty() || !text.contains("HTTP/1.1 200 OK")
        }
    }
}

fn probe_request_close(extra_headers: &str) -> String {
    format!(
        "GET {PROBE_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra_headers}\r\n"
    )
}

fn assert_present(response: &str, expected_sha: &str) {
    assert!(
        response.contains("HTTP/1.1 200 OK"),
        "expected 200, got: {response}"
    );
    let needle = format!("present:{expected_sha}");
    assert!(
        response.contains(&needle),
        "expected body to contain {needle}, got: {response}"
    );
}

fn assert_absent(response: &str) {
    assert!(
        response.contains("HTTP/1.1 200 OK"),
        "expected 200, got: {response}"
    );
    assert!(
        response.contains("absent"),
        "expected absent peer cert, got: {response}"
    );
    assert!(
        !response.contains("present:"),
        "must not report present peer cert, got: {response}"
    );
}

#[tokio::test]
async fn wp2_valid_client_cert_propagates_peer_extension() -> Result<(), Box<dyn std::error::Error>>
{
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let (addr, shutdown_tx, server) =
        spawn_tls_server(&fx, ClientCertMode::OptionalVerified).await?;
    let connector = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&fx.cli_a_cert_path),
        Some(&fx.cli_a_key_path),
    )?);
    let response = http_get_over_tls(&connector, addr, &probe_request_close("")).await?;
    assert_present(&response, &expected_leaf_sha256(&fx.cli_a_leaf_der));
    let _ = shutdown_tx.send(());
    let _ = server.await;
    let _ = fx.dir;
    Ok(())
}

#[tokio::test]
async fn wp2_missing_client_cert_has_no_peer_extension() -> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let (addr, shutdown_tx, server) =
        spawn_tls_server(&fx, ClientCertMode::OptionalVerified).await?;
    let connector = TlsConnector::from(build_client_tls_config(&fx.ca_path, None, None)?);
    let response = http_get_over_tls(&connector, addr, &probe_request_close("")).await?;
    assert_absent(&response);
    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn wp2_foreign_ca_client_cert_never_reaches_axum() -> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let foreign_key = KeyPair::generate()?;
    let mut foreign_ca_params = CertificateParams::default();
    foreign_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    foreign_ca_params
        .distinguished_name
        .push(DnType::CommonName, "attacker-ca");
    let foreign_issuer = Issuer::from_params(&foreign_ca_params, &foreign_key);
    let bad_key = KeyPair::generate()?;
    let mut bad_params = CertificateParams::default();
    bad_params
        .distinguished_name
        .push(DnType::CommonName, "evil");
    bad_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let bad_cert = bad_params.signed_by(&bad_key, &foreign_issuer)?;
    let bad_cert_path = fx.dir.path().join("evil.crt");
    let bad_key_path = fx.dir.path().join("evil.key");
    write_pem(&bad_cert_path, &bad_cert.pem());
    write_pem(&bad_key_path, &bad_key.serialize_pem());

    let (addr, shutdown_tx, server) =
        spawn_tls_server(&fx, ClientCertMode::OptionalVerified).await?;
    let connector = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&bad_cert_path),
        Some(&bad_key_path),
    )?);
    let rejected = tls_request_rejected(&connector, addr, &probe_request_close("")).await;
    assert!(
        rejected,
        "foreign CA client cert must fail TLS before any Axum probe response"
    );
    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn wp2_forged_identity_headers_do_not_create_peer_extension()
-> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let (addr, shutdown_tx, server) =
        spawn_tls_server(&fx, ClientCertMode::OptionalVerified).await?;
    let connector = TlsConnector::from(build_client_tls_config(&fx.ca_path, None, None)?);
    let forged = "X-Node-ID: worker-a\r\nX-Client-Cert: forged\r\nX-Forwarded-Client-Cert: forged\r\nForwarded: for=1.2.3.4\r\n";
    let response = http_get_over_tls(&connector, addr, &probe_request_close(forged)).await?;
    assert_absent(&response);

    // With a real cert, forged headers must not replace the TLS-derived fingerprint.
    let mtls = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&fx.cli_a_cert_path),
        Some(&fx.cli_a_key_path),
    )?);
    let response2 = http_get_over_tls(&mtls, addr, &probe_request_close(forged)).await?;
    assert_present(&response2, &expected_leaf_sha256(&fx.cli_a_leaf_der));

    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn wp2_concurrent_connections_isolate_peer_certificates()
-> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let (addr, shutdown_tx, server) =
        spawn_tls_server(&fx, ClientCertMode::OptionalVerified).await?;
    let connector_a = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&fx.cli_a_cert_path),
        Some(&fx.cli_a_key_path),
    )?);
    let connector_b = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&fx.cli_b_cert_path),
        Some(&fx.cli_b_key_path),
    )?);
    let sha_a = expected_leaf_sha256(&fx.cli_a_leaf_der);
    let sha_b = expected_leaf_sha256(&fx.cli_b_leaf_der);
    assert_ne!(sha_a, sha_b);

    let req = probe_request_close("");
    let (ra, rb) = tokio::join!(
        http_get_over_tls(&connector_a, addr, &req),
        http_get_over_tls(&connector_b, addr, &req),
    );
    assert_present(&ra?, &sha_a);
    assert_present(&rb?, &sha_b);

    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn wp2_http_keepalive_reuses_same_peer_certificate() -> Result<(), Box<dyn std::error::Error>>
{
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let (addr, shutdown_tx, server) =
        spawn_tls_server(&fx, ClientCertMode::OptionalVerified).await?;
    let connector = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&fx.cli_a_cert_path),
        Some(&fx.cli_a_key_path),
    )?);
    let sha = expected_leaf_sha256(&fx.cli_a_leaf_der);

    let tcp = TcpStream::connect(addr).await?;
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;

    let req1 =
        format!("GET {PROBE_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
    tls.write_all(req1.as_bytes()).await?;
    let mut buf = vec![0u8; 4096];
    let n = tls.read(&mut buf).await?;
    let r1 = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert_present(&r1, &sha);

    let req2 = format!("GET {PROBE_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tls.write_all(req2.as_bytes()).await?;
    let mut rest = Vec::new();
    tls.read_to_end(&mut rest).await?;
    let r2 = String::from_utf8_lossy(&rest).into_owned();
    assert_present(&r2, &sha);

    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn wp2_required_mode_rejects_anonymous_and_accepts_valid()
-> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let (addr, shutdown_tx, server) = spawn_tls_server(&fx, ClientCertMode::Required).await?;

    let anon = TlsConnector::from(build_client_tls_config(&fx.ca_path, None, None)?);
    let rejected = tls_request_rejected(&anon, addr, &probe_request_close("")).await;
    assert!(
        rejected,
        "Required mode must reject missing client certificate before Axum"
    );

    let mtls = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&fx.cli_a_cert_path),
        Some(&fx.cli_a_key_path),
    )?);
    let response = http_get_over_tls(&mtls, addr, &probe_request_close("")).await?;
    assert_present(&response, &expected_leaf_sha256(&fx.cli_a_leaf_der));

    let _ = shutdown_tx.send(());
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn wp2_graceful_shutdown_drains_tls_probe_server() -> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let fx = build_fixture()?;
    let (addr, shutdown_tx, server) =
        spawn_tls_server(&fx, ClientCertMode::OptionalVerified).await?;
    let connector = TlsConnector::from(build_client_tls_config(
        &fx.ca_path,
        Some(&fx.cli_a_cert_path),
        Some(&fx.cli_a_key_path),
    )?);
    let _ = http_get_over_tls(&connector, addr, &probe_request_close("")).await?;
    let _ = shutdown_tx.send(());
    let joined = tokio::time::timeout(Duration::from_secs(5), server).await;
    assert!(
        joined.is_ok(),
        "serve_http must shut down within drain window"
    );
    Ok(())
}
