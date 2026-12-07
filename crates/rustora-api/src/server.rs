//! HTTP and TLS/mTLS server runner with graceful shutdown and bounded connection draining (`ADR-020`).
//!
//! Gate 2C.5 WP2: after a successful rustls handshake, verified peer certificates are copied from
//! `tls_stream.get_ref().1.peer_certificates()` into a per-connection
//! [`rustora_security::PeerClientCertificate`] and inserted into each HTTP request's Axum
//! extensions. Identity is never taken from HTTP headers/body/query.

use std::future::{Future, IntoFuture};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use rustls::ServerConfig;
use rustora_core::{Result, RustoraError};
use rustora_security::PeerClientCertificate;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_TLS_CONNECTIONS: usize = 4096;

/// Serves an Axum [`Router`] over plain HTTP or `rustls` TLS/mTLS with graceful shutdown
/// and a bounded connection-draining window.
#[allow(clippy::too_many_lines)]
pub async fn serve_http<F>(
    listener: TcpListener,
    app: Router,
    tls_config: Option<Arc<ServerConfig>>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let Some(server_tls) = tls_config else {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let mut server_fut = std::pin::pin!(
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    shutdown.await;
                    let _ = done_tx.send(());
                })
                .into_future()
        );

        let mut triggered = false;
        let mut done_rx = done_rx;
        loop {
            if triggered {
                // Once shutdown signal fires, enforce a bounded drain window so stuck
                // long-lived connections (e.g. keep-alive or SSE) cannot block lease
                // revocation or event engine draining indefinitely.
                return if let Ok(res) =
                    tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut server_fut).await
                {
                    res.map_err(|err| RustoraError::internal(format!("HTTP server failed: {err}")))
                } else {
                    tracing::warn!(
                        timeout_secs = SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
                        "HTTP graceful shutdown drain window elapsed; forcing termination of remaining connections"
                    );
                    Ok(())
                };
            }
            tokio::select! {
                res = &mut server_fut => {
                    return res.map_err(|err| RustoraError::internal(format!("HTTP server failed: {err}")));
                }
                _ = &mut done_rx => {
                    triggered = true;
                }
            }
        }
    };

    let acceptor = TlsAcceptor::from(server_tls);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut connections = JoinSet::new();
    let conn_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_CONNECTIONS));

    tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    loop {
        // Reap finished connection tasks so memory stays bounded under long-running load.
        while connections.try_join_next().is_some() {}

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to accept incoming TLS connection");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                    tracing::warn!(
                        peer = %peer_addr,
                        max_connections = MAX_CONCURRENT_TLS_CONNECTIONS,
                        "rejecting TLS connection: concurrent connection limit reached"
                    );
                    drop(tcp_stream);
                    continue;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let tls_stream = match tokio::time::timeout(
                        TLS_HANDSHAKE_TIMEOUT,
                        acceptor.accept(tcp_stream),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            tracing::warn!(peer = %peer_addr, error = %err, "TLS/mTLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!(
                                peer = %peer_addr,
                                timeout_secs = TLS_HANDSHAKE_TIMEOUT.as_secs(),
                                "TLS/mTLS handshake timed out"
                            );
                            return;
                        }
                    };

                    // Gate 2C.5 WP2: capture verified peer certs once per TLS connection.
                    // rustls already rejected invalid presented certificates during handshake.
                    // Missing client cert (OptionalVerified) => no extension (anonymous at TLS layer).
                    let peer_client_cert = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(PeerClientCertificate::from_rustls_peer_certificates);

                    let io = TokioIo::new(tls_stream);
                    let service = service_fn(move |mut req: hyper::Request<Incoming>| {
                        let router = app.clone();
                        let peer_client_cert = peer_client_cert.clone();
                        async move {
                            // Always clear then set from the TLS connection so request-scoped
                            // layers cannot inject or retain a forged PeerClientCertificate.
                            req.extensions_mut().remove::<PeerClientCertificate>();
                            if let Some(cert) = peer_client_cert {
                                req.extensions_mut().insert(cert);
                            }
                            router.oneshot(req).await
                        }
                    });
                    if let Err(err) = AutoHttpBuilder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await
                    {
                        tracing::debug!(peer = %peer_addr, error = %err, "TLS HTTP connection closed with error");
                    }
                });
            }
        }
    }

    // Drain in-flight TLS/mTLS connections up to the shutdown grace window.
    let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.abort_all();

    Ok(())
}
