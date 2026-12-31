//! Opens byte streams to the runtime. Everything above this module is platform independent.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tonic::codegen::http::Uri;
use tower::Service;

use crate::AdapterFuture;
use crate::error::{RuntimeError, RuntimeResult};

/// An open connection to the runtime.
pub(crate) type CriStream = Box<dyn CriIo>;

pub(crate) trait CriIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> CriIo for T {}

/// Error of the connector. `tonic` keeps it in the source chain of its own errors. Finding it
/// there gives the exact cause and proves that no request was sent.
#[derive(Debug, Clone)]
pub(crate) struct ConnectFailure(pub(crate) RuntimeError);

impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for ConnectFailure {}

/// Where connections go. There is no fallback from one variant to another.
#[derive(Debug, Clone)]
pub(crate) enum CriTransport {
    #[cfg(unix)]
    Unix(Arc<Path>),
    #[cfg(not(unix))]
    UnsupportedPlatform,
    /// Skips the socket trust checks, so it must never exist outside unit tests.
    #[cfg(test)]
    InMemory(super::testing::MockNetwork),
}

impl CriTransport {
    #[cfg(unix)]
    pub(crate) fn for_socket(path: &Path) -> Self {
        Self::Unix(Arc::from(path))
    }

    #[cfg(not(unix))]
    pub(crate) fn for_socket(_path: &Path) -> Self {
        Self::UnsupportedPlatform
    }

    fn open(self) -> AdapterFuture<'static, RuntimeResult<CriStream>> {
        match self {
            #[cfg(unix)]
            Self::Unix(path) => Box::pin(async move {
                let stream = super::trust::open_trusted(&path).await?;
                Ok(Box::new(stream) as CriStream)
            }),
            #[cfg(not(unix))]
            Self::UnsupportedPlatform => {
                Box::pin(std::future::ready(Err(RuntimeError::UnsupportedPlatform)))
            }
            #[cfg(test)]
            Self::InMemory(network) => Box::pin(async move { network.open().await }),
        }
    }

    /// The connector for `tonic`. It runs for every connection, including those that `tonic`
    /// opens by itself after a connection was lost. `established` counts the successful ones.
    pub(crate) fn connector(
        &self,
        connect_timeout: Duration,
        established: Arc<AtomicU64>,
    ) -> impl Service<
        Uri,
        Response = TokioIo<CriStream>,
        Error = ConnectFailure,
        Future: Send + 'static,
    > + Send
    + 'static {
        let transport = self.clone();
        tower::service_fn(move |_: Uri| {
            let transport = transport.clone();
            let established = Arc::clone(&established);
            async move {
                let stream = tokio::time::timeout(connect_timeout, transport.open())
                    .await
                    .unwrap_or(Err(RuntimeError::ConnectionTimeout))
                    .map_err(ConnectFailure)?;
                established.fetch_add(1, Ordering::Relaxed);
                Ok(TokioIo::new(stream))
            }
        })
    }
}
