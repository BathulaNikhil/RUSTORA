//! Owns the one shared connection to the runtime (`G2E-DEC-22`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::AbortHandle;
use tonic::transport::{Channel, Endpoint};

use super::error_map::{connect_failure, root_cause};
use super::proto::image_service_client::ImageServiceClient;
use super::proto::runtime_service_client::RuntimeServiceClient;
use super::transport::CriTransport;
use crate::error::{RuntimeError, RuntimeResult};

/// Largest reply the adapter accepts.
pub(crate) const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
/// Largest request the adapter sends.
pub(crate) const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// The two generated clients of one connection.
#[derive(Debug, Clone)]
pub(crate) struct CriClients {
    pub(crate) runtime: RuntimeServiceClient<Channel>,
    pub(crate) image: ImageServiceClient<Channel>,
}

#[derive(Debug, Clone)]
pub(crate) struct Connection {
    /// Identifies the connection in [`ConnectionManager::invalidate`]. Never zero.
    pub(crate) generation: u64,
    pub(crate) clients: CriClients,
}

type ConnectResult = RuntimeResult<Connection>;

#[derive(Debug)]
enum Slot {
    Idle,
    Connecting {
        generation: u64,
        result: watch::Receiver<Option<ConnectResult>>,
        task: AbortHandle,
    },
    Ready(Box<Connection>),
    Closed,
}

/// Connects on first use and shares the connection. A background task does the connecting, so
/// a caller that gives up neither stops the attempt nor blocks the other callers.
#[derive(Debug)]
pub(crate) struct ConnectionManager {
    transport: CriTransport,
    connect_timeout: Duration,
    slot: Arc<Mutex<Slot>>,
    last_generation: AtomicU64,
    established: Arc<AtomicU64>,
}

impl ConnectionManager {
    pub(crate) fn new(transport: CriTransport, connect_timeout: Duration) -> Self {
        Self {
            transport,
            connect_timeout,
            slot: Arc::new(Mutex::new(Slot::Idle)),
            last_generation: AtomicU64::new(0),
            established: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns the current connection, or joins or starts the one attempt to connect. All
    /// callers that wait for an attempt get its result, including its error.
    pub(crate) async fn get(&self) -> ConnectResult {
        let mut result = {
            let mut slot = lock(&self.slot);
            match &*slot {
                Slot::Ready(connection) => return Ok(Connection::clone(connection)),
                Slot::Closed => return Err(RuntimeError::Cancelled),
                Slot::Connecting { result, .. } => result.clone(),
                Slot::Idle => {
                    let (connecting, result) = self.start_connecting();
                    *slot = connecting;
                    result
                }
            }
        };
        let finished = result
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|value| (*value).clone());
        finished.unwrap_or_else(|| {
            // The task ended without a result: `close` aborted it.
            let mut slot = lock(&self.slot);
            if matches!(*slot, Slot::Closed) {
                return Err(RuntimeError::Cancelled);
            }
            if matches!(&*slot, Slot::Connecting { task, .. } if task.is_finished()) {
                *slot = Slot::Idle;
            }
            Err(RuntimeError::RuntimeUnavailable {
                detail: "the connection attempt was interrupted".to_owned(),
            })
        })
    }

    /// Drops the connection with this generation. A late failure of an older connection does
    /// not affect a newer one. Calls that still use the dropped connection can finish.
    pub(crate) fn invalidate(&self, generation: u64) {
        let mut slot = lock(&self.slot);
        if matches!(&*slot, Slot::Ready(current) if current.generation == generation) {
            *slot = Slot::Idle;
        }
    }

    /// Drops the connection, stops a running attempt and refuses new ones.
    pub(crate) fn close(&self) {
        let previous = std::mem::replace(&mut *lock(&self.slot), Slot::Closed);
        if let Slot::Connecting { task, .. } = previous {
            task.abort();
        }
    }

    /// How many connections were opened, including those that `tonic` opened by itself.
    pub(crate) fn established(&self) -> u64 {
        self.established.load(Ordering::Relaxed)
    }

    fn start_connecting(&self) -> (Slot, watch::Receiver<Option<ConnectResult>>) {
        let generation = self.last_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let (sender, result) = watch::channel(None);
        let slot = Arc::clone(&self.slot);
        let connecting = connect(
            self.transport.clone(),
            self.connect_timeout,
            Arc::clone(&self.established),
        );
        let task = tokio::spawn(async move {
            let outcome = connecting.await.map(|clients| Connection {
                generation,
                clients,
            });
            {
                let mut slot = lock(&slot);
                if matches!(&*slot, Slot::Connecting { generation: current, .. } if *current == generation)
                {
                    *slot = outcome
                        .clone()
                        .map_or(Slot::Idle, |connection| Slot::Ready(Box::new(connection)));
                }
            }
            sender.send_replace(Some(outcome));
        });
        let connecting = Slot::Connecting {
            generation,
            result: result.clone(),
            task: task.abort_handle(),
        };
        (connecting, result)
    }
}

impl Drop for ConnectionManager {
    fn drop(&mut self) {
        self.close();
    }
}

/// No code panics while it holds the lock, so a poisoned value is still consistent.
fn lock(slot: &Mutex<Slot>) -> MutexGuard<'_, Slot> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn connect(
    transport: CriTransport,
    connect_timeout: Duration,
    established: Arc<AtomicU64>,
) -> RuntimeResult<CriClients> {
    // The name is only a placeholder that HTTP/2 needs. It is never resolved.
    let channel = Endpoint::from_static("http://containerd.local")
        .connect_with_connector(transport.connector(connect_timeout, established))
        .await
        .map_err(|err| {
            connect_failure(&err)
                .cloned()
                .unwrap_or_else(|| RuntimeError::RuntimeUnavailable {
                    detail: root_cause(&err),
                })
        })?;
    Ok(CriClients {
        runtime: RuntimeServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_REPLY_BYTES)
            .max_encoding_message_size(MAX_REQUEST_BYTES),
        image: ImageServiceClient::new(channel)
            .max_decoding_message_size(MAX_REPLY_BYTES)
            .max_encoding_message_size(MAX_REQUEST_BYTES),
    })
}
