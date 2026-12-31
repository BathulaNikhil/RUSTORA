//! Runs every CRI call with one deadline, bounded concurrency, prompt cancellation and safe
//! retries (`G2E-DEC-21`, `G2E-DEC-22`).

use std::future::Future;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use prost::Message;
use rustora_core::RetryPolicy;
use tokio::sync::{Semaphore, SemaphorePermit, watch};
use tokio::time::Instant;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::{Code, Request, Response, Status};
use tonic_prost::{ProstDecoder, ProstEncoder};

use super::config::RuntimeConfig;
use super::connection::{ConnectionManager, CriClients, MAX_REQUEST_BYTES};
use super::error_map::{connect_failure, is_local, map_status};
use super::operation::{PermitClass, RetryClass, RuntimeOperation};
use super::sanitize::Redactor;
use super::transport::CriTransport;
use crate::error::{RuntimeError, RuntimeResult};

/// The runtime is told a slightly later deadline, so the adapter's own timer always decides.
const REMOTE_DEADLINE_MARGIN: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub(crate) struct CallExecutor {
    connections: ConnectionManager,
    probes: Semaphore,
    pulls: Semaphore,
    general: Semaphore,
    queue_timeout: Duration,
    retry_policy: RetryPolicy,
    shutdown: watch::Sender<bool>,
}

/// What a call needs to send its request once.
#[derive(Debug)]
pub(crate) struct Attempt {
    pub(crate) clients: CriClients,
    remote_timeout: Duration,
}

impl Attempt {
    /// Builds the request. One that is too large is refused here, before anything is sent.
    pub(crate) fn request<T: Message>(&self, message: T) -> Result<Request<T>, Status> {
        if message.encoded_len() > MAX_REQUEST_BYTES {
            return Err(Status::resource_exhausted(format!(
                "the request is larger than {MAX_REQUEST_BYTES} bytes"
            )));
        }
        let mut request = Request::new(message);
        request.set_timeout(self.remote_timeout);
        Ok(request)
    }
}

/// Why the adapter stopped waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interrupt {
    Shutdown,
    Deadline,
}

impl Interrupt {
    const fn error(self) -> RuntimeError {
        match self {
            Self::Shutdown => RuntimeError::Cancelled,
            Self::Deadline => RuntimeError::DeadlineExceeded,
        }
    }
}

struct Failure {
    error: RuntimeError,
    retry: bool,
}

impl Failure {
    const fn permanent(error: RuntimeError) -> Self {
        Self {
            error,
            retry: false,
        }
    }

    /// The connection could not be opened, so the request was not sent.
    fn not_connected(error: RuntimeError) -> Self {
        let retry = matches!(
            error,
            RuntimeError::RuntimeUnavailable { .. }
                | RuntimeError::ConnectionTimeout
                | RuntimeError::SocketMissing { .. }
        );
        Self { error, retry }
    }

    fn answered(operation: RuntimeOperation, error: RuntimeError) -> Self {
        let retry = match operation.retry_class() {
            RetryClass::ReadOnly => matches!(error, RuntimeError::RuntimeUnavailable { .. }),
            RetryClass::Pull => matches!(
                error,
                RuntimeError::RuntimeUnavailable { .. } | RuntimeError::RegistryUnavailable { .. }
            ),
            RetryClass::ConnectOnly => false,
        };
        Self { error, retry }
    }
}

impl CallExecutor {
    pub(crate) fn new(config: &RuntimeConfig, transport: CriTransport) -> Self {
        Self {
            connections: ConnectionManager::new(transport, config.connect_timeout),
            probes: Semaphore::new(1),
            pulls: Semaphore::new(config.max_concurrent_pulls),
            general: Semaphore::new(config.max_concurrent_operations),
            queue_timeout: config.queue_timeout,
            retry_policy: config.retry_policy.clone(),
            shutdown: watch::Sender::new(false),
        }
    }

    pub(crate) const fn connections(&self) -> &ConnectionManager {
        &self.connections
    }

    pub(crate) fn is_shut_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Ends queued, waiting and running calls and refuses new ones. Containers keep running.
    pub(crate) fn shutdown(&self) {
        self.shutdown.send_replace(true);
        for limit in [&self.probes, &self.pulls, &self.general] {
            limit.close();
        }
        self.connections.close();
    }

    /// Performs one operation. `deadline` covers everything: the queue, connecting, all
    /// attempts, the pauses between them and the call itself. `send` runs once per attempt.
    /// `subject` names the object of the call in errors.
    pub(crate) async fn run<T, F, Fut>(
        &self,
        operation: RuntimeOperation,
        subject: &str,
        deadline: Instant,
        send: F,
    ) -> RuntimeResult<T>
    where
        F: Fn(Attempt) -> Fut,
        Fut: Future<Output = Result<Response<T>, Status>>,
    {
        self.run_with_secrets(operation, subject, deadline, &Redactor::default(), send)
            .await
    }

    /// Like [`run`](Self::run) for a request that carries secrets. `redactor` knows them and
    /// removes them from the text of every error.
    pub(crate) async fn run_with_secrets<T, F, Fut>(
        &self,
        operation: RuntimeOperation,
        subject: &str,
        deadline: Instant,
        redactor: &Redactor,
        send: F,
    ) -> RuntimeResult<T>
    where
        F: Fn(Attempt) -> Fut,
        Fut: Future<Output = Result<Response<T>, Status>>,
    {
        let _permit = self.acquire(operation, deadline).await?;
        let mut retries = 0;
        loop {
            let attempt = self.attempt(operation, subject, deadline, redactor, &send);
            let failure = match attempt.await {
                Ok(reply) => return Ok(reply),
                Err(failure) => failure,
            };
            if !failure.retry || retries + 1 >= self.retry_policy.max_attempts {
                return Err(failure.error);
            }
            let delay = jittered(
                self.retry_policy.backoff_for_retry(retries),
                random_sample(),
            );
            // Waiting for a deadline that leaves no time to try again would hide the cause.
            if Instant::now() + delay >= deadline {
                return Err(failure.error);
            }
            retries += 1;
            tracing::debug!(
                %operation,
                category = failure.error.category(),
                retries,
                "retrying a container runtime call"
            );
            self.wait(deadline, tokio::time::sleep(delay))
                .await
                .map_err(Interrupt::error)?;
        }
    }

    /// Waits for local preparation work, which has sent nothing, within the same limits.
    pub(crate) async fn wait_locally<T>(
        &self,
        deadline: Instant,
        work: impl Future<Output = T>,
    ) -> RuntimeResult<T> {
        self.wait(deadline, work).await.map_err(Interrupt::error)
    }

    async fn acquire(
        &self,
        operation: RuntimeOperation,
        deadline: Instant,
    ) -> RuntimeResult<SemaphorePermit<'_>> {
        let limit = match operation.permit_class() {
            PermitClass::Probe => &self.probes,
            PermitClass::Pull => &self.pulls,
            PermitClass::General => &self.general,
        };
        let queue_deadline = Instant::now() + self.queue_timeout;
        match self
            .wait(deadline.min(queue_deadline), limit.acquire())
            .await
        {
            Ok(permit) => permit.map_err(|_closed| RuntimeError::Cancelled),
            Err(Interrupt::Deadline) if queue_deadline < deadline => {
                Err(RuntimeError::ResourceExhausted {
                    detail: "too many container runtime operations are in progress".to_owned(),
                })
            }
            Err(interrupt) => Err(interrupt.error()),
        }
    }

    async fn attempt<T, F, Fut>(
        &self,
        operation: RuntimeOperation,
        subject: &str,
        deadline: Instant,
        redactor: &Redactor,
        send: &F,
    ) -> Result<T, Failure>
    where
        F: Fn(Attempt) -> Fut,
        Fut: Future<Output = Result<Response<T>, Status>>,
    {
        let connection = self
            .wait(deadline, self.connections.get())
            .await
            .map_err(|interrupt| Failure::permanent(interrupt.error()))?
            .map_err(Failure::not_connected)?;

        let gate = Arc::new(SendGate::default());
        let remaining = deadline.saturating_duration_since(Instant::now());
        // Boxed because the futures of the generated client are very large.
        let call = Box::pin(SEND_GATE.scope(
            Arc::clone(&gate),
            send(Attempt {
                clients: connection.clients,
                remote_timeout: remaining + REMOTE_DEADLINE_MARGIN,
            }),
        ));
        let outcome = self.wait(deadline, call).await;
        let unknown_outcome = || RuntimeError::OutcomeUnknown {
            operation,
            subject: subject.to_owned(),
        };
        let status = match outcome {
            Ok(Ok(response)) => return Ok(response.into_inner()),
            Ok(Err(status)) => status,
            Err(interrupt) => {
                // The runtime may hang. A long pull says nothing about the connection.
                if interrupt == Interrupt::Deadline && operation != RuntimeOperation::PullImage {
                    self.connections.invalidate(connection.generation);
                }
                let never_sent = gate.revoke();
                return Err(Failure::permanent(
                    if never_sent || !operation.has_unknown_outcome() {
                        interrupt.error()
                    } else {
                        unknown_outcome()
                    },
                ));
            }
        };

        if let Some(error) = connect_failure(&status) {
            self.connections.invalidate(connection.generation);
            return Err(Failure::not_connected(error.clone()));
        }
        let never_sent = gate.revoke();
        let error = if never_sent && status.code() == Code::Unknown && !is_local(&status) {
            // The generated client reports a channel that has shut down like this.
            RuntimeError::RuntimeUnavailable {
                detail: "the connection was closed".to_owned(),
            }
        } else {
            map_status(operation, subject, &status, redactor)
        };
        if matches!(error, RuntimeError::RuntimeUnavailable { .. }) {
            self.connections.invalidate(connection.generation);
        }
        if !never_sent
            && operation.has_unknown_outcome()
            && (is_inconclusive(&status) || gate.reply_was_undecodable())
        {
            return Err(Failure::permanent(unknown_outcome()));
        }
        Err(Failure::answered(operation, error))
    }

    /// Waits for `work`, but not past the deadline or the shutdown. Does not start `work` if
    /// either has already happened.
    async fn wait<T>(
        &self,
        deadline: Instant,
        work: impl Future<Output = T>,
    ) -> Result<T, Interrupt> {
        let mut shutdown = self.shutdown.subscribe();
        if *shutdown.borrow() {
            return Err(Interrupt::Shutdown);
        }
        if Instant::now() >= deadline {
            return Err(Interrupt::Deadline);
        }
        tokio::select! {
            biased;
            value = work => Ok(value),
            _ = shutdown.wait_for(|stopped| *stopped) => Err(Interrupt::Shutdown),
            () = tokio::time::sleep_until(deadline) => Err(Interrupt::Deadline),
        }
    }
}

/// True when the status does not say whether the runtime made the change.
fn is_inconclusive(status: &Status) -> bool {
    is_local(status)
        || matches!(
            status.code(),
            // `OutOfRange`: the reply was too large to read.
            Code::Unavailable | Code::Cancelled | Code::DeadlineExceeded | Code::OutOfRange
        )
}

/// Spreads retries over the upper half of `base`. `sample` is any random number.
fn jittered(base: Duration, sample: u64) -> Duration {
    let full = u64::try_from(base.as_nanos()).unwrap_or(u64::MAX);
    let half = full / 2;
    Duration::from_nanos(half + sample % (full - half + 1))
}

/// Random enough to spread load. Not for security.
fn random_sample() -> u64 {
    RandomState::new().build_hasher().finish()
}

const PENDING: u8 = 0;
const SENT: u8 = 1;
const REVOKED: u8 = 2;

tokio::task_local! {
    /// The gate of the call that the current task is making.
    static SEND_GATE: Arc<SendGate>;
}

/// Decides between "the request was sent" and "the caller gave up". Exactly one of them wins,
/// so a caller that gave up first knows that the runtime never got the request.
#[derive(Debug, Default)]
struct SendGate {
    state: AtomicU8,
    undecodable_reply: AtomicBool,
}

impl SendGate {
    /// Called when the message is about to be written. False: it must not be sent any more.
    fn pass(&self) -> bool {
        self.state
            .compare_exchange(PENDING, SENT, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Prevents sending. True if the message was not written and now never will be.
    fn revoke(&self) -> bool {
        self.state
            .compare_exchange(PENDING, REVOKED, Ordering::AcqRel, Ordering::Acquire)
            .map_or_else(|state| state == REVOKED, |_| true)
    }

    fn reply_was_undecodable(&self) -> bool {
        self.undecodable_reply.load(Ordering::Acquire)
    }
}

/// The protobuf codec of the generated clients, set in `build.rs`. It connects each message
/// to the [`SendGate`] of its call. Without one, as in the mock server, it adds nothing.
#[derive(Debug)]
pub(crate) struct GatedCodec<T, U> {
    gate: Option<Arc<SendGate>>,
    messages: PhantomData<(T, U)>,
}

impl<T, U> Default for GatedCodec<T, U> {
    fn default() -> Self {
        Self {
            gate: SEND_GATE.try_with(Arc::clone).ok(),
            messages: PhantomData,
        }
    }
}

impl<T, U> Codec for GatedCodec<T, U>
where
    T: Message + Send + 'static,
    U: Message + Default + Send + 'static,
{
    type Encode = T;
    type Decode = U;
    type Encoder = GatedEncoder<T>;
    type Decoder = GatedDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        GatedEncoder {
            gate: self.gate.clone(),
            inner: ProstEncoder::default(),
        }
    }

    fn decoder(&mut self) -> Self::Decoder {
        GatedDecoder {
            gate: self.gate.clone(),
            inner: ProstDecoder::default(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct GatedEncoder<T> {
    gate: Option<Arc<SendGate>>,
    inner: ProstEncoder<T>,
}

impl<T: Message> Encoder for GatedEncoder<T> {
    type Item = T;
    type Error = Status;

    fn encode(&mut self, item: T, buffer: &mut EncodeBuf<'_>) -> Result<(), Status> {
        if self.gate.as_ref().is_some_and(|gate| !gate.pass()) {
            return Err(Status::cancelled("the caller gave up"));
        }
        self.inner.encode(item, buffer)
    }
}

#[derive(Debug)]
pub(crate) struct GatedDecoder<U> {
    gate: Option<Arc<SendGate>>,
    inner: ProstDecoder<U>,
}

impl<U: Message + Default> Decoder for GatedDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, buffer: &mut DecodeBuf<'_>) -> Result<Option<U>, Status> {
        self.inner.decode(buffer).inspect_err(|_| {
            if let Some(gate) = &self.gate {
                gate.undecodable_reply.store(true, Ordering::Release);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_between_half_and_full() {
        for base in [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_millis(50),
            Duration::from_secs(2),
        ] {
            for sample in [0, 1, 7, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
                let delay = jittered(base, sample);
                assert!(delay >= base / 2 && delay <= base, "{base:?} {sample}");
            }
        }
        let base = Duration::from_nanos(10);
        assert_eq!(jittered(base, 0), Duration::from_nanos(5));
        assert_eq!(jittered(base, 5), base);
        assert_ne!(random_sample(), random_sample());
    }

    #[test]
    fn only_one_side_of_the_gate_wins() {
        let sent = SendGate::default();
        assert!(sent.pass());
        assert!(!sent.revoke());

        let revoked = SendGate::default();
        assert!(revoked.revoke());
        assert!(!revoked.pass());
        assert!(revoked.revoke());
    }
}
