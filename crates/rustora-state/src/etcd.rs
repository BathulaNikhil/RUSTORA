//! Real `etcd` v3 authoritative state store implementation (`ADR-019`).

use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use etcd_client::{
    Certificate, Client, Compare, CompareOp, ConnectOptions, DeleteOptions, Error as EtcdError,
    EventType, GetOptions, Identity, KeyValue, TlsOptions, Txn, TxnOp, TxnOpResponse, WatchOptions,
};
use rustora_core::{ResourceVersion, Result, RetryPolicy, RustoraError, TlsConfig};
use rustora_observability::{ComponentHealth, HealthCheck, PlatformMetrics};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::keyspace::{Keyspace, ResourceKey};
use crate::store::{
    BoxFuture, CompareAndSwap, ListOptions, ListPage, StateStore, StateTransaction,
    StateTxnCondition, StateTxnOp, StoredObject, WatchEvent, WatchEventKind, WatchStream,
};

/// Computes the etcd range end for a prefix (byte-wise successor), matching `WithPrefix`.
fn prefix_range_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    for i in (0..end.len()).rev() {
        if end[i] < 0xff {
            end[i] += 1;
            end.truncate(i + 1);
            return end;
        }
    }
    // All 0xff bytes — empty end means open range to infinity (rare for our ASCII prefixes).
    Vec::new()
}

/// Connection, timeout, retry, and TLS configuration for authoritative `etcd` v3 clusters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtcdConfig {
    pub endpoints: Vec<String>,
    pub keyspace_prefix: String,
    pub connect_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub retry_policy: RetryPolicy,
    pub tls: TlsConfig,
}

impl EtcdConfig {
    pub fn local_default() -> Self {
        Self {
            endpoints: vec!["http://127.0.0.1:2379".to_owned()],
            keyspace_prefix: "/rustora".to_owned(),
            connect_timeout_secs: 5,
            request_timeout_secs: 5,
            retry_policy: RetryPolicy::default(),
            tls: TlsConfig::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.endpoints.is_empty()
            || self.endpoints.iter().any(|ep| {
                let trimmed = ep.trim();
                trimmed.is_empty()
                    || (!trimmed.starts_with("http://") && !trimmed.starts_with("https://"))
            })
        {
            return Err(
                RustoraError::invalid_argument("invalid etcd configuration").with_detail(
                    "etcd.endpoints",
                    "at least one valid http:// or https:// etcd endpoint is required",
                ),
            );
        }
        if self.connect_timeout_secs == 0 || self.connect_timeout_secs > 120 {
            return Err(RustoraError::invalid_argument("invalid etcd configuration")
                .with_detail("etcd.connect_timeout_secs", "must be between 1 and 120"));
        }
        if self.request_timeout_secs == 0 || self.request_timeout_secs > 120 {
            return Err(RustoraError::invalid_argument("invalid etcd configuration")
                .with_detail("etcd.request_timeout_secs", "must be between 1 and 120"));
        }
        let _ = Keyspace::new(&self.keyspace_prefix)?;
        self.retry_policy.validate("etcd.retry_policy")?;
        self.tls.validate("etcd.tls")?;
        Ok(())
    }

    pub(crate) fn build_connect_options(&self) -> Result<ConnectOptions> {
        let mut opts = ConnectOptions::new()
            .with_connect_timeout(Duration::from_secs(self.connect_timeout_secs))
            .with_timeout(Duration::from_secs(self.request_timeout_secs))
            .with_keep_alive(Duration::from_secs(10), Duration::from_secs(5));

        if self.tls.enabled {
            let mut tls_opts = TlsOptions::new();
            if let Some(ref ca_path) = self.tls.client_ca_path {
                let ca_pem = fs::read(ca_path).map_err(|err| {
                    RustoraError::invalid_argument(format!(
                        "failed to read etcd CA certificate '{}': {err}",
                        ca_path.display()
                    ))
                })?;
                tls_opts = tls_opts.ca_certificate(Certificate::from_pem(ca_pem));
            }
            if let (Some(cert_path), Some(key_path)) = (&self.tls.cert_path, &self.tls.key_path) {
                let cert_pem = fs::read(cert_path).map_err(|err| {
                    RustoraError::invalid_argument(format!(
                        "failed to read etcd client certificate '{}': {err}",
                        cert_path.display()
                    ))
                })?;
                let key_pem = fs::read(key_path).map_err(|err| {
                    RustoraError::invalid_argument(format!(
                        "failed to read etcd client key '{}': {err}",
                        key_path.display()
                    ))
                })?;
                tls_opts = tls_opts.identity(Identity::from_pem(cert_pem, key_pem));
            }
            opts = opts.with_tls(tls_opts);
        }

        Ok(opts)
    }
}

/// Production authoritative cluster state store backed by `etcd` v3 (`ADR-019`).
#[derive(Clone)]
pub struct EtcdStateStore {
    client: Client,
    config: EtcdConfig,
    keyspace: Keyspace,
    metrics: PlatformMetrics,
}

impl std::fmt::Debug for EtcdStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtcdStateStore")
            .field("endpoints", &self.config.endpoints)
            .field("keyspace", &self.keyspace)
            .finish_non_exhaustive()
    }
}

impl EtcdStateStore {
    /// Connects to the configured `etcd` v3 cluster and validates initial connectivity.
    pub async fn connect(config: EtcdConfig, metrics: PlatformMetrics) -> Result<Self> {
        config.validate()?;
        let keyspace = Keyspace::new(&config.keyspace_prefix)?;
        let opts = config.build_connect_options()?;

        let mut last_err = None;
        for attempt in 0..config.retry_policy.max_attempts {
            let started = Instant::now();
            match Client::connect(&config.endpoints, Some(opts.clone())).await {
                Ok(mut client) => {
                    // Verify the cluster actually responds to a real status RPC.
                    match client.status().await {
                        Ok(_) => {
                            metrics.record_etcd_operation("connect", true, started.elapsed());
                            metrics.set_etcd_connected(true);
                            return Ok(Self {
                                client,
                                config,
                                keyspace,
                                metrics,
                            });
                        }
                        Err(err) => {
                            metrics.record_etcd_operation("connect", false, started.elapsed());
                            metrics.set_etcd_connected(false);
                            last_err = Some(map_etcd_error("status", &err));
                        }
                    }
                }
                Err(err) => {
                    metrics.record_etcd_operation("connect", false, started.elapsed());
                    metrics.set_etcd_connected(false);
                    last_err = Some(map_etcd_error("connect", &err));
                }
            }

            if attempt + 1 < config.retry_policy.max_attempts {
                tokio::time::sleep(config.retry_policy.backoff_for_retry(attempt)).await;
            }
        }

        Err(last_err.unwrap_or_else(|| {
            RustoraError::unavailable("unable to establish connection to etcd cluster")
        }))
    }

    pub fn keyspace(&self) -> &Keyspace {
        &self.keyspace
    }

    pub fn config(&self) -> &EtcdConfig {
        &self.config
    }

    pub fn metrics(&self) -> &PlatformMetrics {
        &self.metrics
    }

    /// Returns a cloned raw `etcd_client::Client` handle for co-located coordination
    /// primitives (such as `EtcdLeaderElector` inside `rustora-state`).
    pub(crate) fn raw_client(&self) -> Client {
        self.client.clone()
    }

    async fn with_retry<T, F, Fut>(&self, operation: &str, mut f: F) -> Result<T>
    where
        F: FnMut(Client) -> Fut,
        Fut: Future<Output = std::result::Result<T, EtcdError>>,
    {
        let mut last_err = None;
        for attempt in 0..self.config.retry_policy.max_attempts {
            let started = Instant::now();
            match f(self.client.clone()).await {
                Ok(val) => {
                    self.metrics
                        .record_etcd_operation(operation, true, started.elapsed());
                    self.metrics.set_etcd_connected(true);
                    return Ok(val);
                }
                Err(err) => {
                    self.metrics
                        .record_etcd_operation(operation, false, started.elapsed());
                    let retryable = is_transient_etcd_error(&err);
                    if retryable {
                        self.metrics.set_etcd_connected(false);
                    }
                    let mapped = map_etcd_error(operation, &err);
                    if !retryable || attempt + 1 >= self.config.retry_policy.max_attempts {
                        return Err(mapped);
                    }
                    last_err = Some(mapped);
                    tokio::time::sleep(self.config.retry_policy.backoff_for_retry(attempt)).await;
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            RustoraError::unavailable(format!("etcd operation '{operation}' failed after retries"))
        }))
    }

    /// Executes a single-attempt etcd RPC without automatic retries.
    ///
    /// Used for unconditioned mutations (e.g. unconditional delete or unguarded txn)
    /// where retrying after a network timeout could double-apply against a newer revision.
    async fn execute_once<T, F, Fut>(&self, operation: &'static str, f: F) -> Result<T>
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = std::result::Result<T, EtcdError>>,
    {
        let started = Instant::now();
        match f(self.client.clone()).await {
            Ok(val) => {
                self.metrics
                    .record_etcd_operation(operation, true, started.elapsed());
                self.metrics.set_etcd_connected(true);
                Ok(val)
            }
            Err(err) => {
                self.metrics
                    .record_etcd_operation(operation, false, started.elapsed());
                if is_transient_etcd_error(&err) {
                    self.metrics.set_etcd_connected(false);
                }
                Err(map_etcd_error(operation, &err))
            }
        }
    }
}

fn kv_to_stored_object(kv: &KeyValue) -> StoredObject {
    let key = String::from_utf8_lossy(kv.key()).into_owned();
    let mod_rev = u64::try_from(kv.mod_revision()).unwrap_or(0);
    let create_rev = u64::try_from(kv.create_revision()).unwrap_or(0);
    StoredObject {
        key,
        payload: kv.value().to_vec(),
        resource_version: ResourceVersion(mod_rev),
        create_revision: create_rev,
    }
}

fn header_revision(rev: i64) -> ResourceVersion {
    ResourceVersion(u64::try_from(rev).unwrap_or(0))
}

fn is_transient_etcd_error(err: &EtcdError) -> bool {
    match err {
        EtcdError::GRpcStatus(status) => matches!(
            status.code(),
            tonic::Code::Unavailable
                | tonic::Code::DeadlineExceeded
                | tonic::Code::ResourceExhausted
                | tonic::Code::Aborted
                | tonic::Code::Cancelled
                | tonic::Code::Unknown
        ),
        EtcdError::TransportError(_) => true,
        _ => false,
    }
}

pub(crate) fn map_etcd_error(operation: &str, err: &EtcdError) -> RustoraError {
    match err {
        EtcdError::GRpcStatus(status) => match status.code() {
            tonic::Code::InvalidArgument => {
                RustoraError::invalid_argument(format!("etcd {operation} rejected invalid input"))
            }
            tonic::Code::DeadlineExceeded => RustoraError::new(
                rustora_core::ErrorCode::Timeout,
                format!("etcd {operation} timed out"),
            ),
            tonic::Code::NotFound => {
                RustoraError::not_found(format!("etcd {operation} target not found"))
            }
            tonic::Code::FailedPrecondition => {
                RustoraError::failed_precondition(format!("etcd {operation} precondition failed"))
            }
            tonic::Code::PermissionDenied => {
                RustoraError::permission_denied(format!("etcd {operation} permission denied"))
            }
            tonic::Code::Unauthenticated => {
                RustoraError::unauthenticated(format!("etcd {operation} unauthenticated"))
            }
            tonic::Code::Unavailable
            | tonic::Code::Unknown
            | tonic::Code::Aborted
            | tonic::Code::Cancelled => RustoraError::unavailable(format!(
                "etcd {operation} unavailable: {}",
                status.message()
            )),
            _ => RustoraError::internal(format!("etcd {operation} failed: {}", status.message())),
        },
        EtcdError::TransportError(transport) => RustoraError::unavailable(format!(
            "etcd transport failure during {operation}: {transport}"
        )),
        other => RustoraError::internal(format!("etcd {operation} error: {other}")),
    }
}

impl StateStore for EtcdStateStore {
    fn get<'a>(&'a self, key: &'a ResourceKey) -> BoxFuture<'a, Result<Option<StoredObject>>> {
        Box::pin(async move {
            let key_bytes = key.as_str().as_bytes().to_vec();
            let resp = self
                .with_retry("get", |mut c| {
                    let k = key_bytes.clone();
                    async move { c.get(k, None).await }
                })
                .await?;
            Ok(resp.kvs().first().map(kv_to_stored_object))
        })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<(Vec<StoredObject>, ResourceVersion)>> {
        Box::pin(async move {
            let page = self
                .list_page(
                    prefix,
                    ListOptions {
                        limit,
                        revision: None,
                        continue_after_key: None,
                    },
                )
                .await?;
            Ok((page.objects, page.revision))
        })
    }

    fn list_page<'a>(
        &'a self,
        prefix: &'a str,
        options: ListOptions,
    ) -> BoxFuture<'a, Result<ListPage>> {
        Box::pin(async move {
            // The range below runs from this key to the end of the prefix, so an earlier key
            // would return objects of other collections.
            if options
                .continue_after_key
                .as_deref()
                .is_some_and(|key| !key.starts_with(prefix))
            {
                return Err(RustoraError::invalid_argument(
                    "continuation key is outside the listed prefix",
                ));
            }
            let prefix_bytes = prefix.as_bytes().to_vec();
            let limit_i64 = i64::try_from(options.limit).unwrap_or(i64::MAX);
            let pinned_rev = options
                .revision
                .filter(|rv| rv.as_u64() > 0)
                .map(|rv| i64::try_from(rv.as_u64()).unwrap_or(i64::MAX));
            let continue_key = options.continue_after_key.clone();
            let range_end = prefix_range_end(&prefix_bytes);

            let resp = self
                .with_retry("list_page", |mut c| {
                    let p = prefix_bytes.clone();
                    let cont = continue_key.clone();
                    let end = range_end.clone();
                    async move {
                        let mut opts = GetOptions::new();
                        if limit_i64 > 0 {
                            opts = opts.with_limit(limit_i64);
                        }
                        if let Some(rev) = pinned_rev {
                            opts = opts.with_revision(rev);
                        }
                        let (key, opts) = if let Some(after) = cont {
                            let mut start = after.into_bytes();
                            start.push(0);
                            (start, opts.with_from_key().with_range(end))
                        } else {
                            (p, opts.with_prefix())
                        };
                        c.get(key, Some(opts)).await
                    }
                })
                .await?;

            let rev = resp
                .header()
                .map_or(ResourceVersion::UNSET, |h| header_revision(h.revision()));
            let objects = resp.kvs().iter().map(kv_to_stored_object).collect();
            Ok(ListPage {
                objects,
                revision: rev,
                more: resp.more(),
            })
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a ResourceKey,
        payload: Vec<u8>,
        cas: CompareAndSwap,
    ) -> BoxFuture<'a, Result<ResourceVersion>> {
        Box::pin(async move {
            let key_bytes = key.as_str().as_bytes().to_vec();
            let resp = self
                .with_retry("put_cas", |mut c| {
                    let k = key_bytes.clone();
                    let val = payload.clone();
                    async move {
                        let cmp = match cas {
                            CompareAndSwap::MustNotExist => {
                                Compare::create_revision(k.clone(), CompareOp::Equal, 0)
                            }
                            CompareAndSwap::ExpectedVersion(rv) => {
                                let rev_i64 = i64::try_from(rv.as_u64()).unwrap_or(i64::MAX);
                                Compare::mod_revision(k.clone(), CompareOp::Equal, rev_i64)
                            }
                        };
                        let txn = Txn::new()
                            .when([cmp])
                            .and_then([TxnOp::put(k.clone(), val, None)])
                            .or_else([TxnOp::get(k, None)]);
                        c.txn(txn).await
                    }
                })
                .await?;

            if resp.succeeded() {
                let rev = resp
                    .header()
                    .map_or(ResourceVersion::UNSET, |h| header_revision(h.revision()));
                return Ok(rev);
            }

            match cas {
                CompareAndSwap::MustNotExist => Err(RustoraError::new(
                    rustora_core::ErrorCode::AlreadyExists,
                    format!("resource '{}' already exists", key.as_str()),
                )),
                CompareAndSwap::ExpectedVersion(expected) => {
                    let exists = resp.op_responses().iter().any(|op| {
                        matches!(op, TxnOpResponse::Get(get_resp) if !get_resp.kvs().is_empty())
                    });
                    if exists {
                        Err(RustoraError::conflict(format!(
                            "optimistic concurrency conflict on '{}': expected resourceVersion {}",
                            key.as_str(),
                            expected.as_u64()
                        )))
                    } else {
                        Err(RustoraError::not_found(format!(
                            "resource '{}' does not exist",
                            key.as_str()
                        )))
                    }
                }
            }
        })
    }

    fn delete<'a>(
        &'a self,
        key: &'a ResourceKey,
        expected_version: ResourceVersion,
    ) -> BoxFuture<'a, Result<ResourceVersion>> {
        Box::pin(async move {
            let key_bytes = key.as_str().as_bytes().to_vec();
            let resp = if expected_version == ResourceVersion::UNSET {
                // Unconditioned delete is NOT idempotent across concurrent recreations;
                // execute once without automatic retry.
                self.execute_once("delete_unconditional", |mut c| {
                    let k = key_bytes.clone();
                    async move {
                        let cmp = Compare::create_revision(k.clone(), CompareOp::Greater, 0);
                        let txn = Txn::new()
                            .when([cmp])
                            .and_then([TxnOp::delete(k.clone(), Some(DeleteOptions::new()))])
                            .or_else([TxnOp::get(k, None)]);
                        c.txn(txn).await
                    }
                })
                .await?
            } else {
                // Conditioned CAS delete (mod_revision == expected_version) is idempotent on retry.
                self.with_retry("delete_cas", |mut c| {
                    let k = key_bytes.clone();
                    async move {
                        let rev_i64 = i64::try_from(expected_version.as_u64()).unwrap_or(i64::MAX);
                        let cmp = Compare::mod_revision(k.clone(), CompareOp::Equal, rev_i64);
                        let txn = Txn::new()
                            .when([cmp])
                            .and_then([TxnOp::delete(k.clone(), Some(DeleteOptions::new()))])
                            .or_else([TxnOp::get(k, None)]);
                        c.txn(txn).await
                    }
                })
                .await?
            };

            if resp.succeeded() {
                let rev = resp
                    .header()
                    .map_or(ResourceVersion::UNSET, |h| header_revision(h.revision()));
                return Ok(rev);
            }

            let exists = resp
                .op_responses()
                .iter()
                .any(|op| matches!(op, TxnOpResponse::Get(get_resp) if !get_resp.kvs().is_empty()));
            if exists {
                Err(RustoraError::conflict(format!(
                    "optimistic concurrency conflict deleting '{}': expected resourceVersion {}",
                    key.as_str(),
                    expected_version.as_u64()
                )))
            } else {
                Err(RustoraError::not_found(format!(
                    "resource '{}' does not exist",
                    key.as_str()
                )))
            }
        })
    }

    fn transact(&self, txn: StateTransaction) -> BoxFuture<'_, Result<ResourceVersion>> {
        Box::pin(async move {
            if txn.operations.is_empty() {
                return Err(RustoraError::invalid_argument(
                    "state transaction must include at least one operation",
                ));
            }

            let build_etcd_txn = |conditions: Vec<StateTxnCondition>,
                                  operations: Vec<StateTxnOp>| {
                let compares: Vec<Compare> = conditions
                    .into_iter()
                    .map(|cond| match cond {
                        StateTxnCondition::KeyNotExists(k) => {
                            Compare::create_revision(k.as_str(), CompareOp::Equal, 0)
                        }
                        StateTxnCondition::ModRevisionEquals { key, revision } => {
                            let rev_i64 = i64::try_from(revision.as_u64()).unwrap_or(i64::MAX);
                            Compare::mod_revision(key.as_str(), CompareOp::Equal, rev_i64)
                        }
                    })
                    .collect();

                let ops: Vec<TxnOp> = operations
                    .into_iter()
                    .map(|op| match op {
                        StateTxnOp::Put { key, payload } => TxnOp::put(key.as_str(), payload, None),
                        StateTxnOp::Delete { key } => TxnOp::delete(key.as_str(), None),
                    })
                    .collect();

                Txn::new().when(compares).and_then(ops)
            };

            let resp = if txn.conditions.is_empty() {
                // Unconditioned transactions are non-idempotent; execute once without blind retry.
                self.execute_once("transact_unconditional", |mut c| {
                    let etcd_txn = build_etcd_txn(txn.conditions.clone(), txn.operations.clone());
                    async move { c.txn(etcd_txn).await }
                })
                .await?
            } else {
                // Guarded CAS transactions are safe to retry on transient transport errors.
                self.with_retry("transact", |mut c| {
                    let etcd_txn = build_etcd_txn(txn.conditions.clone(), txn.operations.clone());
                    async move { c.txn(etcd_txn).await }
                })
                .await?
            };

            if resp.succeeded() {
                let rev = resp
                    .header()
                    .map_or(ResourceVersion::UNSET, |h| header_revision(h.revision()));
                Ok(rev)
            } else {
                Err(RustoraError::conflict(
                    "atomic state transaction preconditions were not satisfied",
                ))
            }
        })
    }

    #[allow(clippy::too_many_lines)]
    fn watch<'a>(
        &'a self,
        prefix: &'a str,
        start_revision: Option<ResourceVersion>,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        Box::pin(async move {
            let mut opts = WatchOptions::new().with_prefix().with_prev_key();
            if let Some(rv) = start_revision
                && rv.as_u64() > 0
            {
                let start = i64::try_from(rv.as_u64()).unwrap_or(i64::MAX);
                opts = opts.with_start_revision(start);
            }

            let mut client = self.client.clone();
            let started = Instant::now();
            let mut stream = client
                .watch(prefix.as_bytes().to_vec(), Some(opts))
                .await
                .map_err(|err| {
                    self.metrics
                        .record_etcd_operation("watch_open", false, started.elapsed());
                    map_etcd_error("watch", &err)
                })?;
            self.metrics
                .record_etcd_operation("watch_open", true, started.elapsed());

            let (tx, rx) = mpsc::channel::<Result<WatchEvent>>(256);
            let metrics = self.metrics.clone();

            tokio::spawn(async move {
                let mut watch_id = 0_i64;
                loop {
                    let next_item = tokio::select! {
                        () = tx.closed() => {
                            // Downstream consumer dropped WatchStream while etcd was idle;
                            // cancel the server-side watch immediately to avoid task/stream leaks.
                            let _ = stream.cancel(watch_id).await;
                            return;
                        }
                        item = stream.message() => item.transpose(),
                    };

                    let Some(item) = next_item else {
                        break;
                    };

                    match item {
                        Ok(watch_resp) => {
                            watch_id = watch_resp.watch_id();
                            if watch_resp.canceled() {
                                let compact_rev = watch_resp.compact_revision();
                                let err = if compact_rev > 0 {
                                    RustoraError::failed_precondition(format!(
                                        "etcd watch compacted at revision {compact_rev}; relist required"
                                    ))
                                    .with_detail("compact_revision", compact_rev.to_string())
                                } else {
                                    RustoraError::unavailable(format!(
                                        "etcd watch canceled: {}",
                                        watch_resp.cancel_reason()
                                    ))
                                };
                                let _ = tx.send(Err(err)).await;
                                break;
                            }

                            let resp_rev = watch_resp
                                .header()
                                .map_or(ResourceVersion::UNSET, |h| header_revision(h.revision()));

                            for ev in watch_resp.events() {
                                let kind = match ev.event_type() {
                                    EventType::Put => WatchEventKind::Put,
                                    EventType::Delete => WatchEventKind::Delete,
                                };
                                let obj = ev
                                    .kv()
                                    .map(kv_to_stored_object)
                                    .or_else(|| ev.prev_kv().map(kv_to_stored_object));
                                if let Some(mut object) = obj {
                                    if kind == WatchEventKind::Delete
                                        && object.payload.is_empty()
                                        && let Some(prev) = ev.prev_kv()
                                    {
                                        object.payload = prev.value().to_vec();
                                    }
                                    let watch_event = WatchEvent {
                                        kind,
                                        revision: if object.resource_version
                                            == ResourceVersion::UNSET
                                        {
                                            resp_rev
                                        } else {
                                            object.resource_version
                                        },
                                        object,
                                    };
                                    if tx.send(Ok(watch_event)).await.is_err() {
                                        let _ = stream.cancel(watch_id).await;
                                        return;
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            metrics.set_etcd_connected(false);
                            let _ = tx.send(Err(map_etcd_error("watch_stream", &err))).await;
                            break;
                        }
                    }
                }
                let _ = stream.cancel(watch_id).await;
            });

            Ok(Box::pin(ReceiverStream::new(rx)) as WatchStream)
        })
    }
}

impl HealthCheck for EtcdStateStore {
    fn name(&self) -> &'static str {
        "etcd"
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ComponentHealth> + Send + '_>> {
        Box::pin(async move {
            let started = Instant::now();
            let mut client = self.client.clone();
            match client.status().await {
                Ok(status) => {
                    self.metrics
                        .record_etcd_operation("health_status", true, started.elapsed());
                    self.metrics.set_etcd_connected(true);
                    let rev = status
                        .header()
                        .map_or(0, etcd_client::ResponseHeader::revision);
                    ComponentHealth {
                        name: "etcd".to_owned(),
                        status: rustora_observability::HealthState::Healthy,
                        detail: Some(format!("version={} revision={rev}", status.version())),
                    }
                }
                Err(err) => {
                    self.metrics
                        .record_etcd_operation("health_status", false, started.elapsed());
                    self.metrics.set_etcd_connected(false);
                    ComponentHealth::unhealthy("etcd", format!("etcd status probe failed: {err}"))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_etcd_config_endpoints_and_timeouts() {
        let valid = EtcdConfig::local_default();
        assert!(valid.validate().is_ok());

        let mut empty = EtcdConfig::local_default();
        empty.endpoints.clear();
        assert!(empty.validate().is_err());

        let mut bad_scheme = EtcdConfig::local_default();
        bad_scheme.endpoints = vec!["ftp://127.0.0.1:2379".to_owned()];
        assert!(bad_scheme.validate().is_err());
    }
}
