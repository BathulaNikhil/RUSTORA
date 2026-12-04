//! etcd lease-backed leader election with split-brain fencing (`ADR-019`).

use std::time::{Duration, Instant};

use etcd_client::{
    Client, Compare, CompareOp, EventType, PutOptions, Txn, TxnOp, TxnOpResponse, WatchOptions,
};
use jiff::Timestamp;
use rustora_core::{Result, RustoraError, validate_dns_label, validate_dns_subdomain};
use rustora_observability::PlatformMetrics;
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::etcd::{EtcdStateStore, map_etcd_error};
use crate::keyspace::Keyspace;

/// Configuration for a control-plane leader election group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaderElectionConfig {
    /// Logical election lock name (e.g., `"control-plane"`).
    pub election_name: String,
    /// Unique identifier for this control-plane instance (e.g., hostname + UUID).
    pub instance_id: String,
    /// etcd lease TTL in seconds (must be >= 2; production default >= 10).
    pub lease_ttl_secs: i64,
    /// Keyspace root prefix matching the authoritative etcd store.
    pub keyspace_prefix: String,
}

impl LeaderElectionConfig {
    pub fn new(election_name: impl Into<String>, instance_id: impl Into<String>) -> Self {
        Self {
            election_name: election_name.into(),
            instance_id: instance_id.into(),
            lease_ttl_secs: 10,
            keyspace_prefix: "/rustora".to_owned(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_dns_label(&self.election_name, "election.election_name")?;
        validate_dns_subdomain(&self.instance_id, "election.instance_id")?;
        if self.lease_ttl_secs < 2 || self.lease_ttl_secs > 300 {
            return Err(
                RustoraError::invalid_argument("invalid leader election configuration")
                    .with_detail(
                        "election.lease_ttl_secs",
                        "must be between 2 and 300 seconds",
                    ),
            );
        }
        let _ = Keyspace::new(&self.keyspace_prefix)?;
        Ok(())
    }

    pub fn election_key(&self) -> Result<String> {
        let ks = Keyspace::new(&self.keyspace_prefix)?;
        let rk = ks.resource_key(
            "coordination.rustora.io",
            "leaders",
            None,
            &self.election_name,
        )?;
        Ok(rk.as_str().to_owned())
    }
}

/// Durable record persisted in etcd under the leader election key while a lease is held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaderRecord {
    pub holder_id: String,
    pub lease_id: i64,
    pub acquired_at: Timestamp,
}

/// Observable leadership status for a control-plane instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeadershipState {
    pub election_name: String,
    pub instance_id: String,
    pub is_leader: bool,
    pub current_leader_id: Option<String>,
    pub lease_id: i64,
    /// Monotonic etcd revision fencing token while `is_leader == true` (0 when follower).
    pub fencing_revision: u64,
}

impl LeadershipState {
    fn follower(election_name: &str, instance_id: &str, current_leader_id: Option<String>) -> Self {
        Self {
            election_name: election_name.to_owned(),
            instance_id: instance_id.to_owned(),
            is_leader: false,
            current_leader_id,
            lease_id: 0,
            fencing_revision: 0,
        }
    }
}

/// Running handle to an etcd lease-backed leader election loop.
#[derive(Debug)]
pub struct LeaderElectionHandle {
    state_rx: watch::Receiver<LeadershipState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl LeaderElectionHandle {
    pub fn state(&self) -> LeadershipState {
        self.state_rx.borrow().clone()
    }

    pub fn is_leader(&self) -> bool {
        self.state_rx.borrow().is_leader
    }

    /// Returns the monotonic etcd fencing revision if this instance is currently the active leader.
    pub fn fencing_token(&self) -> Option<u64> {
        let st = self.state_rx.borrow();
        if st.is_leader && st.fencing_revision > 0 {
            Some(st.fencing_revision)
        } else {
            None
        }
    }

    /// Fails closed unless this instance currently holds an active leader lease and
    /// returns the monotonic fencing token that must be validated on state mutations.
    pub fn require_leader(&self) -> Result<u64> {
        self.fencing_token().ok_or_else(|| {
            RustoraError::failed_precondition(
                "leader-only operation rejected: this instance does not hold an active leader lease",
            )
        })
    }

    pub fn subscribe(&self) -> watch::Receiver<LeadershipState> {
        self.state_rx.clone()
    }

    /// Gracefully abdicates leadership (revoking the active etcd lease immediately)
    /// and awaits clean termination of the election supervision task.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LeaderElectionHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Entrypoint for starting etcd lease-backed leader election (`ADR-019`).
#[derive(Debug, Clone, Copy)]
pub struct LeaderElector;

impl LeaderElector {
    pub fn start(
        store: &EtcdStateStore,
        config: LeaderElectionConfig,
    ) -> Result<LeaderElectionHandle> {
        config.validate()?;
        let election_key = config.election_key()?;
        let initial_state =
            LeadershipState::follower(&config.election_name, &config.instance_id, None);
        let (state_tx, state_rx) = watch::channel(initial_state);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let client = store.raw_client();
        let metrics = store.metrics().clone();

        let task = tokio::spawn(run_election_loop(
            client,
            config,
            election_key,
            metrics,
            state_tx,
            shutdown_rx,
        ));

        Ok(LeaderElectionHandle {
            state_rx,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }
}

#[allow(clippy::too_many_lines)]
async fn run_election_loop(
    mut client: Client,
    config: LeaderElectionConfig,
    election_key: String,
    metrics: PlatformMetrics,
    state_tx: watch::Sender<LeadershipState>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    let renew_interval = Duration::from_millis(
        u64::try_from(config.lease_ttl_secs)
            .unwrap_or(10)
            .saturating_mul(1_000)
            / 3,
    )
    .max(Duration::from_millis(250));

    loop {
        // Exit immediately if shutdown was already requested.
        if shutdown_rx.try_recv().is_ok() {
            break;
        }

        // 1. Grant a candidate lease.
        // Anchor local lease deadline BEFORE sending lease_grant so slow network/etcd
        // RTT across lease_grant + election txn can never overshoot the true server TTL.
        let lease_granted_at = tokio::time::Instant::now();
        let (lease_id, granted_ttl) = match client.lease_grant(config.lease_ttl_secs, None).await {
            Ok(resp) => (resp.id(), resp.ttl()),
            Err(err) => {
                tracing::warn!(
                    election = %config.election_name,
                    instance = %config.instance_id,
                    error = %map_etcd_error("lease_grant", &err),
                    "failed to grant etcd lease for leader election; retrying"
                );
                metrics.set_leader_active(false);
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue,
                }
            }
        };

        let record = LeaderRecord {
            holder_id: config.instance_id.clone(),
            lease_id,
            acquired_at: Timestamp::now(),
        };
        let payload = match serde_json::to_vec(&record) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::error!(error = %err, "failed to serialize LeaderRecord");
                let _ = client.lease_revoke(lease_id).await;
                break;
            }
        };

        // 2. Atomic CAS transaction: acquire key only if create_revision == 0.
        let txn = Txn::new()
            .when([Compare::create_revision(
                election_key.as_str(),
                CompareOp::Equal,
                0,
            )])
            .and_then([TxnOp::put(
                election_key.as_str(),
                payload,
                Some(PutOptions::new().with_lease(lease_id)),
            )])
            .or_else([TxnOp::get(election_key.as_str(), None)]);

        let started = Instant::now();
        let txn_resp = match client.txn(txn).await {
            Ok(resp) => {
                metrics.record_etcd_operation("election_acquire", true, started.elapsed());
                resp
            }
            Err(err) => {
                metrics.record_etcd_operation("election_acquire", false, started.elapsed());
                let _ = client.lease_revoke(lease_id).await;
                tracing::warn!(
                    election = %config.election_name,
                    instance = %config.instance_id,
                    error = %map_etcd_error("election_txn", &err),
                    "leader election transaction failed; retrying"
                );
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue,
                }
            }
        };

        if txn_resp.succeeded() {
            // Verify the lease still has remaining local safety margin before declaring leadership.
            let initial_deadline = lease_granted_at + conservative_lease_duration(granted_ttl);
            if tokio::time::Instant::now() >= initial_deadline {
                tracing::warn!(
                    election = %config.election_name,
                    instance = %config.instance_id,
                    lease_id,
                    "election transaction exceeded local lease safety deadline; revoking lease without assuming leadership"
                );
                metrics.set_leader_active(false);
                let _ = client.lease_revoke(lease_id).await;
                continue;
            }

            // Acquired leadership!
            let fencing_rev = txn_resp
                .header()
                .map_or(0, |h| u64::try_from(h.revision()).unwrap_or(0));

            let leader_state = LeadershipState {
                election_name: config.election_name.clone(),
                instance_id: config.instance_id.clone(),
                is_leader: true,
                current_leader_id: Some(config.instance_id.clone()),
                lease_id,
                fencing_revision: fencing_rev,
            };
            let _ = state_tx.send(leader_state);
            metrics.set_leader_active(true);
            metrics.record_leader_transition("acquired");

            tracing::info!(
                election = %config.election_name,
                instance = %config.instance_id,
                lease_id,
                fencing_revision = fencing_rev,
                "acquired control-plane leadership"
            );

            let abdicated = maintain_leadership(
                &mut client,
                &config,
                &election_key,
                lease_id,
                fencing_rev,
                initial_deadline,
                renew_interval,
                &metrics,
                &mut shutdown_rx,
            )
            .await;

            // Immediately drop local leadership flag before revoking/retrying (split-brain safety).
            metrics.set_leader_active(false);
            let _ = state_tx.send(LeadershipState::follower(
                &config.election_name,
                &config.instance_id,
                None,
            ));

            if abdicated {
                let _ = client.lease_revoke(lease_id).await;
                metrics.record_leader_transition("abdicated");
                tracing::info!(
                    election = %config.election_name,
                    instance = %config.instance_id,
                    lease_id,
                    "gracefully abdicated leadership and revoked lease"
                );
                break;
            }

            metrics.record_leader_transition("lost");
            let _ = client.lease_revoke(lease_id).await;
            tracing::warn!(
                election = %config.election_name,
                instance = %config.instance_id,
                lease_id,
                "lost control-plane leadership; returning to follower mode"
            );
        } else {
            // Another instance holds the lease — revoke our unused candidate lease.
            let _ = client.lease_revoke(lease_id).await;

            let (current_holder, observed_rev) = extract_current_holder(&txn_resp);
            let _ = state_tx.send(LeadershipState::follower(
                &config.election_name,
                &config.instance_id,
                current_holder.clone(),
            ));
            metrics.set_leader_active(false);

            tracing::debug!(
                election = %config.election_name,
                instance = %config.instance_id,
                current_leader = ?current_holder,
                "operating in follower mode; watching leader key"
            );

            let should_exit =
                wait_for_leader_release(&mut client, &election_key, observed_rev, &mut shutdown_rx)
                    .await;
            if should_exit {
                break;
            }
        }
    }

    metrics.set_leader_active(false);
    let _ = state_tx.send(LeadershipState::follower(
        &config.election_name,
        &config.instance_id,
        None,
    ));
}

/// Computes a conservative local leadership deadline strictly shorter than the
/// server-side etcd lease TTL so the local node always steps down BEFORE etcd can
/// expire the lease and elect a successor (split-brain prevention under network partitions).
fn conservative_lease_duration(ttl_secs: i64) -> Duration {
    let raw_ms = u64::try_from(ttl_secs).unwrap_or(1).saturating_mul(1_000);
    // Reserve at least 500ms (or 25% of TTL for short leases) for clock drift & cancel latency.
    let margin_ms = (raw_ms / 4).max(500).min(raw_ms.saturating_sub(250));
    Duration::from_millis(raw_ms.saturating_sub(margin_ms).max(250))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn maintain_leadership(
    client: &mut Client,
    config: &LeaderElectionConfig,
    election_key: &str,
    lease_id: i64,
    fencing_rev: u64,
    initial_deadline: tokio::time::Instant,
    renew_interval: Duration,
    metrics: &PlatformMetrics,
    shutdown_rx: &mut oneshot::Receiver<()>,
) -> bool {
    let mut lease_deadline = initial_deadline;

    let Ok(Ok((mut keeper, mut ka_stream))) =
        tokio::time::timeout_at(lease_deadline, client.lease_keep_alive(lease_id)).await
    else {
        metrics.record_leader_lease_renewal(false);
        return false;
    };

    let watch_start = i64::try_from(fencing_rev.saturating_add(1)).unwrap_or(1);
    let Ok(Ok(mut watch_stream)) = tokio::time::timeout_at(
        lease_deadline,
        client.watch(
            election_key.as_bytes().to_vec(),
            Some(WatchOptions::new().with_start_revision(watch_start)),
        ),
    )
    .await
    else {
        return false;
    };

    let mut watch_id = 0_i64;
    let mut ticker = tokio::time::interval(renew_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut *shutdown_rx => {
                let _ = watch_stream.cancel(watch_id).await;
                return true;
            }
            () = tokio::time::sleep_until(lease_deadline) => {
                tracing::error!(
                    election = %config.election_name,
                    instance = %config.instance_id,
                    lease_id,
                    "local leader lease deadline expired before keep-alive confirmation; stepping down immediately to prevent split-brain"
                );
                metrics.record_leader_lease_renewal(false);
                let _ = watch_stream.cancel(watch_id).await;
                return false;
            }
            _ = ticker.tick() => {
                let send_res = tokio::time::timeout_at(lease_deadline, keeper.keep_alive()).await;
                if !matches!(send_res, Ok(Ok(()))) {
                    metrics.record_leader_lease_renewal(false);
                    let _ = watch_stream.cancel(watch_id).await;
                    return false;
                }
                match tokio::time::timeout_at(lease_deadline, ka_stream.message()).await {
                    Ok(Ok(Some(resp))) if resp.ttl() > 0 => {
                        lease_deadline =
                            tokio::time::Instant::now() + conservative_lease_duration(resp.ttl());
                        metrics.record_leader_lease_renewal(true);
                    }
                    _ => {
                        metrics.record_leader_lease_renewal(false);
                        let _ = watch_stream.cancel(watch_id).await;
                        return false;
                    }
                }
            }
            msg = watch_stream.message() => {
                if let Ok(Some(resp)) = msg {
                    watch_id = resp.watch_id();
                    if resp.canceled() {
                        let _ = watch_stream.cancel(watch_id).await;
                        return false;
                    }
                    for ev in resp.events() {
                        if ev.event_type() == EventType::Delete {
                            tracing::warn!(
                                election = %config.election_name,
                                instance = %config.instance_id,
                                "leader key deleted externally; stepping down immediately"
                            );
                            let _ = watch_stream.cancel(watch_id).await;
                            return false;
                        }
                        if let Some(kv) = ev.kv()
                            && let Ok(rec) = serde_json::from_slice::<LeaderRecord>(kv.value())
                            && rec.holder_id != config.instance_id
                        {
                            tracing::warn!(
                                election = %config.election_name,
                                instance = %config.instance_id,
                                new_holder = %rec.holder_id,
                                "leadership taken by another instance; stepping down immediately"
                            );
                            let _ = watch_stream.cancel(watch_id).await;
                            return false;
                        }
                    }
                } else {
                    let _ = watch_stream.cancel(watch_id).await;
                    return false;
                }
            }
        }
    }
}

async fn wait_for_leader_release(
    client: &mut Client,
    election_key: &str,
    observed_rev: i64,
    shutdown_rx: &mut oneshot::Receiver<()>,
) -> bool {
    let mut opts = WatchOptions::new();
    if observed_rev > 0 {
        opts = opts.with_start_revision(observed_rev + 1);
    }

    let Ok(mut stream) = client
        .watch(election_key.as_bytes().to_vec(), Some(opts))
        .await
    else {
        tokio::select! {
            _ = &mut *shutdown_rx => return true,
            () = tokio::time::sleep(Duration::from_millis(300)) => return false,
        }
    };

    let mut watch_id = 0_i64;
    loop {
        tokio::select! {
            _ = &mut *shutdown_rx => {
                let _ = stream.cancel(watch_id).await;
                return true;
            }
            msg = stream.message() => {
                if let Ok(Some(resp)) = msg {
                    watch_id = resp.watch_id();
                    if resp.canceled() {
                        let _ = stream.cancel(watch_id).await;
                        return false;
                    }
                    if resp.events().iter().any(|e| e.event_type() == EventType::Delete) {
                        let _ = stream.cancel(watch_id).await;
                        return false;
                    }
                } else {
                    let _ = stream.cancel(watch_id).await;
                    return false;
                }
            }
        }
    }
}

fn extract_current_holder(txn_resp: &etcd_client::TxnResponse) -> (Option<String>, i64) {
    let rev = txn_resp
        .header()
        .map_or(0, etcd_client::ResponseHeader::revision);
    for op in txn_resp.op_responses() {
        if let TxnOpResponse::Get(get_resp) = op
            && let Some(kv) = get_resp.kvs().first()
            && let Ok(record) = serde_json::from_slice::<LeaderRecord>(kv.value())
        {
            return (Some(record.holder_id), rev);
        }
    }
    (None, rev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_leader_election_config_and_key_format() -> Result<()> {
        let cfg = LeaderElectionConfig::new("control-plane", "cp-node-01");
        cfg.validate()?;
        assert_eq!(
            cfg.election_key()?,
            "/rustora/v1/coordination.rustora.io/leaders/cluster/control-plane"
        );

        let mut bad_ttl = cfg;
        bad_ttl.lease_ttl_secs = 1;
        assert!(bad_ttl.validate().is_err());
        Ok(())
    }
}
