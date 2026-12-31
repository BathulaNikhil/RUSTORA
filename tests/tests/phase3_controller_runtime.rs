//! WP-P3-05 controller runtime: leader-only fenced writes, failover, restart, and compaction.

mod common;

use std::sync::Arc;
use std::time::Duration;

use rustora_controller::{
    ControllerManager, FencedStore, FencingToken, ManagerConfig, RuntimeProbeController,
};
use rustora_core::ResourceVersion;
use rustora_observability::PlatformMetrics;
use rustora_state::{
    CompareAndSwap, EtcdStateStore, LeaderElectionConfig, LeaderElectionHandle, LeaderElector,
    StateStore,
};
use tokio::sync::watch;

async fn wait_until<F, Fut>(timeout: Duration, mut check: F) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check().await {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for controller condition".to_owned());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn start_manager(
    store: Arc<dyn StateStore>,
    keyspace: rustora_state::Keyspace,
    election_name: &str,
    namespace: &str,
    leadership: watch::Receiver<rustora_state::LeadershipState>,
    shutdown: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, Box<dyn std::error::Error>> {
    let mut manager = ControllerManager::new(ManagerConfig::new(keyspace, election_name)?);
    manager.register(Arc::new(RuntimeProbeController::new(namespace)));
    Ok(manager.start(
        store,
        PlatformMetrics::new("controller-runtime-test"),
        leadership,
        shutdown,
    ))
}

fn handle_is_leader(handle: Option<&LeaderElectionHandle>) -> bool {
    handle.is_some_and(LeaderElectionHandle::is_leader)
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn leader_only_fenced_reconcile_failover_restart_and_compaction()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("controller-runtime");
    let (store, cfg) = common::connect_real_etcd("ctrl", metrics.clone()).await?;
    let ks = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
    let election_name = "control-plane";
    let namespace = "probe";

    let mut leader_cfg = LeaderElectionConfig::new(election_name, "cp-leader-1");
    leader_cfg.keyspace_prefix = cfg.keyspace_prefix.clone();
    leader_cfg.lease_ttl_secs = 4;
    let mut follower_cfg = LeaderElectionConfig::new(election_name, "cp-leader-2");
    follower_cfg.keyspace_prefix = cfg.keyspace_prefix.clone();
    follower_cfg.lease_ttl_secs = 4;

    let etcd_a = EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let etcd_b = EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let mut handle_a = Some(LeaderElector::start(&etcd_a, leader_cfg)?);
    let mut handle_b = Some(LeaderElector::start(&etcd_b, follower_cfg)?);

    wait_until(Duration::from_secs(8), || {
        let a = handle_is_leader(handle_a.as_ref());
        let b = handle_is_leader(handle_b.as_ref());
        async move { a ^ b }
    })
    .await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let subscribe_a = handle_a
        .as_ref()
        .ok_or("leader handle a missing")?
        .subscribe();
    let subscribe_b = handle_b
        .as_ref()
        .ok_or("leader handle b missing")?
        .subscribe();
    let manager_a = start_manager(
        Arc::clone(&store),
        ks.clone(),
        election_name,
        namespace,
        subscribe_a,
        shutdown_rx.clone(),
    )?;
    let manager_b = start_manager(
        Arc::clone(&store),
        ks.clone(),
        election_name,
        namespace,
        subscribe_b,
        shutdown_rx.clone(),
    )?;

    let source = ks.resource_key("control.rustora.io", "probes", Some(namespace), "p1")?;
    let ack = ks.resource_key("control.rustora.io", "probeacks", Some(namespace), "p1")?;
    store
        .put(&source, b"probe".to_vec(), CompareAndSwap::MustNotExist)
        .await?;

    wait_until(Duration::from_secs(10), || {
        let store = Arc::clone(&store);
        let ack = ack.clone();
        async move { store.get(&ack).await.ok().flatten().is_some() }
    })
    .await?;

    let leader_is_a = handle_is_leader(handle_a.as_ref());
    let fencing_rev = if leader_is_a {
        handle_a
            .as_ref()
            .ok_or("leader handle a missing")?
            .require_leader()?
    } else {
        handle_b
            .as_ref()
            .ok_or("leader handle b missing")?
            .require_leader()?
    };
    let election_key = ks.leader_election_key(election_name)?;
    let stored_leader = store
        .get(&election_key)
        .await?
        .ok_or("leader key missing")?;
    assert_eq!(
        stored_leader.resource_version.as_u64(),
        fencing_rev,
        "store fencing revision must match the election key mod_revision"
    );

    let stale = FencedStore::new(
        Arc::clone(&store),
        FencingToken {
            election_key: election_key.clone(),
            revision: ResourceVersion(fencing_rev.saturating_sub(1).max(1)),
        },
    );
    let stale_key = ks.resource_key("control.rustora.io", "probeacks", Some(namespace), "stale")?;
    let stale_result = stale
        .put(&stale_key, b"nope".to_vec(), CompareAndSwap::MustNotExist)
        .await;
    let Err(stale_err) = stale_result else {
        return Err("stale fencing token must fail".into());
    };
    assert!(
        matches!(
            stale_err.code(),
            rustora_core::ErrorCode::FailedPrecondition | rustora_core::ErrorCode::Conflict
        ),
        "unexpected stale fence error: {stale_err:?}"
    );
    assert!(store.get(&stale_key).await?.is_none());

    if leader_is_a {
        if let Some(handle) = handle_a.take() {
            handle.shutdown().await;
        }
    } else if let Some(handle) = handle_b.take() {
        handle.shutdown().await;
    }
    wait_until(Duration::from_secs(10), || {
        let remaining_leader = if leader_is_a {
            handle_is_leader(handle_b.as_ref())
        } else {
            handle_is_leader(handle_a.as_ref())
        };
        async move { remaining_leader }
    })
    .await?;

    let source2 = ks.resource_key("control.rustora.io", "probes", Some(namespace), "p2")?;
    let ack2 = ks.resource_key("control.rustora.io", "probeacks", Some(namespace), "p2")?;
    store
        .put(&source2, b"probe".to_vec(), CompareAndSwap::MustNotExist)
        .await?;
    wait_until(Duration::from_secs(10), || {
        let store = Arc::clone(&store);
        let ack2 = ack2.clone();
        async move { store.get(&ack2).await.ok().flatten().is_some() }
    })
    .await?;

    let _ = shutdown_tx.send(true);
    let _ = manager_a.await;
    let _ = manager_b.await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let remaining = if handle_is_leader(handle_a.as_ref()) {
        handle_a
            .as_ref()
            .ok_or("remaining leader handle a missing")?
            .subscribe()
    } else {
        handle_b
            .as_ref()
            .ok_or("remaining leader handle b missing")?
            .subscribe()
    };
    let restarted = start_manager(
        Arc::clone(&store),
        ks.clone(),
        election_name,
        namespace,
        remaining,
        shutdown_rx,
    )?;
    let source3 = ks.resource_key("control.rustora.io", "probes", Some(namespace), "p3")?;
    let ack3 = ks.resource_key("control.rustora.io", "probeacks", Some(namespace), "p3")?;
    store
        .put(&source3, b"probe".to_vec(), CompareAndSwap::MustNotExist)
        .await?;
    wait_until(Duration::from_secs(10), || {
        let store = Arc::clone(&store);
        let ack3 = ack3.clone();
        async move { store.get(&ack3).await.ok().flatten().is_some() }
    })
    .await?;

    let current = store.get(&source3).await?.ok_or("p3 missing")?;
    let mut raw = etcd_client::Client::connect(common::etcd_endpoints(), None).await?;
    raw.compact(i64::try_from(current.resource_version.as_u64())?, None)
        .await?;
    let source4 = ks.resource_key("control.rustora.io", "probes", Some(namespace), "p4")?;
    let ack4 = ks.resource_key("control.rustora.io", "probeacks", Some(namespace), "p4")?;
    store
        .put(&source4, b"probe".to_vec(), CompareAndSwap::MustNotExist)
        .await?;
    wait_until(Duration::from_secs(12), || {
        let store = Arc::clone(&store);
        let ack4 = ack4.clone();
        async move { store.get(&ack4).await.ok().flatten().is_some() }
    })
    .await?;

    let _ = shutdown_tx.send(true);
    let _ = restarted.await;
    if let Some(handle) = handle_a.take() {
        handle.shutdown().await;
    }
    if let Some(handle) = handle_b.take() {
        handle.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn follower_does_not_write_probe_acks() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("controller-follower");
    let (store, cfg) = common::connect_real_etcd("ctrlf", metrics.clone()).await?;
    let ks = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
    let election_name = "control-plane";
    let namespace = "follow";

    let mut leader_cfg = LeaderElectionConfig::new(election_name, "cp-follow-leader");
    leader_cfg.keyspace_prefix = cfg.keyspace_prefix.clone();
    leader_cfg.lease_ttl_secs = 6;
    let etcd_leader = EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let leader = LeaderElector::start(&etcd_leader, leader_cfg)?;
    wait_until(Duration::from_secs(8), || {
        let is_leader = leader.is_leader();
        async move { is_leader }
    })
    .await?;

    let (lead_tx, lead_rx) = watch::channel(rustora_state::LeadershipState {
        election_name: election_name.to_owned(),
        instance_id: "cp-follow-follower".to_owned(),
        is_leader: false,
        current_leader_id: Some("cp-follow-leader".to_owned()),
        lease_id: 0,
        fencing_revision: 0,
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let follower_manager = start_manager(
        Arc::clone(&store),
        ks.clone(),
        election_name,
        namespace,
        lead_rx,
        shutdown_rx,
    )?;
    let source = ks.resource_key("control.rustora.io", "probes", Some(namespace), "f1")?;
    let ack = ks.resource_key("control.rustora.io", "probeacks", Some(namespace), "f1")?;
    store
        .put(&source, b"probe".to_vec(), CompareAndSwap::MustNotExist)
        .await?;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(store.get(&ack).await?.is_none());

    let _ = shutdown_tx.send(true);
    let _ = follower_manager.await;
    drop(lead_tx);
    leader.shutdown().await;
    Ok(())
}
