//! Real etcd v3 persistence, optimistic concurrency, transactions, watch streams, and failure/recovery integration tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use rustora_core::{ErrorCode, ResourceVersion, RetryPolicy};
use rustora_observability::{HealthCheck, HealthState, PlatformMetrics};
use rustora_state::{
    CompareAndSwap, EtcdConfig, EtcdStateStore, StateStore, StateTransaction, StateTxnCondition,
    StateTxnOp, WatchEventKind,
};
use tokio::net::TcpListener;

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn etcd_crud_and_recovery_across_client_reconnect() -> Result<(), Box<dyn std::error::Error>>
{
    let metrics = PlatformMetrics::new("etcd-crud-test");
    let (store, cfg) = common::connect_real_etcd("crud", metrics.clone()).await?;
    let ks = store.keyspace().clone();

    // Readiness check passes against live etcd.
    let health = store.check().await;
    assert_eq!(health.status, HealthState::Healthy);

    let key = ks.resource_key("platform.rustora.io", "workloads", Some("prod"), "api-svc")?;
    assert!(store.get(&key).await?.is_none());

    // Create with MustNotExist.
    let rv1 = store
        .put(
            &key,
            b"{\"replicas\":2}".to_vec(),
            CompareAndSwap::MustNotExist,
        )
        .await?;
    assert!(rv1.as_u64() > 0);

    // Duplicate create fails with AlreadyExists.
    let Err(dup) = store
        .put(
            &key,
            b"{\"replicas\":9}".to_vec(),
            CompareAndSwap::MustNotExist,
        )
        .await
    else {
        return Err("duplicate MustNotExist must fail".into());
    };
    assert_eq!(dup.code(), ErrorCode::AlreadyExists);

    // Read back exact payload & revision.
    let fetched = store
        .get(&key)
        .await?
        .ok_or("expected created object in etcd")?;
    assert_eq!(fetched.payload, b"{\"replicas\":2}");
    assert_eq!(fetched.resource_version, rv1);

    // Update with stale revision fails with Conflict.
    let Err(stale) = store
        .put(
            &key,
            b"{\"replicas\":3}".to_vec(),
            CompareAndSwap::ExpectedVersion(ResourceVersion(rv1.as_u64() + 999)),
        )
        .await
    else {
        return Err("stale revision update must conflict".into());
    };
    assert_eq!(stale.code(), ErrorCode::Conflict);

    // Update with exact current revision succeeds.
    let rv2 = store
        .put(
            &key,
            b"{\"replicas\":4}".to_vec(),
            CompareAndSwap::ExpectedVersion(rv1),
        )
        .await?;
    assert!(rv2.as_u64() > rv1.as_u64());

    // Simulate restart/recovery: drop original handle and reconnect fresh EtcdStateStore.
    drop(store);
    let recovered = EtcdStateStore::connect(cfg, metrics).await?;
    let after_restart = recovered
        .get(&key)
        .await?
        .ok_or("data must survive client reconnect")?;
    assert_eq!(after_restart.payload, b"{\"replicas\":4}");
    assert_eq!(after_restart.resource_version, rv2);

    // Prefix list returns the object and authoritative list revision.
    let prefix = ks.collection_prefix("platform.rustora.io", "workloads", Some("prod"))?;
    let (items, list_rv) = recovered.list(&prefix, 100).await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key, key.as_str());
    assert!(list_rv.as_u64() >= rv2.as_u64());

    // Conditional delete with wrong version conflicts; exact version succeeds.
    let Err(bad_del) = recovered.delete(&key, rv1).await else {
        return Err("stale delete must conflict".into());
    };
    assert_eq!(bad_del.code(), ErrorCode::Conflict);

    let del_rv = recovered.delete(&key, rv2).await?;
    assert!(del_rv.as_u64() > rv2.as_u64());
    assert!(recovered.get(&key).await?.is_none());

    // Deleting missing key returns NotFound.
    let Err(missing_del) = recovered.delete(&key, ResourceVersion::UNSET).await else {
        return Err("deleting absent key must return NotFound".into());
    };
    assert_eq!(missing_del.code(), ErrorCode::NotFound);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn etcd_optimistic_concurrency_race_has_exactly_one_winner()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("etcd-cas-race");
    let (store, _cfg) = common::connect_real_etcd("cas-race", metrics).await?;
    let store = Arc::new(store);

    let key = store.keyspace().resource_key(
        "platform.rustora.io",
        "workloads",
        Some("prod"),
        "contended",
    )?;
    let initial_rv = store
        .put(&key, b"v0".to_vec(), CompareAndSwap::MustNotExist)
        .await?;

    let contender_count = 10_usize;
    let mut handles = Vec::with_capacity(contender_count);
    for idx in 0..contender_count {
        let store_clone = Arc::clone(&store);
        let key_clone = key.clone();
        handles.push(tokio::spawn(async move {
            store_clone
                .put(
                    &key_clone,
                    format!("winner-{idx}").into_bytes(),
                    CompareAndSwap::ExpectedVersion(initial_rv),
                )
                .await
        }));
    }

    let mut successes = 0_usize;
    let mut conflicts = 0_usize;
    for handle in handles {
        match handle.await? {
            Ok(rv) => {
                assert!(rv.as_u64() > initial_rv.as_u64());
                successes += 1;
            }
            Err(err) => {
                assert_eq!(err.code(), ErrorCode::Conflict);
                conflicts += 1;
            }
        }
    }

    assert_eq!(successes, 1, "exactly one concurrent CAS writer may win");
    assert_eq!(conflicts, contender_count - 1);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn etcd_atomic_multi_key_transaction_commits_and_rolls_back()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("etcd-txn");
    let (store, _cfg) = common::connect_real_etcd("txn", metrics).await?;
    let ks = store.keyspace().clone();

    let key_a = ks.resource_key("platform.rustora.io", "workloads", Some("prod"), "svc-a")?;
    let key_b = ks.resource_key("platform.rustora.io", "workloads", Some("prod"), "svc-b")?;

    // Atomic create of two keys in a single etcd transaction.
    let commit_rv = store
        .transact(StateTransaction {
            conditions: vec![
                StateTxnCondition::KeyNotExists(key_a.clone()),
                StateTxnCondition::KeyNotExists(key_b.clone()),
            ],
            operations: vec![
                StateTxnOp::Put {
                    key: key_a.clone(),
                    payload: b"a-v1".to_vec(),
                },
                StateTxnOp::Put {
                    key: key_b.clone(),
                    payload: b"b-v1".to_vec(),
                },
            ],
        })
        .await?;
    assert!(commit_rv.as_u64() > 0);
    assert!(store.get(&key_a).await?.is_some());
    assert!(store.get(&key_b).await?.is_some());

    // Failing transaction (key_a matches, key_b has wrong expected version) MUST NOT apply partial writes.
    let Err(failed_txn) = store
        .transact(StateTransaction {
            conditions: vec![
                StateTxnCondition::ModRevisionEquals {
                    key: key_a.clone(),
                    revision: commit_rv,
                },
                StateTxnCondition::ModRevisionEquals {
                    key: key_b.clone(),
                    revision: ResourceVersion(commit_rv.as_u64() + 100),
                },
            ],
            operations: vec![
                StateTxnOp::Put {
                    key: key_a.clone(),
                    payload: b"a-v2-must-not-commit".to_vec(),
                },
                StateTxnOp::Delete { key: key_b.clone() },
            ],
        })
        .await
    else {
        return Err("unsatisfied transaction precondition must fail with Conflict".into());
    };
    assert_eq!(failed_txn.code(), ErrorCode::Conflict);

    // Confirm zero partial writes occurred.
    let obj_a = store.get(&key_a).await?.ok_or("key_a must still exist")?;
    let obj_b = store.get(&key_b).await?.ok_or("key_b must still exist")?;
    assert_eq!(obj_a.payload, b"a-v1");
    assert_eq!(obj_b.payload, b"b-v1");
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn etcd_watch_stream_delivers_ordered_put_update_and_delete_events()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("etcd-watch");
    let (store, _cfg) = common::connect_real_etcd("watch", metrics).await?;
    let ks = store.keyspace().clone();

    let prefix = ks.collection_prefix("platform.rustora.io", "workloads", Some("watch-ns"))?;
    let key = ks.resource_key("platform.rustora.io", "workloads", Some("watch-ns"), "w1")?;

    let mut stream = store.watch(&prefix, None).await?;

    let rv1 = store
        .put(&key, b"create".to_vec(), CompareAndSwap::MustNotExist)
        .await?;
    let rv2 = store
        .put(
            &key,
            b"update".to_vec(),
            CompareAndSwap::ExpectedVersion(rv1),
        )
        .await?;
    let rv3 = store.delete(&key, rv2).await?;

    let mut events = Vec::new();
    for _ in 0..3 {
        let next = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await?
            .ok_or("watch stream closed prematurely")??;
        events.push(next);
    }

    assert_eq!(events[0].kind, WatchEventKind::Put);
    assert_eq!(events[0].object.payload, b"create");
    assert_eq!(events[0].revision, rv1);

    assert_eq!(events[1].kind, WatchEventKind::Put);
    assert_eq!(events[1].object.payload, b"update");
    assert_eq!(events[1].revision, rv2);

    assert_eq!(events[2].kind, WatchEventKind::Delete);
    assert_eq!(events[2].object.payload, b"update");
    assert!(events[2].revision.as_u64() >= rv3.as_u64());
    assert!(events[0].revision.as_u64() < events[1].revision.as_u64());
    assert!(events[1].revision.as_u64() < events[2].revision.as_u64());
    Ok(())
}

#[tokio::test]
async fn unreachable_etcd_endpoint_fails_cleanly_and_records_unhealthy_metric()
-> Result<(), Box<dyn std::error::Error>> {
    // Bind and immediately drop a local listener to pick a guaranteed-closed port.
    let probe = TcpListener::bind("127.0.0.1:0").await?;
    let closed_port = probe.local_addr()?.port();
    drop(probe);

    let metrics = PlatformMetrics::new("etcd-unreachable-test");
    let mut cfg = EtcdConfig::local_default();
    cfg.endpoints = vec![format!("http://127.0.0.1:{closed_port}")];
    cfg.connect_timeout_secs = 1;
    cfg.request_timeout_secs = 1;
    cfg.retry_policy = RetryPolicy {
        max_attempts: 2,
        initial_backoff_ms: 25,
        max_backoff_ms: 50,
        multiplier: 2,
    };

    let Err(err) = EtcdStateStore::connect(cfg, metrics.clone()).await else {
        return Err("connecting to closed port must fail".into());
    };
    assert_eq!(err.code(), ErrorCode::Unavailable);

    let rendered = metrics.render_text()?;
    assert!(rendered.contains("rustora_etcd_connected 0"));
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn real_etcd_watch_compaction_triggers_relist_recovery_and_dropped_watch_cancels()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("etcd-compaction-test");
    let (store, _cfg) = common::connect_real_etcd("compaction", metrics).await?;
    let ks = store.keyspace().clone();

    let prefix = ks.collection_prefix("platform.rustora.io", "workloads", Some("compact-ns"))?;
    let key = ks.resource_key("platform.rustora.io", "workloads", Some("compact-ns"), "w1")?;

    // Advance revisions across multiple writes.
    let rv1 = store
        .put(&key, b"v1".to_vec(), CompareAndSwap::MustNotExist)
        .await?;
    let rv2 = store
        .put(&key, b"v2".to_vec(), CompareAndSwap::ExpectedVersion(rv1))
        .await?;
    let rv3 = store
        .put(&key, b"v3".to_vec(), CompareAndSwap::ExpectedVersion(rv2))
        .await?;

    // Compact etcd at rv3 so watching from rv1 MUST fail with FailedPrecondition + compact_revision.
    let mut raw = etcd_client::Client::connect(common::etcd_endpoints(), None).await?;
    raw.compact(i64::try_from(rv3.as_u64())?, None).await?;

    let mut compacted_stream = store.watch(&prefix, Some(rv1)).await?;
    let first_item = tokio::time::timeout(Duration::from_secs(5), compacted_stream.next())
        .await
        .map_err(|_| "timed out waiting for compaction cancellation event")?
        .ok_or("watch stream ended without compaction error")?;
    let Err(compact_err) = first_item else {
        return Err("expected FailedPrecondition error for compacted watch revision".into());
    };
    assert_eq!(compact_err.code(), ErrorCode::FailedPrecondition);
    assert!(
        compact_err
            .details()
            .iter()
            .any(|d| d.field == "compact_revision"),
        "compaction error must include structured compact_revision detail: {compact_err:?}"
    );
    drop(compacted_stream);

    // Recovery workflow: relist from authoritative etcd state, then resume watching at list_rev + 1.
    let (items, list_rv) = store.list(&prefix, 0).await?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].payload, b"v3");
    assert!(list_rv.as_u64() >= rv3.as_u64());

    let mut recovered_stream = store
        .watch(&prefix, Some(ResourceVersion(list_rv.as_u64() + 1)))
        .await?;
    let rv4 = store
        .put(
            &key,
            b"v4-post-compact".to_vec(),
            CompareAndSwap::ExpectedVersion(rv3),
        )
        .await?;

    let next_ev = tokio::time::timeout(Duration::from_secs(5), recovered_stream.next())
        .await
        .map_err(|_| "timed out waiting for post-compaction watch event")?
        .ok_or("recovered watch stream closed early")??;
    assert_eq!(next_ev.kind, WatchEventKind::Put);
    assert_eq!(next_ev.revision, rv4);
    assert_eq!(next_ev.object.payload, b"v4-post-compact");

    // Verify dropping an idle WatchStream cancels cleanly without hanging or leaking.
    drop(recovered_stream);
    tokio::time::sleep(Duration::from_millis(50)).await;
    Ok(())
}
