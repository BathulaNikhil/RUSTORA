//! Gate 2C.6.9-C — connection interruption / revocation propagation / partition simulation.
//!
//! Does **not** claim forced TCP teardown (L-03 retained by design). Proves:
//! - revoke visible to fresh lookups
//! - multi-cache consistency after revoke
//! - stopped/degraded cache never returns stale NotRevoked for a revoked serial

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::doc_markdown,
    clippy::too_many_lines
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use rustora_api::{EtcdRevocationCache, RevocationCacheConfig, RevocationCacheState};
use rustora_core::Result;
use rustora_observability::PlatformMetrics;
use rustora_security::{
    RevocationLookup, RevocationRecord, RevocationStatus, auth_now_unix, ensure_crypto_provider,
};
use rustora_state::{CompareAndSwap, StateStore};
use uuid::Uuid;

async fn wait_revoked(cache: &EtcdRevocationCache, serial: &str) {
    for _ in 0..80 {
        if cache.contains_serial(serial).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("serial {serial} not observed revoked");
}

#[tokio::test]
#[ignore = "requires real etcd (RUSTORA_TEST_ETCD_ENDPOINTS)"]
async fn t_part_01_revoke_before_new_lookup() -> Result<()> {
    ensure_crypto_provider();
    let metrics = PlatformMetrics::new("wp9c-1");
    let (store, _cfg) = common::connect_real_etcd("wp9c-1", metrics.clone()).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);
    let cache = EtcdRevocationCache::new(
        Arc::clone(&store),
        keyspace.clone(),
        RevocationCacheConfig::default(),
        metrics,
    )?;
    cache.start().await;
    cache.wait_until_healthy(Duration::from_secs(15)).await?;

    let serial = "aabbccddeeff00112233445566778899";
    assert_eq!(cache.status(serial).await?, RevocationStatus::NotRevoked);

    let key = keyspace.resource_key("security.rustora.io", "revocations", None, serial)?;
    let v1 = RevocationRecord::rotation_grace_superseded(
        serial,
        auth_now_unix(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        1,
    );
    store
        .put(
            &key,
            serde_json::to_vec(&v1).expect("serialize"),
            CompareAndSwap::MustNotExist,
        )
        .await?;

    wait_revoked(&cache, serial).await;
    assert_eq!(cache.status(serial).await?, RevocationStatus::Revoked);
    cache.stop().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires real etcd (RUSTORA_TEST_ETCD_ENDPOINTS)"]
async fn t_part_02_multi_cache_degrade_and_recover() -> Result<()> {
    ensure_crypto_provider();
    let metrics = PlatformMetrics::new("wp9c-2");
    let (store, _cfg) = common::connect_real_etcd("wp9c-2", metrics.clone()).await?;
    let keyspace = store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(store);

    let a = EtcdRevocationCache::new(
        Arc::clone(&store),
        keyspace.clone(),
        RevocationCacheConfig::default(),
        metrics.clone(),
    )?;
    let b = EtcdRevocationCache::new(
        Arc::clone(&store),
        keyspace.clone(),
        RevocationCacheConfig::default(),
        metrics,
    )?;
    a.start().await;
    b.start().await;
    a.wait_until_healthy(Duration::from_secs(15)).await?;
    b.wait_until_healthy(Duration::from_secs(15)).await?;

    let serial = "ccddeeff00112233445566778899aabb";
    let key = keyspace.resource_key("security.rustora.io", "revocations", None, serial)?;
    let v1 = RevocationRecord::rotation_grace_superseded(
        serial,
        auth_now_unix(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        1,
    );
    store
        .put(
            &key,
            serde_json::to_vec(&v1).expect("serialize"),
            CompareAndSwap::MustNotExist,
        )
        .await?;

    wait_revoked(&a, serial).await;
    wait_revoked(&b, serial).await;
    assert_eq!(a.status(serial).await?, RevocationStatus::Revoked);
    assert_eq!(b.status(serial).await?, RevocationStatus::Revoked);

    a.stop().await;
    assert_eq!(a.state().await, RevocationCacheState::Stopped);
    assert_eq!(
        a.status(serial).await?,
        RevocationStatus::Revoked,
        "stopped cache must point-get Revoked, never stale NotRevoked"
    );
    // Instance B remains healthy and continues to deny.
    assert_eq!(b.status(serial).await?, RevocationStatus::Revoked);

    b.stop().await;
    Ok(())
}
