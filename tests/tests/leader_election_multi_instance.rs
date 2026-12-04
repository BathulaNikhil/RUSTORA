//! Multi-instance real etcd lease-backed leader election, failover, and split-brain prevention integration tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use rustora_api::{ApiState, build_router};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, ClusterRole, ClusterRoleBinding, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy,
    Subject,
};
use rustora_state::{
    EtcdConfig, EtcdStateStore, LeaderElectionConfig, LeaderElectionHandle, LeaderElector,
    LeadershipState,
};
use tower::ServiceExt;

async fn wait_for_single_leader(
    handles: &[(&str, &LeaderElectionHandle)],
    timeout: Duration,
) -> Result<(usize, LeadershipState), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut leaders = Vec::new();
        for (idx, (_id, handle)) in handles.iter().enumerate() {
            let st = handle.state();
            if st.is_leader {
                leaders.push((idx, st));
            }
        }
        if leaders.len() > 1 {
            return Err(format!(
                "SPLIT-BRAIN DETECTED: {} simultaneous active leaders: {:?}",
                leaders.len(),
                leaders
            ));
        }
        if leaders.len() == 1 {
            let (winner_idx, winner_state) = leaders.remove(0);
            let winner_id = handles[winner_idx].0;
            // Ensure all followers also agree on who the leader is.
            let all_agree = handles.iter().enumerate().all(|(idx, (_id, h))| {
                if idx == winner_idx {
                    true
                } else {
                    let st = h.state();
                    !st.is_leader && st.current_leader_id.as_deref() == Some(winner_id)
                }
            });
            if all_agree {
                return Ok((winner_idx, winner_state));
            }
        }

        if tokio::time::Instant::now() >= deadline {
            let states: Vec<LeadershipState> = handles.iter().map(|(_, h)| h.state()).collect();
            return Err(format!(
                "timed out waiting for single agreed leader; current states: {states:?}"
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn multi_instance_leader_election_failover_and_split_brain_prevention()
-> Result<(), Box<dyn std::error::Error>> {
    let keyspace_prefix = common::unique_keyspace_prefix("election");
    let election_name = "control-plane-ha";

    let mut stores = Vec::new();
    let mut metrics_list = Vec::new();
    let mut handles = Vec::new();
    let instance_ids = ["cp-node-1", "cp-node-2", "cp-node-3"];

    for id in instance_ids {
        let metrics = PlatformMetrics::new(id);
        let mut etcd_cfg = EtcdConfig::local_default();
        etcd_cfg.endpoints = common::etcd_endpoints();
        etcd_cfg.keyspace_prefix = keyspace_prefix.clone();

        let store = EtcdStateStore::connect(etcd_cfg, metrics.clone()).await?;
        let mut election_cfg = LeaderElectionConfig::new(election_name, id);
        election_cfg.keyspace_prefix = keyspace_prefix.clone();
        election_cfg.lease_ttl_secs = 3;

        let handle = LeaderElector::start(&store, election_cfg)?;
        stores.push(store);
        metrics_list.push(metrics);
        handles.push(Some(handle));
    }

    // 1. Exactly 1 of 3 instances acquires leadership; the other 2 remain followers reporting the winner.
    let active_refs: Vec<(&str, &LeaderElectionHandle)> = instance_ids
        .iter()
        .zip(handles.iter())
        .filter_map(|(id, h)| h.as_ref().map(|h| (*id, h)))
        .collect();

    let (first_leader_idx, first_state) =
        wait_for_single_leader(&active_refs, Duration::from_secs(10))
            .await
            .map_err(|e| format!("initial election failed: {e}"))?;
    let first_leader_id = instance_ids[first_leader_idx];
    assert!(first_state.fencing_revision > 0);
    assert!(first_state.lease_id > 0);

    // Verify leadership metrics and protected GET /api/v1alpha1/leadership on the active leader.
    let leader_metrics_text = metrics_list[first_leader_idx].render_text()?;
    assert!(leader_metrics_text.contains("rustora_leader_is_active 1"));

    let oidc = common::TestOidcIssuer::generate()?;
    let admin_jwt = oidc.issue_token("ops@rustora.io", &["ops"], PrincipalKind::HumanOidc, 300)?;
    let policy = RbacPolicy {
        roles: Vec::new(),
        role_bindings: Vec::new(),
        cluster_roles: vec![ClusterRole {
            name: "leader-reader".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["coordination.rustora.io".to_owned()],
                resources: vec!["leaders".to_owned()],
                verbs: vec![Action::Get],
            }],
        }],
        cluster_role_bindings: vec![ClusterRoleBinding {
            name: "bind-ops".to_owned(),
            cluster_role_name: "leader-reader".to_owned(),
            subjects: vec![Subject::group("ops")],
        }],
    };
    let leader_rx = handles[first_leader_idx]
        .as_ref()
        .ok_or("missing leader handle")?
        .subscribe();
    let app = build_router(
        ApiState::new(
            first_leader_id,
            HealthRegistry::new(),
            metrics_list[first_leader_idx].clone(),
        )
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(policy)))
        .with_leadership(leader_rx),
        Duration::from_secs(10),
    );
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/leadership")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let api_state: LeadershipState =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 1024 * 16).await?)?;
    assert!(api_state.is_leader);
    assert_eq!(
        api_state.current_leader_id.as_deref(),
        Some(first_leader_id)
    );

    // 2. Gracefully shut down the active leader (revoking its etcd lease).
    //    One of the remaining 2 followers MUST take over with a strictly higher fencing_revision.
    if let Some(leader_handle) = handles[first_leader_idx].take() {
        leader_handle.shutdown().await;
    }

    let remaining_refs: Vec<(&str, &LeaderElectionHandle)> = instance_ids
        .iter()
        .zip(handles.iter())
        .filter_map(|(id, h)| h.as_ref().map(|h| (*id, h)))
        .collect();
    assert_eq!(remaining_refs.len(), 2);

    let (second_rel_idx, second_state) =
        wait_for_single_leader(&remaining_refs, Duration::from_secs(10))
            .await
            .map_err(|e| format!("failover election failed: {e}"))?;
    let second_leader_id = remaining_refs[second_rel_idx].0;
    assert_ne!(second_leader_id, first_leader_id);
    assert!(
        second_state.fencing_revision > first_state.fencing_revision,
        "new leader must have strictly higher fencing_revision ({} > {})",
        second_state.fencing_revision,
        first_state.fencing_revision
    );

    // 3. Simulate external lease/key disruption: delete the leader key directly in etcd.
    //    The active leader MUST immediately detect key deletion and step down; re-election then
    //    completes with a strictly higher fencing_revision and zero split-brain.
    let mut cfg_for_key = LeaderElectionConfig::new(election_name, "test-disruptor");
    cfg_for_key.keyspace_prefix = keyspace_prefix.clone();
    let election_key = cfg_for_key.election_key()?;
    let mut raw_client = etcd_client::Client::connect(common::etcd_endpoints(), None).await?;
    raw_client
        .delete(election_key.as_bytes().to_vec(), None)
        .await?;

    // Wait until a leader with fencing_revision > second_state.fencing_revision is elected.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let third_state = loop {
        let mut active_leaders = Vec::new();
        for (_id, h) in &remaining_refs {
            let st = h.state();
            if st.is_leader {
                active_leaders.push(st);
            }
        }
        assert!(
            active_leaders.len() <= 1,
            "SPLIT-BRAIN during external disruption: {active_leaders:?}"
        );
        if active_leaders.len() == 1
            && active_leaders[0].fencing_revision > second_state.fencing_revision
        {
            break active_leaders.remove(0);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for clean re-election after external leader key deletion"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(third_state.fencing_revision > second_state.fencing_revision);
    assert!(third_state.lease_id > 0);

    // 4. Simulate actual lease expiration by revoking the active leader's etcd lease directly.
    //    etcd atomically deletes all lease-attached keys; the leader MUST detect lease loss
    //    and a clean re-election MUST succeed with an even higher fencing_revision.
    let third_leader_idx = remaining_refs
        .iter()
        .position(|(_id, h)| h.is_leader())
        .ok_or("expected active third leader")?;
    assert!(remaining_refs[third_leader_idx].1.require_leader().is_ok());

    raw_client.lease_revoke(third_state.lease_id).await?;

    let deadline_lease = tokio::time::Instant::now() + Duration::from_secs(10);
    let fourth_state = loop {
        let mut active_leaders = Vec::new();
        for (_id, h) in &remaining_refs {
            let st = h.state();
            if st.is_leader {
                active_leaders.push(st);
            }
        }
        assert!(
            active_leaders.len() <= 1,
            "SPLIT-BRAIN during lease revocation: {active_leaders:?}"
        );
        if active_leaders.len() == 1
            && active_leaders[0].fencing_revision > third_state.fencing_revision
            && active_leaders[0].lease_id != third_state.lease_id
        {
            break active_leaders.remove(0);
        }
        assert!(
            tokio::time::Instant::now() < deadline_lease,
            "timed out waiting for clean re-election after lease revocation"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(fourth_state.fencing_revision > third_state.fencing_revision);
    assert_ne!(fourth_state.lease_id, third_state.lease_id);

    // 5. Clean shutdown of remaining instances.
    for handle in handles.into_iter().flatten() {
        handle.shutdown().await;
    }
    Ok(())
}
