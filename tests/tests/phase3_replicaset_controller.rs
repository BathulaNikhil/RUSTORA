//! WP-P3-06 `ReplicaSet` typed API and controller convergence tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use rustora_api::{ApiState, build_router};
use rustora_controller::{ControllerManager, ManagerConfig, ReplicaSetController};
use rustora_core::{ObjectMeta, WORKLOAD_KIND, Workload, catalog_by_kind};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, ClusterRole, ClusterRoleBinding, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy,
    Role, RoleBinding, RoleRefKind, Subject,
};
use rustora_state::{LeaderElectionConfig, LeaderElectionHandle, LeaderElector, StateStore};
use serde_json::{Value, json};
use tokio::sync::watch;
use tower::ServiceExt;

fn rbac_policy() -> RbacPolicy {
    RbacPolicy {
        roles: Vec::new(),
        role_bindings: Vec::new(),
        cluster_roles: vec![ClusterRole {
            name: "platform-admin".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["*".to_owned()],
                resources: vec!["*".to_owned()],
                verbs: vec![
                    Action::Create,
                    Action::Get,
                    Action::List,
                    Action::Update,
                    Action::Delete,
                    Action::Watch,
                ],
            }],
        }],
        cluster_role_bindings: vec![ClusterRoleBinding {
            name: "bind-admins".to_owned(),
            cluster_role_name: "platform-admin".to_owned(),
            subjects: vec![Subject::group("platform-admins")],
        }],
    }
}

fn auth_app(
    oidc: &common::TestOidcIssuer,
    store: Option<(Arc<dyn StateStore>, rustora_state::Keyspace)>,
) -> axum::Router {
    let mut state = ApiState::new(
        "rustora-control-plane",
        HealthRegistry::new(),
        PlatformMetrics::new("rustora-control-plane"),
    )
    .with_authenticator(oidc.authenticator.clone())
    .with_authorizer(Arc::new(RbacAuthorizer::new(rbac_policy())));
    if let Some((store, keyspace)) = store {
        state = state.with_state_store(store, keyspace);
    }
    build_router(state, Duration::from_secs(10))
}

fn replica_spec(replicas: u32) -> Value {
    json!({
        "replicas": replicas,
        "selector": { "matchLabels": { "app": "web" } },
        "template": {
            "metadata": { "labels": { "app": "web" } },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "docker.io/library/busybox:1.36"
                }],
                "restartPolicy": "Always"
            }
        }
    })
}

fn create_body(
    name: &str,
    namespace: &str,
    replicas: u32,
) -> Result<Value, Box<dyn std::error::Error>> {
    let metadata = ObjectMeta::new(name, Some(namespace.to_owned()))?;
    Ok(json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "ReplicaSet",
        "metadata": metadata,
        "spec": replica_spec(replicas),
    }))
}

async fn json_body(resp: axum::response::Response) -> Result<Value, Box<dyn std::error::Error>> {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 128).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn handle_is_leader(handle: Option<&LeaderElectionHandle>) -> bool {
    handle.is_some_and(LeaderElectionHandle::is_leader)
}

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
            return Err("timed out waiting for ReplicaSet condition".to_owned());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn count_owned_workloads(
    store: &Arc<dyn StateStore>,
    keyspace: &rustora_state::Keyspace,
    namespace: &str,
    replicaset_uid: &str,
) -> Result<usize, Box<dyn std::error::Error>> {
    let entry = catalog_by_kind(WORKLOAD_KIND).ok_or("Workload catalog entry missing")?;
    let prefix = keyspace.catalog_collection_prefix(*entry, namespace)?;
    let (objects, _) = store.list(&prefix, 1000).await?;
    let mut count = 0;
    for object in objects {
        let workload: Workload = serde_json::from_slice(&object.payload)?;
        if workload
            .metadata
            .owner_references
            .iter()
            .any(|owner| owner.controller && owner.uid.to_string() == replicaset_uid)
        {
            count += 1;
        }
    }
    Ok(count)
}

#[tokio::test]
async fn unauthenticated_replicaset_list_is_401() -> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let app = auth_app(&oidc, None);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines, irrefutable_let_patterns)]
async fn replicaset_api_and_controller_scale_and_delete() -> Result<(), Box<dyn std::error::Error>>
{
    let metrics = PlatformMetrics::new("phase3-replicaset");
    let (etcd_store, cfg) = common::connect_real_etcd("rs", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, Some((store.clone(), keyspace.clone())));

    let unauth_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "web", "team-a", 2,
                )?)?))?,
        )
        .await?;
    assert_eq!(unauth_create.status(), StatusCode::UNAUTHORIZED);

    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "web", "team-a", 2,
                )?)?))?,
        )
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await?;
    let uid = created_body["metadata"]["uid"]
        .as_str()
        .ok_or("created ReplicaSet uid missing")?
        .to_owned();

    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(listed.status(), StatusCode::OK);

    let mut leader_cfg = LeaderElectionConfig::new("control-plane", "rs-leader");
    leader_cfg.keyspace_prefix = cfg.keyspace_prefix.clone();
    leader_cfg.lease_ttl_secs = 6;
    let etcd_leader = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let leader = LeaderElector::start(&etcd_leader, leader_cfg)?;
    wait_until(Duration::from_secs(8), || {
        let is_leader = leader.is_leader();
        async move { is_leader }
    })
    .await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(ReplicaSetController::new()));
    let manager_task = manager.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        shutdown_rx,
    );

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;

    wait_until(Duration::from_secs(8), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            let request = Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty());
            let Ok(request) = request else {
                return false;
            };
            let Ok(resp) = app.clone().oneshot(request).await else {
                return false;
            };
            let Ok(body) = json_body(resp).await else {
                return false;
            };
            body["status"]["replicas"] == 2 && body["status"]["observedGeneration"] == 1
        }
    })
    .await?;

    let got = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(got.status(), StatusCode::OK);
    let mut current = json_body(got).await?;
    current["spec"]["replicas"] = json!(1);
    if let Some(object) = current.as_object_mut() {
        object.remove("status");
    }
    let scaled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&current)?))?,
        )
        .await?;
    assert_eq!(scaled.status(), StatusCode::OK);

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(1)
        }
    })
    .await?;

    let latest = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    let latest_body = json_body(latest).await?;
    let rv = latest_body["metadata"]["resourceVersion"]
        .as_u64()
        .ok_or("resourceVersion missing")?;
    let deleted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/v1alpha1/namespaces/team-a/replicasets/web?resourceVersion={rv}"
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(deleted.status(), StatusCode::OK);

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            let children = count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok();
            let key = keyspace
                .catalog_resource_key("ReplicaSet", Some("team-a"), "web")
                .ok();
            let gone = if let Some(key) = key {
                store.get(&key).await.ok().flatten().is_none()
            } else {
                false
            };
            children == Some(0) && gone
        }
    })
    .await?;

    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    leader.shutdown().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn two_replicaset_managers_do_not_double_create() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-replicaset-ha");
    let (etcd_store, cfg) = common::connect_real_etcd("rsha", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, Some((store.clone(), keyspace.clone())));
    let created = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-b/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "api", "team-b", 2,
                )?)?))?,
        )
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await?;
    let uid = created_body["metadata"]["uid"]
        .as_str()
        .ok_or("uid missing")?
        .to_owned();

    let mut cfg_a = LeaderElectionConfig::new("control-plane", "rs-a");
    cfg_a.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_a.lease_ttl_secs = 4;
    let mut cfg_b = LeaderElectionConfig::new("control-plane", "rs-b");
    cfg_b.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_b.lease_ttl_secs = 4;
    let etcd_a = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let etcd_b = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let handle_a = LeaderElector::start(&etcd_a, cfg_a)?;
    let handle_b = LeaderElector::start(&etcd_b, cfg_b)?;
    wait_until(Duration::from_secs(8), || {
        let a = handle_a.is_leader();
        let b = handle_b.is_leader();
        async move { a ^ b }
    })
    .await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager_a =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_a.register(Arc::new(ReplicaSetController::new()));
    let mut manager_b =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_b.register(Arc::new(ReplicaSetController::new()));
    let task_a = manager_a.start(
        store.clone(),
        metrics.clone(),
        handle_a.subscribe(),
        shutdown_rx.clone(),
    );
    let task_b = manager_b.start(
        store.clone(),
        metrics.clone(),
        handle_b.subscribe(),
        shutdown_rx,
    );

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-b", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let count = count_owned_workloads(&store, &keyspace, "team-b", &uid).await?;
    assert_eq!(count, 2);

    let _ = shutdown_tx.send(true);
    let _ = task_a.await;
    let _ = task_b.await;
    handle_a.shutdown().await;
    handle_b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn generic_replicasets_plural_is_rejected_after_auth()
-> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, None);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/resources/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = json_body(resp).await?;
    assert_eq!(body["message"], "typed API required");
    Ok(())
}

#[tokio::test]
async fn mounted_jobs_fail_closed_without_store() -> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, None);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/jobs")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn namespaced_replicaset_list_is_forbidden_across_namespaces()
-> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let alice = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let state = ApiState::new(
        "rustora-control-plane",
        HealthRegistry::new(),
        PlatformMetrics::new("rustora-control-plane"),
    )
    .with_authenticator(oidc.authenticator.clone())
    .with_authorizer(Arc::new(RbacAuthorizer::new(RbacPolicy {
        roles: vec![Role {
            name: "team-a-replicaset-reader".to_owned(),
            namespace: "team-a".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["apps.rustora.io".to_owned()],
                resources: vec!["replicasets".to_owned()],
                verbs: vec![Action::Get, Action::List, Action::Watch],
            }],
        }],
        role_bindings: vec![RoleBinding {
            name: "bind-alice-team-a".to_owned(),
            namespace: "team-a".to_owned(),
            role_kind: RoleRefKind::Role,
            role_name: "team-a-replicaset-reader".to_owned(),
            subjects: vec![Subject::user("alice@rustora.io")],
        }],
        cluster_roles: Vec::new(),
        cluster_role_bindings: Vec::new(),
    })));
    let app = build_router(state, Duration::from_secs(10));
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-b/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
#[allow(irrefutable_let_patterns)]
async fn replicaset_zero_restart_missing_child_and_selector()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-replicaset-recovery");
    let (etcd_store, cfg) = common::connect_real_etcd("rsrec", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, Some((store.clone(), keyspace.clone())));

    let created_zero = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "idle", "team-a", 0,
                )?)?))?,
        )
        .await?;
    assert_eq!(created_zero.status(), StatusCode::CREATED);

    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "web", "team-a", 2,
                )?)?))?,
        )
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await?;
    let uid = created_body["metadata"]["uid"]
        .as_str()
        .ok_or("uid missing")?
        .to_owned();

    let mut leader_cfg = LeaderElectionConfig::new("control-plane", "rs-rec-leader");
    leader_cfg.keyspace_prefix = cfg.keyspace_prefix.clone();
    leader_cfg.lease_ttl_secs = 6;
    let etcd_leader = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let leader = LeaderElector::start(&etcd_leader, leader_cfg)?;
    wait_until(Duration::from_secs(8), || {
        let is_leader = leader.is_leader();
        async move { is_leader }
    })
    .await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(ReplicaSetController::new()));
    let manager_task = manager.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        shutdown_rx,
    );

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;

    wait_until(Duration::from_secs(8), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            let request = Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/idle")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty());
            let Ok(request) = request else {
                return false;
            };
            let Ok(resp) = app.clone().oneshot(request).await else {
                return false;
            };
            let Ok(body) = json_body(resp).await else {
                return false;
            };
            body["status"]["replicas"] == 0
        }
    })
    .await?;
    let idle_uid = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1alpha1/namespaces/team-a/replicasets/idle")
                    .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                    .body(Body::empty())?,
            )
            .await?,
    )
    .await?["metadata"]["uid"]
        .as_str()
        .ok_or("idle uid missing")?
        .to_owned();
    assert_eq!(
        count_owned_workloads(&store, &keyspace, "team-a", &idle_uid).await?,
        0
    );

    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut restarted =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    restarted.register(Arc::new(ReplicaSetController::new()));
    let restarted_task = restarted.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        shutdown_rx,
    );

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;

    let entry = catalog_by_kind(WORKLOAD_KIND).ok_or("Workload catalog entry missing")?;
    let prefix = keyspace.catalog_collection_prefix(*entry, "team-a")?;
    let (objects, _) = store.list(&prefix, 1000).await?;
    let victim = objects
        .into_iter()
        .find_map(|object| {
            let workload: Workload = serde_json::from_slice(&object.payload).ok()?;
            workload
                .metadata
                .owner_references
                .iter()
                .any(|owner| owner.controller && owner.uid.to_string() == uid)
                .then_some((workload.metadata.name, object.resource_version))
        })
        .ok_or("owned child missing before delete")?;
    let victim_key = keyspace.catalog_resource_key(WORKLOAD_KIND, Some("team-a"), &victim.0)?;
    store.delete(&victim_key, victim.1).await?;

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;

    let got = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    let current = json_body(got).await?;
    let mut stale = current.clone();
    if let Some(object) = stale.as_object_mut() {
        object.remove("status");
    }
    let current_rv = stale["metadata"]["resourceVersion"]
        .as_u64()
        .ok_or("resourceVersion missing")?;
    stale["metadata"]["resourceVersion"] = json!(current_rv.saturating_sub(1).max(1));
    let stale_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&stale)?))?,
        )
        .await?;
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
    let latest = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    let mut current = json_body(latest).await?;
    let generation = current["metadata"]["generation"]
        .as_u64()
        .ok_or("generation missing")?;
    current["spec"]["selector"]["matchLabels"]["app"] = json!("api");
    current["spec"]["template"]["metadata"]["labels"]["app"] = json!("api");
    if let Some(object) = current.as_object_mut() {
        object.remove("status");
    }
    let updated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&current)?))?,
        )
        .await?;
    assert_eq!(updated.status(), StatusCode::OK);
    let updated_body = json_body(updated).await?;
    assert_eq!(
        updated_body["metadata"]["generation"].as_u64(),
        Some(generation + 1)
    );

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;

    let status_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    let status_body = json_body(status_get).await?;
    let status_put = json!({
        "metadata": status_body["metadata"],
        "status": {
            "observedGeneration": status_body["metadata"]["generation"],
            "replicas": 2,
            "readyReplicas": 2,
            "availableReplicas": 2,
            "conditions": []
        }
    });
    let status_resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets/web/status")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&status_put)?))?,
        )
        .await?;
    assert_eq!(status_resp.status(), StatusCode::OK);
    let after_status = json_body(status_resp).await?;
    assert_eq!(after_status["spec"]["replicas"], 2);
    assert_eq!(
        after_status["metadata"]["generation"],
        status_body["metadata"]["generation"]
    );

    let _ = shutdown_tx.send(true);
    let _ = restarted_task.await;
    leader.shutdown().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines, irrefutable_let_patterns)]
async fn replicaset_leader_failover_recreates_missing_child_without_duplicates()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-replicaset-failover");
    let (etcd_store, cfg) = common::connect_real_etcd("rsfo", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, Some((store.clone(), keyspace.clone())));
    let created = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/replicasets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "web", "team-a", 2,
                )?)?))?,
        )
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await?;
    let uid = created_body["metadata"]["uid"]
        .as_str()
        .ok_or("uid missing")?
        .to_owned();

    let mut cfg_a = LeaderElectionConfig::new("control-plane", "rs-fo-a");
    cfg_a.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_a.lease_ttl_secs = 4;
    let mut cfg_b = LeaderElectionConfig::new("control-plane", "rs-fo-b");
    cfg_b.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_b.lease_ttl_secs = 4;
    let etcd_a = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let etcd_b = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let mut handle_a = Some(LeaderElector::start(&etcd_a, cfg_a)?);
    let mut handle_b = Some(LeaderElector::start(&etcd_b, cfg_b)?);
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
    let mut manager_a =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_a.register(Arc::new(ReplicaSetController::new()));
    let mut manager_b =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_b.register(Arc::new(ReplicaSetController::new()));
    let task_a = manager_a.start(
        store.clone(),
        metrics.clone(),
        subscribe_a,
        shutdown_rx.clone(),
    );
    let task_b = manager_b.start(store.clone(), metrics.clone(), subscribe_b, shutdown_rx);

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;

    let leader_is_a = handle_is_leader(handle_a.as_ref());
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

    let entry = catalog_by_kind(WORKLOAD_KIND).ok_or("Workload catalog entry missing")?;
    let prefix = keyspace.catalog_collection_prefix(*entry, "team-a")?;
    let (objects, _) = store.list(&prefix, 1000).await?;
    let victim = objects
        .into_iter()
        .find_map(|object| {
            let workload: Workload = serde_json::from_slice(&object.payload).ok()?;
            workload
                .metadata
                .owner_references
                .iter()
                .any(|owner| owner.controller && owner.uid.to_string() == uid)
                .then_some((workload.metadata.name, object.resource_version))
        })
        .ok_or("owned child missing before failover recreate")?;
    let victim_key = keyspace.catalog_resource_key(WORKLOAD_KIND, Some("team-a"), &victim.0)?;
    store.delete(&victim_key, victim.1).await?;

    wait_until(Duration::from_secs(12), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            count_owned_workloads(&store, &keyspace, "team-a", &uid)
                .await
                .ok()
                == Some(2)
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        count_owned_workloads(&store, &keyspace, "team-a", &uid).await?,
        2
    );

    let _ = shutdown_tx.send(true);
    let _ = task_a.await;
    let _ = task_b.await;
    if let Some(handle) = handle_a.take() {
        handle.shutdown().await;
    }
    if let Some(handle) = handle_b.take() {
        handle.shutdown().await;
    }
    Ok(())
}
