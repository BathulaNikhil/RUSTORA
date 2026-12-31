//! WP-P3-07 `Deployment` typed API and controller convergence tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use rustora_api::{ApiState, build_router};
use rustora_controller::{
    ControllerManager, DeploymentController, ManagerConfig, ReplicaSetController,
};
use rustora_core::{DEPLOYMENT_KIND, ObjectMeta, REPLICASET_KIND, ReplicaSet, catalog_by_kind};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, ClusterRole, ClusterRoleBinding, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy,
    RoleBinding, RoleRefKind, Subject,
};
use rustora_state::{LeaderElectionConfig, LeaderElector, StateStore};
use serde_json::{Value, json};
use tokio::sync::watch;
use tower::ServiceExt;

fn rbac_policy() -> RbacPolicy {
    RbacPolicy {
        roles: Vec::new(),
        role_bindings: Vec::<RoleBinding>::new(),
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

fn deployment_spec(replicas: u32, image: &str) -> Value {
    json!({
        "replicas": replicas,
        "selector": { "matchLabels": { "app": "web" } },
        "template": {
            "metadata": { "labels": { "app": "web" } },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": image
                }],
                "restartPolicy": "Always"
            }
        },
        "strategy": { "rollingUpdate": { "maxSurge": 1, "maxUnavailable": 0 } },
        "revisionHistoryLimit": 10
    })
}

fn create_body(
    name: &str,
    namespace: &str,
    replicas: u32,
    image: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let metadata = ObjectMeta::new(name, Some(namespace.to_owned()))?;
    Ok(json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "Deployment",
        "metadata": metadata,
        "spec": deployment_spec(replicas, image),
    }))
}

async fn json_body(resp: axum::response::Response) -> Result<Value, Box<dyn std::error::Error>> {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 128).await?;
    Ok(serde_json::from_slice(&bytes)?)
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
            return Err("timed out waiting for Deployment condition".to_owned());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn owned_replicasets(
    store: &Arc<dyn StateStore>,
    keyspace: &rustora_state::Keyspace,
    namespace: &str,
    deployment_uid: &str,
) -> Result<Vec<ReplicaSet>, Box<dyn std::error::Error>> {
    let entry = catalog_by_kind(REPLICASET_KIND).ok_or("ReplicaSet catalog entry missing")?;
    let prefix = keyspace.catalog_collection_prefix(*entry, namespace)?;
    let (objects, _) = store.list(&prefix, 1000).await?;
    let mut owned = Vec::new();
    for object in objects {
        let replicaset: ReplicaSet = serde_json::from_slice(&object.payload)?;
        if replicaset.metadata.owner_references.iter().any(|owner| {
            owner.controller
                && owner.uid.to_string() == deployment_uid
                && owner.kind == DEPLOYMENT_KIND
        }) {
            owned.push(replicaset);
        }
    }
    Ok(owned)
}

#[tokio::test]
async fn unauthenticated_deployment_list_is_401() -> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let app = auth_app(&oidc, None);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/deployments")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn namespaced_deployment_list_is_forbidden_across_namespaces()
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
        roles: vec![rustora_security::Role {
            name: "team-a-reader".to_owned(),
            namespace: "team-a".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["apps.rustora.io".to_owned()],
                resources: vec!["deployments".to_owned()],
                verbs: vec![Action::List],
            }],
        }],
        role_bindings: vec![RoleBinding {
            name: "bind-alice".to_owned(),
            namespace: "team-a".to_owned(),
            role_kind: RoleRefKind::Role,
            role_name: "team-a-reader".to_owned(),
            subjects: vec![Subject::user("alice@rustora.io")],
        }],
        cluster_roles: Vec::new(),
        cluster_role_bindings: Vec::new(),
    })));
    let app = build_router(state, Duration::from_secs(10));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-b/deployments")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn deployment_api_and_controller_scale_roll_and_delete()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-deployment");
    let (etcd_store, cfg) = common::connect_real_etcd("dep", metrics.clone()).await?;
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
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/deployments")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "web",
                    "team-a",
                    2,
                    "docker.io/library/busybox:1.36",
                )?)?))?,
        )
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await?;
    let uid = created_body["metadata"]["uid"]
        .as_str()
        .ok_or("created Deployment uid missing")?
        .to_owned();
    assert!(
        created_body["metadata"]["finalizers"]
            .as_array()
            .is_some_and(|items| items
                .iter()
                .any(|item| item == "deployment-controller.apps.rustora.io"))
    );

    let mut leader_cfg = LeaderElectionConfig::new("control-plane", "dep-leader");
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
    manager.register(Arc::new(DeploymentController::new()));
    let manager_task = manager.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        shutdown_rx,
    );

    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            let Ok(replicasets) = owned_replicasets(&store, &keyspace, "team-a", &uid).await else {
                return false;
            };
            replicasets.len() == 1 && replicasets[0].spec.replicas == 2
        }
    })
    .await?;

    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            let request = Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty());
            let Ok(request) = request else {
                return false;
            };
            match app.clone().oneshot(request).await {
                Ok(resp) => json_body(resp).await.is_ok_and(|body| {
                    body["status"]["updatedReplicas"] == 2
                        && body["status"]["availableReplicas"] == 2
                        && body["status"]["observedGeneration"] == 1
                }),
                Err(_) => false,
            }
        }
    })
    .await?;

    let got = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    let mut current = json_body(got).await?;
    let generation = current["metadata"]["generation"]
        .as_u64()
        .ok_or("generation missing")?;
    current["spec"]["replicas"] = json!(3);
    if let Some(object) = current.as_object_mut() {
        object.remove("status");
    }
    let scaled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&current)?))?,
        )
        .await?;
    assert_eq!(scaled.status(), StatusCode::OK);
    let scaled_body = json_body(scaled).await?;
    assert_eq!(
        scaled_body["metadata"]["generation"].as_u64(),
        Some(generation + 1)
    );

    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            let Ok(replicasets) = owned_replicasets(&store, &keyspace, "team-a", &uid).await else {
                return false;
            };
            replicasets
                .iter()
                .map(|item| item.spec.replicas)
                .sum::<u32>()
                == 3
        }
    })
    .await?;

    let latest = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    let mut rolled = json_body(latest).await?;
    rolled["spec"]["template"]["spec"]["containers"][0]["image"] =
        json!("docker.io/library/busybox:1.37");
    if let Some(object) = rolled.as_object_mut() {
        object.remove("status");
    }
    let rolled_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&rolled)?))?,
        )
        .await?;
    assert_eq!(rolled_resp.status(), StatusCode::OK);

    wait_until(Duration::from_secs(30), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            let Ok(replicasets) = owned_replicasets(&store, &keyspace, "team-a", &uid).await else {
                return false;
            };
            let active = replicasets
                .iter()
                .filter(|item| item.spec.replicas > 0)
                .count();
            replicasets.len() >= 2
                && active >= 1
                && replicasets.iter().any(|item| {
                    item.spec.template.spec.containers[0]
                        .image
                        .ends_with("1.37")
                        && item.spec.replicas == 3
                })
                && replicasets.iter().all(|item| {
                    item.spec.template.spec.containers[0]
                        .image
                        .ends_with("1.37")
                        || item.spec.replicas == 0
                })
        }
    })
    .await?;

    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    let (restart_tx, restart_rx) = watch::channel(false);
    let mut restarted =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    restarted.register(Arc::new(ReplicaSetController::new()));
    restarted.register(Arc::new(DeploymentController::new()));
    let restarted_task = restarted.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        restart_rx,
    );
    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            let request = Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty());
            let Ok(request) = request else {
                return false;
            };
            match app.clone().oneshot(request).await {
                Ok(resp) => json_body(resp).await.is_ok_and(|body| {
                    body["status"]["updatedReplicas"] == 3
                        && body["status"]["availableReplicas"] == 3
                        && body["status"]["replicas"] == 3
                }),
                Err(_) => false,
            }
        }
    })
    .await?;

    let stale_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    let mut stale = json_body(stale_get).await?;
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
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&stale)?))?,
        )
        .await?;
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);

    let mut deleted_body = None;
    for _ in 0..8 {
        let latest = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                    .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                    .body(Body::empty())?,
            )
            .await?;
        let latest_body = json_body(latest).await?;
        let delete_rv = latest_body["metadata"]["resourceVersion"]
            .as_u64()
            .ok_or("resourceVersion missing")?;
        let deleted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!(
                        "/api/v1alpha1/namespaces/team-a/deployments/web?resourceVersion={delete_rv}"
                    ))
                    .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                    .body(Body::empty())?,
            )
            .await?;
        if deleted.status() == StatusCode::CONFLICT {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        assert_eq!(deleted.status(), StatusCode::OK);
        deleted_body = Some(json_body(deleted).await?);
        break;
    }
    let deleted_body = deleted_body.ok_or("Deployment delete remained conflicted")?;
    assert!(deleted_body["metadata"]["deletionTimestamp"].is_string());

    wait_until(Duration::from_secs(25), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            let request = Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/deployments/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty());
            let Ok(request) = request else {
                return false;
            };
            match app.clone().oneshot(request).await {
                Ok(resp) => resp.status() == StatusCode::NOT_FOUND,
                Err(_) => false,
            }
        }
    })
    .await?;

    let _ = restart_tx.send(true);
    let _ = restarted_task.await;
    let _ = leader;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn two_deployment_managers_do_not_double_create_replicasets()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-deployment-ha");
    let (etcd_store, cfg) = common::connect_real_etcd("depha", metrics.clone()).await?;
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
                .uri("/api/v1alpha1/namespaces/team-a/deployments")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&create_body(
                    "web",
                    "team-a",
                    2,
                    "docker.io/library/busybox:1.36",
                )?)?))?,
        )
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("uid missing")?
        .to_owned();

    let mut election_a = LeaderElectionConfig::new("control-plane", "dep-a");
    election_a.keyspace_prefix = cfg.keyspace_prefix.clone();
    election_a.lease_ttl_secs = 6;
    let mut election_b = LeaderElectionConfig::new("control-plane", "dep-b");
    election_b.keyspace_prefix = cfg.keyspace_prefix.clone();
    election_b.lease_ttl_secs = 6;
    let store_a = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let store_b = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics.clone()).await?;
    let leader_a = LeaderElector::start(&store_a, election_a)?;
    let leader_b = LeaderElector::start(&store_b, election_b)?;
    wait_until(Duration::from_secs(8), || {
        let a = leader_a.is_leader();
        let b = leader_b.is_leader();
        async move { a ^ b }
    })
    .await?;

    let (shutdown_a, rx_a) = watch::channel(false);
    let (shutdown_b, rx_b) = watch::channel(false);
    let mut manager_a =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_a.register(Arc::new(ReplicaSetController::new()));
    manager_a.register(Arc::new(DeploymentController::new()));
    let mut manager_b =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_b.register(Arc::new(ReplicaSetController::new()));
    manager_b.register(Arc::new(DeploymentController::new()));
    let task_a = manager_a.start(store.clone(), metrics.clone(), leader_a.subscribe(), rx_a);
    let task_b = manager_b.start(store.clone(), metrics.clone(), leader_b.subscribe(), rx_b);

    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_replicasets(&store, &keyspace, "team-a", &uid)
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let owned = owned_replicasets(&store, &keyspace, "team-a", &uid).await?;
    assert_eq!(owned.len(), 1);

    let _ = shutdown_a.send(true);
    let _ = shutdown_b.send(true);
    let _ = task_a.await;
    let _ = task_b.await;
    Ok(())
}
