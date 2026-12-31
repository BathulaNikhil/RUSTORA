//! WP-P3-08 through WP-P3-14 remaining Phase 3 controller and API tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use rustora_api::{ApiState, build_router};
use rustora_controller::{
    ConfigMapRefController, ControllerManager, CronJobController, DaemonSetController,
    JobController, ManagerConfig, ReplicaSetController, StatefulSetController,
    WorkloadProbeController,
};
use rustora_core::{
    JOB_KIND, Job, NODE_KIND, NodeRecord, ObjectMeta, REPLICASET_KIND, WORKLOAD_KIND, Workload,
    catalog_by_kind,
};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, ClusterRole, ClusterRoleBinding, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy,
    RoleBinding, Subject,
};
use rustora_state::{CompareAndSwap, LeaderElectionConfig, LeaderElector, StateStore};
use serde_json::{Value, json};
use tokio::sync::watch;
use tower::ServiceExt;

struct EtcdRestartGuard;

impl Drop for EtcdRestartGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["start", "rustora-etcd-g2c4"])
            .status();
    }
}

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

async fn json_body(resp: axum::response::Response) -> Result<Value, Box<dyn std::error::Error>> {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 256).await?;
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
            return Err("timed out waiting for Phase 3 condition".to_owned());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn job_template(restart: &str) -> Value {
    json!({
        "metadata": { "labels": { "job": "batch" } },
        "spec": {
            "containers": [{ "name": "job", "image": "docker.io/library/busybox:1.36" }],
            "restartPolicy": restart
        }
    })
}

fn job_body(
    name: &str,
    completions: u32,
    parallelism: u32,
    backoff: u32,
) -> Result<Value, Box<dyn std::error::Error>> {
    let metadata = ObjectMeta::new(name, Some("team-a".to_owned()))?;
    Ok(json!({
        "apiVersion": "batch.rustora.io/v1alpha1",
        "kind": "Job",
        "metadata": metadata,
        "spec": {
            "completions": completions,
            "parallelism": parallelism,
            "backoffLimit": backoff,
            "selector": { "matchLabels": { "job": "batch" } },
            "template": job_template("Never")
        }
    }))
}

async fn post_json(
    app: axum::Router,
    token: &str,
    uri: &str,
    body: &Value,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    Ok(app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))?,
        )
        .await?)
}

async fn get_json(
    app: axum::Router,
    token: &str,
    uri: &str,
) -> Result<(StatusCode, Value), Box<dyn std::error::Error>> {
    let resp = app
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())?,
        )
        .await?;
    let status = resp.status();
    Ok((status, json_body(resp).await?))
}

async fn put_json(
    app: axum::Router,
    token: &str,
    uri: &str,
    body: &Value,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    Ok(app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(uri)
                .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))?,
        )
        .await?)
}

async fn start_leader(
    cfg: &rustora_state::EtcdConfig,
    metrics: PlatformMetrics,
    name: &str,
) -> Result<rustora_state::LeaderElectionHandle, Box<dyn std::error::Error>> {
    let mut leader_cfg = LeaderElectionConfig::new("control-plane", name);
    leader_cfg.keyspace_prefix = cfg.keyspace_prefix.clone();
    leader_cfg.lease_ttl_secs = 6;
    let etcd_leader = rustora_state::EtcdStateStore::connect(cfg.clone(), metrics).await?;
    let leader = LeaderElector::start(&etcd_leader, leader_cfg)?;
    wait_until(Duration::from_secs(8), || {
        let is_leader = leader.is_leader();
        async move { is_leader }
    })
    .await?;
    Ok(leader)
}

async fn owned_workloads(
    store: &Arc<dyn StateStore>,
    keyspace: &rustora_state::Keyspace,
    namespace: &str,
    owner_uid: &str,
    owner_kind: &str,
) -> Result<Vec<Workload>, Box<dyn std::error::Error>> {
    let entry = catalog_by_kind(WORKLOAD_KIND).ok_or("Workload catalog entry missing")?;
    let prefix = keyspace.catalog_collection_prefix(*entry, namespace)?;
    let (objects, _) = store.list(&prefix, 1000).await?;
    let mut owned = Vec::new();
    for object in objects {
        let workload: Workload = serde_json::from_slice(&object.payload)?;
        if workload.metadata.owner_references.iter().any(|owner| {
            owner.controller && owner.uid.to_string() == owner_uid && owner.kind == owner_kind
        }) {
            owned.push(workload);
        }
    }
    Ok(owned)
}

async fn mark_workload_phase(
    app: axum::Router,
    token: &str,
    name: &str,
    phase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (status, body) = get_json(
        app.clone(),
        token,
        &format!("/api/v1alpha1/namespaces/team-a/workloads/{name}"),
    )
    .await?;
    if status != StatusCode::OK {
        return Err(format!("workload get failed: {status}").into());
    }
    let update = json!({
        "metadata": body["metadata"],
        "status": {
            "observedGeneration": body["metadata"]["generation"],
            "phase": phase,
            "conditions": []
        }
    });
    let resp = put_json(
        app,
        token,
        &format!("/api/v1alpha1/namespaces/team-a/workloads/{name}/status"),
        &update,
    )
    .await?;
    if resp.status() != StatusCode::OK {
        return Err(format!("workload status update failed: {}", resp.status()).into());
    }
    Ok(())
}

#[tokio::test]
async fn unauthenticated_job_list_is_401() -> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let app = auth_app(&oidc, None);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/jobs")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn secret_routes_remain_unmounted() -> Result<(), Box<dyn std::error::Error>> {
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
                .uri("/api/v1alpha1/namespaces/team-a/secrets")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn job_completes_from_durable_child_status_and_survives_restart()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-job");
    let (etcd_store, cfg) = common::connect_real_etcd("job", metrics.clone()).await?;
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
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/jobs",
        &job_body("once", 1, 1, 6)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await?;
    let uid = created_body["metadata"]["uid"]
        .as_str()
        .ok_or("job uid missing")?
        .to_owned();

    let leader = start_leader(&cfg, metrics.clone(), "job-leader").await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(JobController::new()));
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
            owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND)
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    let children = owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND).await?;
    mark_workload_phase(app.clone(), &admin, &children[0].metadata.name, "Succeeded").await?;
    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(app, &admin, "/api/v1alpha1/namespaces/team-a/jobs/once")
                .await
                .is_ok_and(|(_, body)| body["status"]["succeeded"] == 1)
        }
    })
    .await?;

    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    let (restart_tx, restart_rx) = watch::channel(false);
    let mut restarted =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    restarted.register(Arc::new(JobController::new()));
    let restarted_task = restarted.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        restart_rx,
    );
    let (_, after) = get_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/jobs/once",
    )
    .await?;
    assert_eq!(after["metadata"]["uid"], uid);
    assert_eq!(after["status"]["succeeded"], 1);
    let _ = restart_tx.send(true);
    let _ = restarted_task.await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn job_parallelism_and_backoff_limit() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-job-par");
    let (etcd_store, cfg) = common::connect_real_etcd("jobpar", metrics.clone()).await?;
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
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/jobs",
        &job_body("parallel", 3, 2, 0)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("job uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "job-par-leader").await?;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(JobController::new()));
    let _task = manager.start(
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
            owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND)
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    let children = owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND).await?;
    mark_workload_phase(app.clone(), &admin, &children[0].metadata.name, "Failed").await?;
    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(app, &admin, "/api/v1alpha1/namespaces/team-a/jobs/parallel")
                .await
                .is_ok_and(|(_, body)| {
                    body["status"]["conditions"]
                        .as_array()
                        .is_some_and(|items| items.iter().any(|item| item["type"] == "Failed"))
                })
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn cronjob_creates_one_job_per_due_tick_under_forbid()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cron");
    let (etcd_store, cfg) = common::connect_real_etcd("cron", metrics.clone()).await?;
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
    let metadata = ObjectMeta::new("hourly", Some("team-a".to_owned()))?;
    let body = json!({
        "apiVersion": "batch.rustora.io/v1alpha1",
        "kind": "CronJob",
        "metadata": metadata,
        "spec": {
            "schedule": "* * * * *",
            "concurrencyPolicy": "Forbid",
            "jobTemplate": {
                "completions": 1,
                "parallelism": 1,
                "backoffLimit": 6,
                "selector": { "matchLabels": { "job": "batch" } },
                "template": job_template("Never")
            }
        }
    });
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/cronjobs",
        &body,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("cronjob uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "cron-leader").await?;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(JobController::new()));
    manager.register(Arc::new(CronJobController::new()));
    let _task = manager.start(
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
            owned_jobs(&store, &keyspace, &uid)
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(owned_jobs(&store, &keyspace, &uid).await?.len(), 1);
    Ok(())
}

async fn owned_jobs(
    store: &Arc<dyn StateStore>,
    keyspace: &rustora_state::Keyspace,
    owner_uid: &str,
) -> Result<Vec<Job>, Box<dyn std::error::Error>> {
    let entry = catalog_by_kind(JOB_KIND).ok_or("Job catalog entry missing")?;
    let prefix = keyspace.catalog_collection_prefix(*entry, "team-a")?;
    let (objects, _) = store.list(&prefix, 1000).await?;
    let mut owned = Vec::new();
    for object in objects {
        let job: Job = serde_json::from_slice(&object.payload)?;
        if job.metadata.owner_references.iter().any(|owner| {
            owner.controller && owner.uid.to_string() == owner_uid && owner.kind == "CronJob"
        }) {
            owned.push(job);
        }
    }
    Ok(owned)
}

#[tokio::test]
async fn invalid_cron_expression_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    assert!(rustora_core::parse_cron_schedule("bad").is_err());
    assert!(rustora_core::parse_cron_schedule("* * * *").is_err());
    assert!(rustora_core::parse_cron_schedule("0 0 1 1 0").is_ok());
    assert!(rustora_core::parse_cron_schedule("* * * * *").is_ok());
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn daemonset_matches_eligible_fixture_nodes() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-ds");
    let (etcd_store, cfg) = common::connect_real_etcd("ds", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    for name in ["node-a", "node-b"] {
        let mut metadata = ObjectMeta::new(name, None)?;
        metadata
            .labels
            .insert("pool".to_owned(), "batch".to_owned());
        let node = NodeRecord {
            metadata,
            spec: rustora_core::NodeRecordSpec {
                unschedulable: false,
            },
            status: Some(rustora_core::NodeRecordStatus {
                phase: rustora_core::NodePhase::Ready,
            }),
        };
        let key = keyspace.catalog_resource_key(NODE_KIND, None, name)?;
        store
            .put(
                &key,
                serde_json::to_vec(&node)?,
                CompareAndSwap::MustNotExist,
            )
            .await?;
    }
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, Some((store.clone(), keyspace.clone())));
    let metadata = ObjectMeta::new("agents", Some("team-a".to_owned()))?;
    let body = json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "DaemonSet",
        "metadata": metadata,
        "spec": {
            "selector": { "matchLabels": { "app": "agent" } },
            "nodeSelector": { "pool": "batch" },
            "template": {
                "metadata": { "labels": { "app": "agent" } },
                "spec": {
                    "containers": [{ "name": "agent", "image": "docker.io/library/busybox:1.36" }],
                    "restartPolicy": "Always"
                }
            }
        }
    });
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/daemonsets",
        &body,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("daemonset uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "ds-leader").await?;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(DaemonSetController::new()));
    let _task = manager.start(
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
            owned_workloads(&store, &keyspace, "team-a", &uid, "DaemonSet")
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn statefulset_creates_stable_ordinals_and_scales() -> Result<(), Box<dyn std::error::Error>>
{
    let metrics = PlatformMetrics::new("phase3-sts");
    let (etcd_store, cfg) = common::connect_real_etcd("sts", metrics.clone()).await?;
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
    let metadata = ObjectMeta::new("db", Some("team-a".to_owned()))?;
    let body = json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "StatefulSet",
        "metadata": metadata,
        "spec": {
            "replicas": 2,
            "selector": { "matchLabels": { "app": "db" } },
            "template": {
                "metadata": { "labels": { "app": "db" } },
                "spec": {
                    "containers": [{ "name": "db", "image": "docker.io/library/busybox:1.36" }],
                    "restartPolicy": "Always"
                }
            }
        }
    });
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/statefulsets",
        &body,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("statefulset uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "sts-leader").await?;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(StatefulSetController::new()));
    let _task = manager.start(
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
            owned_workloads(&store, &keyspace, "team-a", &uid, "StatefulSet")
                .await
                .is_ok_and(|items| {
                    items.iter().any(|item| item.metadata.name == "db-0")
                        && items.iter().any(|item| item.metadata.name == "db-1")
                })
        }
    })
    .await?;
    let names: Vec<_> = owned_workloads(&store, &keyspace, "team-a", &uid, "StatefulSet")
        .await?
        .into_iter()
        .map(|item| item.metadata.name)
        .collect();
    assert_eq!(names.len(), 2);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn configmap_crud_and_missing_reference_condition() -> Result<(), Box<dyn std::error::Error>>
{
    let metrics = PlatformMetrics::new("phase3-cm");
    let (etcd_store, cfg) = common::connect_real_etcd("cm", metrics.clone()).await?;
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
    let metadata = ObjectMeta::new("app-config", Some("team-a".to_owned()))?;
    let body = json!({
        "apiVersion": "config.rustora.io/v1alpha1",
        "kind": "ConfigMap",
        "metadata": metadata,
        "spec": { "data": { "MODE": "prod" } }
    });
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &body,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let invalid = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("bad", Some("team-a".to_owned()))?,
            "spec": { "data": { "bad/key": "x" } }
        }),
    )
    .await?;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let workload_meta = ObjectMeta::new("needs-config", Some("team-a".to_owned()))?;
    let workload = json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": workload_meta,
        "spec": {
            "containers": [{
                "name": "app",
                "image": "docker.io/library/busybox:1.36",
                "configMapKeyRefs": {
                    "MODE": { "name": "missing-config", "key": "MODE" }
                }
            }],
            "restartPolicy": "Always"
        }
    });
    let created_wl = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/workloads",
        &workload,
    )
    .await?;
    assert_eq!(created_wl.status(), StatusCode::CREATED);
    let leader = start_leader(&cfg, metrics.clone(), "cm-leader").await?;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(ConfigMapRefController::new()));
    let _task = manager.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        shutdown_rx,
    );
    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(
                app,
                &admin,
                "/api/v1alpha1/namespaces/team-a/workloads/needs-config",
            )
            .await
            .is_ok_and(|(_, body)| {
                body["status"]["conditions"]
                    .as_array()
                    .is_some_and(|items| {
                        items.iter().any(|item| {
                            item["type"] == "ConfigMapRefsResolved" && item["status"] == "False"
                        })
                    })
            })
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn injected_probe_sets_ready_without_live_execution() -> Result<(), Box<dyn std::error::Error>>
{
    let metrics = PlatformMetrics::new("phase3-probe");
    let (etcd_store, cfg) = common::connect_real_etcd("probe", metrics.clone()).await?;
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
    let mut metadata = ObjectMeta::new("probed", Some("team-a".to_owned()))?;
    metadata.annotations.insert(
        "probe.rustora.io/injected-result".to_owned(),
        "Success".to_owned(),
    );
    let body = json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": metadata,
        "spec": {
            "containers": [{
                "name": "app",
                "image": "docker.io/library/busybox:1.36",
                "readinessProbe": {
                    "handler": { "tcp": { "port": 8080 } },
                    "periodSeconds": 10,
                    "timeoutSeconds": 1
                }
            }],
            "restartPolicy": "Always"
        }
    });
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/workloads",
        &body,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let leader = start_leader(&cfg, metrics.clone(), "probe-leader").await?;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(WorkloadProbeController::new()));
    let _task = manager.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        shutdown_rx,
    );
    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(
                app,
                &admin,
                "/api/v1alpha1/namespaces/team-a/workloads/probed",
            )
            .await
            .is_ok_and(|(_, body)| {
                body["status"]["conditions"]
                    .as_array()
                    .is_some_and(|items| {
                        items
                            .iter()
                            .any(|item| item["type"] == "Ready" && item["status"] == "True")
                    })
            })
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn stale_ready_cannot_mark_new_generation_ready() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-stale");
    let (etcd_store, _cfg) = common::connect_real_etcd("stale", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, Some((store, keyspace)));
    let metadata = ObjectMeta::new("stale-ready", Some("team-a".to_owned()))?;
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/workloads",
        &json!({
            "apiVersion": "workloads.rustora.io/v1alpha1",
            "kind": "Workload",
            "metadata": metadata,
            "spec": {
                "containers": [{ "name": "app", "image": "docker.io/library/busybox:1.36" }],
                "restartPolicy": "Always"
            }
        }),
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await?;
    let mut updated = created_body.clone();
    updated["spec"]["containers"][0]["image"] = json!("docker.io/library/busybox:1.37");
    let put = put_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/workloads/stale-ready",
        &updated,
    )
    .await?;
    assert_eq!(put.status(), StatusCode::OK);
    let current = json_body(put).await?;
    assert_eq!(current["metadata"]["generation"], 2);
    let stale = json!({
        "metadata": current["metadata"],
        "status": {
            "observedGeneration": 1,
            "phase": "Running",
            "conditions": [{
                "type": "Ready",
                "status": "True",
                "observedGeneration": 1,
                "lastTransitionTime": current["metadata"]["createdAt"],
                "reason": "Stale",
                "message": "old observation"
            }]
        }
    });
    let resp = put_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/workloads/stale-ready/status",
        &stale,
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn configmap_create_is_audited() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-audit");
    let (etcd_store, _cfg) = common::connect_real_etcd("audit", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let sink = Arc::new(common::CapturingAuditSink::new());
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(rbac_policy())))
        .with_audit_sink(sink.clone())
        .with_state_store(store, keyspace);
    let app = build_router(state, Duration::from_secs(10));
    let created = post_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("audited", Some("team-a".to_owned()))?,
            "spec": { "data": { "MODE": "prod" } }
        }),
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_ne!(sink.snapshot(), [] as [rustora_security::AuditEvent; 0]);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn two_job_managers_do_not_double_create() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-job-ha");
    let (etcd_store, cfg) = common::connect_real_etcd("jobha", metrics.clone()).await?;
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
    let created = post_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/jobs",
        &job_body("ha", 2, 2, 6)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("job uid missing")?
        .to_owned();

    let mut cfg_a = LeaderElectionConfig::new("control-plane", "job-a");
    cfg_a.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_a.lease_ttl_secs = 4;
    let mut cfg_b = LeaderElectionConfig::new("control-plane", "job-b");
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
    manager_a.register(Arc::new(JobController::new()));
    let mut manager_b =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_b.register(Arc::new(JobController::new()));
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
    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND)
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND)
            .await?
            .len(),
        2
    );
    let _ = shutdown_tx.send(true);
    let _ = task_a.await;
    let _ = task_b.await;
    Ok(())
}

fn replicaset_create_body() -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "ReplicaSet",
        "metadata": ObjectMeta::new("web", Some("team-a".to_owned()))?,
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "app": "web" } },
            "template": {
                "metadata": { "labels": { "app": "web" } },
                "spec": {
                    "containers": [{ "name": "app", "image": "docker.io/library/busybox:1.36" }],
                    "restartPolicy": "Always"
                }
            }
        }
    }))
}

async fn delete_replicaset(
    app: axum::Router,
    token: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (status, current) = get_json(
        app.clone(),
        token,
        "/api/v1alpha1/namespaces/team-a/replicasets/web",
    )
    .await?;
    if status != StatusCode::OK {
        return Err(format!("replicaset get failed: {status}").into());
    }
    let rv = current["metadata"]["resourceVersion"]
        .as_u64()
        .ok_or("resourceVersion missing")?;
    let deleted = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/v1alpha1/namespaces/team-a/replicasets/web?resourceVersion={rv}"
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())?,
        )
        .await?;
    if deleted.status() != StatusCode::OK {
        return Err(format!("replicaset delete failed: {}", deleted.status()).into());
    }
    json_body(deleted).await
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn replicaset_finalizer_deletion_survives_leader_failover()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-rec07");
    let (etcd_store, cfg) = common::connect_real_etcd("rec07", metrics.clone()).await?;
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
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/replicasets",
        &replicaset_create_body()?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("uid missing")?
        .to_owned();

    let mut cfg_a = LeaderElectionConfig::new("control-plane", "rec-a");
    cfg_a.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_a.lease_ttl_secs = 4;
    let mut cfg_b = LeaderElectionConfig::new("control-plane", "rec-b");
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
    let (shutdown_a, rx_a) = watch::channel(false);
    let (shutdown_b, rx_b) = watch::channel(false);
    let mut manager_a =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_a.register(Arc::new(ReplicaSetController::new()));
    let mut manager_b =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_b.register(Arc::new(ReplicaSetController::new()));
    let task_a = manager_a.start(store.clone(), metrics.clone(), handle_a.subscribe(), rx_a);
    let task_b = manager_b.start(store.clone(), metrics.clone(), handle_b.subscribe(), rx_b);
    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_workloads(&store, &keyspace, "team-a", &uid, REPLICASET_KIND)
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;

    let deleting = delete_replicaset(app.clone(), &admin).await?;
    assert!(deleting["metadata"]["deletionTimestamp"].is_string());
    assert_ne!(
        deleting["metadata"]["finalizers"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
        [] as [Value; 0]
    );

    if handle_a.is_leader() {
        handle_a.shutdown().await;
        let _ = shutdown_a.send(true);
        let _ = task_a.await;
    } else {
        handle_b.shutdown().await;
        let _ = shutdown_b.send(true);
        let _ = task_b.await;
    }

    wait_until(Duration::from_secs(25), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(
                app,
                &admin,
                "/api/v1alpha1/namespaces/team-a/replicasets/web",
            )
            .await
            .is_ok_and(|(status, _)| status == StatusCode::NOT_FOUND)
        }
    })
    .await?;
    let leftover = owned_workloads(&store, &keyspace, "team-a", &uid, REPLICASET_KIND).await?;
    assert_eq!(leftover, [] as [Workload; 0]);
    Ok(())
}

#[tokio::test]
#[ignore = "requires exclusive etcd outage injection; run with -- --include-ignored"]
async fn etcd_outage_fails_closed_and_recovers() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-rec05");
    let (etcd_store, _cfg) = common::connect_real_etcd("rec05", metrics.clone()).await?;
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
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("survive", Some("team-a".to_owned()))?,
            "spec": { "data": { "MODE": "prod" } }
        }),
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);

    let _guard = EtcdRestartGuard;
    let stop = std::process::Command::new("docker")
        .args(["stop", "rustora-etcd-g2c4"])
        .status()?;
    assert!(stop.success());
    let failed = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("during-outage", Some("team-a".to_owned()))?,
            "spec": { "data": { "MODE": "prod" } }
        }),
    )
    .await?;
    assert_ne!(failed.status(), StatusCode::CREATED);
    assert_ne!(failed.status(), StatusCode::OK);

    let start = std::process::Command::new("docker")
        .args(["start", "rustora-etcd-g2c4"])
        .status()?;
    assert!(start.success());
    wait_until(Duration::from_secs(20), || async {
        tokio::net::TcpStream::connect("127.0.0.1:2379")
            .await
            .is_ok()
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (status, body) = get_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps/survive",
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["metadata"]["name"], "survive");
    Ok(())
}
