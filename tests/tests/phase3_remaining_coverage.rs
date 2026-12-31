//! Remaining WP-P3-08 through WP-P3-12 coverage on real etcd.

#![allow(clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use rustora_api::{ApiState, build_router};
use rustora_controller::{
    ControllerManager, CronJobController, DaemonSetController, JobController, ManagerConfig,
    StatefulSetController,
};
use rustora_core::{
    JOB_KIND, Job, NODE_KIND, NodeRecord, ObjectMeta, WORKLOAD_KIND, Workload, catalog_by_kind,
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
            return Err("timed out waiting for Phase 3 coverage condition".to_owned());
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

fn cron_body(
    name: &str,
    policy: &str,
    history: u32,
    suspend: bool,
) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "apiVersion": "batch.rustora.io/v1alpha1",
        "kind": "CronJob",
        "metadata": ObjectMeta::new(name, Some("team-a".to_owned()))?,
        "spec": {
            "schedule": "* * * * *",
            "concurrencyPolicy": policy,
            "suspend": suspend,
            "successfulJobsHistoryLimit": history,
            "failedJobsHistoryLimit": history,
            "jobTemplate": {
                "completions": 1,
                "parallelism": 1,
                "backoffLimit": 6,
                "selector": { "matchLabels": { "job": "batch" } },
                "template": job_template("Never")
            }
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
    owner_uid: &str,
    owner_kind: &str,
) -> Result<Vec<Workload>, Box<dyn std::error::Error>> {
    let entry = catalog_by_kind(WORKLOAD_KIND).ok_or("Workload catalog entry missing")?;
    let prefix = keyspace.catalog_collection_prefix(*entry, "team-a")?;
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

async fn put_fixture_node(
    store: &Arc<dyn StateStore>,
    keyspace: &rustora_state::Keyspace,
    name: &str,
    pool: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut metadata = ObjectMeta::new(name, None)?;
    metadata.labels.insert("pool".to_owned(), pool.to_owned());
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
    let cas = match store.get(&key).await? {
        Some(existing) => CompareAndSwap::ExpectedVersion(existing.resource_version),
        None => CompareAndSwap::MustNotExist,
    };
    store.put(&key, serde_json::to_vec(&node)?, cas).await?;
    Ok(())
}

fn daemonset_body() -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "DaemonSet",
        "metadata": ObjectMeta::new("agents", Some("team-a".to_owned()))?,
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
    }))
}

fn statefulset_body(replicas: u32) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "StatefulSet",
        "metadata": ObjectMeta::new("db", Some("team-a".to_owned()))?,
        "spec": {
            "replicas": replicas,
            "selector": { "matchLabels": { "app": "db" } },
            "template": {
                "metadata": { "labels": { "app": "db" } },
                "spec": {
                    "containers": [{ "name": "db", "image": "docker.io/library/busybox:1.36" }],
                    "restartPolicy": "Always"
                }
            }
        }
    }))
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn job_reaches_two_completions_from_durable_status() -> Result<(), Box<dyn std::error::Error>>
{
    let metrics = PlatformMetrics::new("phase3-job-two");
    let (etcd_store, cfg) = common::connect_real_etcd("jobtwo", metrics.clone()).await?;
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
        &json!({
            "apiVersion": "batch.rustora.io/v1alpha1",
            "kind": "Job",
            "metadata": ObjectMeta::new("pair", Some("team-a".to_owned()))?,
            "spec": {
                "completions": 2,
                "parallelism": 2,
                "backoffLimit": 6,
                "selector": { "matchLabels": { "job": "batch" } },
                "template": job_template("Never")
            }
        }),
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("job uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "job-two-leader").await?;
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
            owned_workloads(&store, &keyspace, &uid, "Job")
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    let children = owned_workloads(&store, &keyspace, &uid, "Job").await?;
    for child in &children {
        mark_workload_phase(app.clone(), &admin, &child.metadata.name, "Succeeded").await?;
    }
    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(app, &admin, "/api/v1alpha1/namespaces/team-a/jobs/pair")
                .await
                .is_ok_and(|(_, body)| body["status"]["succeeded"] == 2)
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn cronjob_suspend_blocks_job_creation() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cron-suspend");
    let (etcd_store, cfg) = common::connect_real_etcd("cronsus", metrics.clone()).await?;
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
        "/api/v1alpha1/namespaces/team-a/cronjobs",
        &cron_body("paused", "Allow", 3, true)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("cronjob uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "cron-suspend-leader").await?;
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
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(owned_jobs(&store, &keyspace, &uid).await?.len(), 0);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn cronjob_restart_does_not_refire_the_same_tick() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cron-restart");
    let (etcd_store, cfg) = common::connect_real_etcd("cronrst", metrics.clone()).await?;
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
        "/api/v1alpha1/namespaces/team-a/cronjobs",
        &cron_body("restart", "Forbid", 3, false)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("cronjob uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "cron-restart-leader").await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(JobController::new()));
    manager.register(Arc::new(CronJobController::new()));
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
            owned_jobs(&store, &keyspace, &uid)
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    let (_, before) = get_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/cronjobs/restart",
    )
    .await?;
    let last = before["status"]["lastScheduleTime"]
        .as_str()
        .ok_or("lastScheduleTime missing")?
        .to_owned();
    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    let (_restart_tx, restart_rx) = watch::channel(false);
    let mut restarted =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    restarted.register(Arc::new(JobController::new()));
    restarted.register(Arc::new(CronJobController::new()));
    let _restarted_task = restarted.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        restart_rx,
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(owned_jobs(&store, &keyspace, &uid).await?.len(), 1);
    let (_, after) = get_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/cronjobs/restart",
    )
    .await?;
    assert_eq!(after["status"]["lastScheduleTime"], last);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn cronjob_replace_and_history_limit() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cron-replace");
    let (etcd_store, cfg) = common::connect_real_etcd("cronrep", metrics.clone()).await?;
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
        "/api/v1alpha1/namespaces/team-a/cronjobs",
        &cron_body("replace", "Replace", 0, false)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("cronjob uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "cron-replace-leader").await?;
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
    let first = owned_jobs(&store, &keyspace, &uid).await?;
    let first_job = first.first().ok_or("first CronJob child missing")?;
    let first_name = first_job.metadata.name.clone();
    let first_uid = first_job.metadata.uid.to_string();
    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let first_uid = first_uid.clone();
        async move {
            owned_workloads(&store, &keyspace, &first_uid, "Job")
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    let children = owned_workloads(&store, &keyspace, &first_uid, "Job").await?;
    let child = children.first().ok_or("first Job Workload missing")?;
    mark_workload_phase(app, &admin, &child.metadata.name, "Succeeded").await?;
    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        let first_name = first_name.clone();
        async move {
            owned_jobs(&store, &keyspace, &uid)
                .await
                .is_ok_and(|items| {
                    items.iter().any(|job| {
                        job.metadata.name == first_name
                            && job.status.as_ref().is_some_and(|status| {
                                status
                                    .conditions
                                    .iter()
                                    .any(|condition| condition.r#type == "Complete")
                            })
                    })
                })
        }
    })
    .await?;
    wait_until(Duration::from_secs(75), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        let first_name = first_name.clone();
        async move {
            owned_jobs(&store, &keyspace, &uid)
                .await
                .is_ok_and(|items| items.iter().any(|job| job.metadata.name != first_name))
        }
    })
    .await?;
    wait_until(Duration::from_secs(25), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        let first_name = first_name.clone();
        async move {
            owned_jobs(&store, &keyspace, &uid)
                .await
                .is_ok_and(|items| items.iter().all(|job| job.metadata.name != first_name))
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn daemonset_label_change_and_restart_recovery() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-ds-restart");
    let (etcd_store, cfg) = common::connect_real_etcd("dsrst", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    put_fixture_node(&store, &keyspace, "node-a", "batch").await?;
    put_fixture_node(&store, &keyspace, "node-b", "batch").await?;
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
        "/api/v1alpha1/namespaces/team-a/daemonsets",
        &daemonset_body()?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("daemonset uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "ds-restart-leader").await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(DaemonSetController::new()));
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
            owned_workloads(&store, &keyspace, &uid, "DaemonSet")
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    let (restart_tx, restart_rx) = watch::channel(false);
    let mut restarted =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    restarted.register(Arc::new(DaemonSetController::new()));
    let restarted_task = restarted.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        restart_rx,
    );
    wait_until(Duration::from_secs(20), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_workloads(&store, &keyspace, &uid, "DaemonSet")
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    put_fixture_node(&store, &keyspace, "node-b", "other").await?;
    wait_until(Duration::from_secs(25), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_workloads(&store, &keyspace, &uid, "DaemonSet")
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    let _ = restart_tx.send(true);
    let _ = restarted_task.await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn statefulset_two_managers_and_stale_resource_version()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-sts-ha");
    let (etcd_store, cfg) = common::connect_real_etcd("stsha", metrics.clone()).await?;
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
        "/api/v1alpha1/namespaces/team-a/statefulsets",
        &statefulset_body(2)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("statefulset uid missing")?
        .to_owned();
    let mut cfg_a = LeaderElectionConfig::new("control-plane", "sts-a");
    cfg_a.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_a.lease_ttl_secs = 4;
    let mut cfg_b = LeaderElectionConfig::new("control-plane", "sts-b");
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
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager_a =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_a.register(Arc::new(StatefulSetController::new()));
    let mut manager_b =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_b.register(Arc::new(StatefulSetController::new()));
    let _task_a = manager_a.start(
        store.clone(),
        metrics.clone(),
        handle_a.subscribe(),
        shutdown_rx.clone(),
    );
    let _task_b = manager_b.start(
        store.clone(),
        metrics.clone(),
        handle_b.subscribe(),
        shutdown_rx,
    );
    wait_until(Duration::from_secs(25), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_workloads(&store, &keyspace, &uid, "StatefulSet")
                .await
                .is_ok_and(|items| {
                    let mut names: Vec<_> = items
                        .iter()
                        .map(|item| item.metadata.name.clone())
                        .collect();
                    names.sort();
                    names == ["db-0", "db-1"]
                })
        }
    })
    .await?;
    let (_, current) = get_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/statefulsets/db",
    )
    .await?;
    let mut stale = current.clone();
    if let Some(object) = stale.as_object_mut() {
        object.remove("status");
    }
    let current_rv = stale["metadata"]["resourceVersion"]
        .as_u64()
        .ok_or("resourceVersion missing")?;
    stale["metadata"]["resourceVersion"] = json!(current_rv.saturating_sub(1).max(1));
    let stale_resp = put_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/statefulsets/db",
        &stale,
    )
    .await?;
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn configmap_concurrent_updates_have_one_winner() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cm-cas");
    let (etcd_store, _cfg) = common::connect_real_etcd("cmcas", metrics).await?;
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
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("shared", Some("team-a".to_owned()))?,
            "spec": { "data": { "MODE": "prod" } }
        }),
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let (_, current) = get_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps/shared",
    )
    .await?;
    let mut first = current.clone();
    let mut second = current;
    if let Some(object) = first.as_object_mut() {
        object.remove("status");
    }
    if let Some(object) = second.as_object_mut() {
        object.remove("status");
    }
    first["spec"]["data"]["MODE"] = json!("blue");
    second["spec"]["data"]["MODE"] = json!("green");
    let first_fut = put_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps/shared",
        &first,
    );
    let second_fut = put_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps/shared",
        &second,
    );
    let (first_resp, second_resp) = tokio::join!(first_fut, second_fut);
    let statuses = [first_resp?.status(), second_resp?.status()];
    let winners = statuses
        .iter()
        .filter(|status| **status == StatusCode::OK)
        .count();
    let conflicts = statuses
        .iter()
        .filter(|status| **status == StatusCode::CONFLICT)
        .count();
    assert_eq!(winners, 1);
    assert_eq!(conflicts, 1);
    Ok(())
}
