//! Additional WP-P3-08 through WP-P3-14 acceptance tests on real etcd.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use futures_util::StreamExt;
use http::{Request, StatusCode};
use rustora_api::{ApiState, build_router};
use rustora_controller::{
    ConfigMapRefController, ControllerManager, CronJobController, DaemonSetController,
    JobController, ManagerConfig, StatefulSetController, WorkloadProbeController,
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
    let started = std::time::Instant::now();
    while started.elapsed() < timeout {
        if check().await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("timed out waiting for condition".to_owned())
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
    restart: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "apiVersion": "batch.rustora.io/v1alpha1",
        "kind": "Job",
        "metadata": ObjectMeta::new(name, Some("team-a".to_owned()))?,
        "spec": {
            "completions": completions,
            "parallelism": parallelism,
            "backoffLimit": backoff,
            "selector": { "matchLabels": { "job": "batch" } },
            "template": job_template(restart)
        }
    }))
}

fn cron_body(name: &str, policy: &str, history: u32) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "apiVersion": "batch.rustora.io/v1alpha1",
        "kind": "CronJob",
        "metadata": ObjectMeta::new(name, Some("team-a".to_owned()))?,
        "spec": {
            "schedule": "* * * * *",
            "concurrencyPolicy": policy,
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

async fn delete_named(
    app: axum::Router,
    token: &str,
    uri: &str,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    let (status, body) = get_json(app.clone(), token, uri).await?;
    if status != StatusCode::OK {
        return Err(format!("get before delete failed: {status}").into());
    }
    let rv = body["metadata"]["resourceVersion"]
        .as_u64()
        .ok_or("resourceVersion missing")?;
    Ok(app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("{uri}?resourceVersion={rv}"))
                .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())?,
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
    store
        .put(
            &key,
            serde_json::to_vec(&node)?,
            CompareAndSwap::MustNotExist,
        )
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn job_retries_after_injected_failure_and_deletes() -> Result<(), Box<dyn std::error::Error>>
{
    let metrics = PlatformMetrics::new("phase3-job-retry");
    let (etcd_store, cfg) = common::connect_real_etcd("jobretry", metrics.clone()).await?;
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
        &job_body("retry", 1, 1, 2, "OnFailure")?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("job uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "job-retry-leader").await?;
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
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    let first = owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND).await?;
    mark_workload_phase(app.clone(), &admin, &first[0].metadata.name, "Failed").await?;
    wait_until(Duration::from_secs(25), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        let first_name = first[0].metadata.name.clone();
        async move {
            owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND)
                .await
                .is_ok_and(|items| items.iter().any(|item| item.metadata.name != first_name))
        }
    })
    .await?;
    let children = owned_workloads(&store, &keyspace, "team-a", &uid, JOB_KIND).await?;
    let retry = children
        .iter()
        .find(|item| item.metadata.name != first[0].metadata.name)
        .ok_or("retry child missing")?;
    mark_workload_phase(app.clone(), &admin, &retry.metadata.name, "Succeeded").await?;
    wait_until(Duration::from_secs(20), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(app, &admin, "/api/v1alpha1/namespaces/team-a/jobs/retry")
                .await
                .is_ok_and(|(_, body)| body["status"]["succeeded"] == 1)
        }
    })
    .await?;

    let deleted = delete_named(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/jobs/retry",
    )
    .await?;
    assert_eq!(deleted.status(), StatusCode::OK);
    wait_until(Duration::from_secs(25), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(app, &admin, "/api/v1alpha1/namespaces/team-a/jobs/retry")
                .await
                .is_ok_and(|(status, _)| status == StatusCode::NOT_FOUND)
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn job_stale_resource_version_is_conflict() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-job-cas");
    let (etcd_store, _cfg) = common::connect_real_etcd("jobcas", metrics.clone()).await?;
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
        "/api/v1alpha1/namespaces/team-a/jobs",
        &job_body("cas", 1, 1, 6, "Never")?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let mut current = json_body(created).await?;
    let rv = current["metadata"]["resourceVersion"]
        .as_u64()
        .ok_or("resourceVersion missing")?;
    current["metadata"]["resourceVersion"] = json!(rv.saturating_sub(1).max(1));
    if let Some(object) = current.as_object_mut() {
        object.remove("status");
    }
    let stale = put_json(
        app,
        &admin,
        "/api/v1alpha1/namespaces/team-a/jobs/cas",
        &current,
    )
    .await?;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn cronjob_allow_creates_a_second_job_on_the_next_tick()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cron-allow");
    let (etcd_store, cfg) = common::connect_real_etcd("cronallow", metrics.clone()).await?;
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
        &cron_body("allow", "Allow", 3)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("cronjob uid missing")?
        .to_owned();
    let leader = start_leader(&cfg, metrics.clone(), "cron-allow-leader").await?;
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
    wait_until(Duration::from_secs(75), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_jobs(&store, &keyspace, &uid)
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn two_cronjob_managers_do_not_double_fire() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cron-ha");
    let (etcd_store, cfg) = common::connect_real_etcd("cronha", metrics.clone()).await?;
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
        &cron_body("once", "Forbid", 3)?,
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let uid = json_body(created).await?["metadata"]["uid"]
        .as_str()
        .ok_or("cronjob uid missing")?
        .to_owned();

    let mut cfg_a = LeaderElectionConfig::new("control-plane", "cron-a");
    cfg_a.keyspace_prefix = cfg.keyspace_prefix.clone();
    cfg_a.lease_ttl_secs = 4;
    let mut cfg_b = LeaderElectionConfig::new("control-plane", "cron-b");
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
    manager_a.register(Arc::new(JobController::new()));
    manager_a.register(Arc::new(CronJobController::new()));
    let mut manager_b =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager_b.register(Arc::new(JobController::new()));
    manager_b.register(Arc::new(CronJobController::new()));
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

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn daemonset_zero_nodes_and_node_removal() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-ds-life");
    let (etcd_store, cfg) = common::connect_real_etcd("dslife", metrics.clone()).await?;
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
    let body = json!({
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
    let leader = start_leader(&cfg, metrics.clone(), "ds-life-leader").await?;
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
    wait_until(Duration::from_secs(15), || {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            get_json(
                app,
                &admin,
                "/api/v1alpha1/namespaces/team-a/daemonsets/agents",
            )
            .await
            .is_ok_and(|(_, body)| body["status"]["desiredNumberScheduled"] == 0)
        }
    })
    .await?;

    put_fixture_node(&store, &keyspace, "node-a", "batch").await?;
    put_fixture_node(&store, &keyspace, "node-b", "batch").await?;
    wait_until(Duration::from_secs(25), || {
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
    let key = keyspace.catalog_resource_key(NODE_KIND, None, "node-b")?;
    let stored = store.get(&key).await?.ok_or("fixture node missing")?;
    store.delete(&key, stored.resource_version).await?;
    wait_until(Duration::from_secs(25), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_workloads(&store, &keyspace, "team-a", &uid, "DaemonSet")
                .await
                .is_ok_and(|items| items.len() == 1)
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn statefulset_scale_down_and_stable_identity_after_restart()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-sts-scale");
    let (etcd_store, cfg) = common::connect_real_etcd("stsscale", metrics.clone()).await?;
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
    let body = json!({
        "apiVersion": "apps.rustora.io/v1alpha1",
        "kind": "StatefulSet",
        "metadata": ObjectMeta::new("db", Some("team-a".to_owned()))?,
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
    let leader = start_leader(&cfg, metrics.clone(), "sts-scale-leader").await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut manager =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    manager.register(Arc::new(StatefulSetController::new()));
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
            owned_workloads(&store, &keyspace, "team-a", &uid, "StatefulSet")
                .await
                .is_ok_and(|items| items.len() == 2)
        }
    })
    .await?;
    let names_before: Vec<_> = {
        let mut names: Vec<_> = owned_workloads(&store, &keyspace, "team-a", &uid, "StatefulSet")
            .await?
            .into_iter()
            .map(|item| item.metadata.name)
            .collect();
        names.sort();
        names
    };
    assert_eq!(names_before, vec!["db-0".to_owned(), "db-1".to_owned()]);

    let (_, current) = get_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/statefulsets/db",
    )
    .await?;
    let mut update = current.clone();
    update["spec"]["replicas"] = json!(1);
    if let Some(object) = update.as_object_mut() {
        object.remove("status");
    }
    let scaled = put_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/statefulsets/db",
        &update,
    )
    .await?;
    assert_eq!(scaled.status(), StatusCode::OK);
    wait_until(Duration::from_secs(25), || {
        let store = store.clone();
        let keyspace = keyspace.clone();
        let uid = uid.clone();
        async move {
            owned_workloads(&store, &keyspace, "team-a", &uid, "StatefulSet")
                .await
                .is_ok_and(|items| items.len() == 1 && items[0].metadata.name == "db-0")
        }
    })
    .await?;

    let _ = shutdown_tx.send(true);
    let _ = manager_task.await;
    let (_restart_tx, restart_rx) = watch::channel(false);
    let mut restarted =
        ControllerManager::new(ManagerConfig::new(keyspace.clone(), "control-plane")?);
    restarted.register(Arc::new(StatefulSetController::new()));
    let _restarted_task = restarted.start(
        store.clone(),
        metrics.clone(),
        leader.subscribe(),
        restart_rx,
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = owned_workloads(&store, &keyspace, "team-a", &uid, "StatefulSet").await?;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].metadata.name, "db-0");
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn configmap_authz_cas_watch_and_same_namespace_refs()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-cm-api");
    let (etcd_store, cfg) = common::connect_real_etcd("cmapi", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store: Arc<dyn StateStore> = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let stranger = oidc.issue_token("eve@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let app = auth_app(&oidc, Some((store.clone(), keyspace.clone())));

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/configmaps")
                .header(http::header::AUTHORIZATION, format!("Bearer {stranger}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("app-config", Some("team-a".to_owned()))?,
            "spec": { "data": { "MODE": "prod" } }
        }),
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let mut current = json_body(created).await?;
    let rv = current["metadata"]["resourceVersion"]
        .as_u64()
        .ok_or("resourceVersion missing")?;
    current["metadata"]["resourceVersion"] = json!(rv.saturating_sub(1).max(1));
    if let Some(object) = current.as_object_mut() {
        object.remove("status");
    }
    let stale = put_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps/app-config",
        &current,
    )
    .await?;
    assert_eq!(stale.status(), StatusCode::CONFLICT);

    let oversized = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("huge", Some("team-a".to_owned()))?,
            "spec": { "data": { "BLOB": "x".repeat(1_048_577) } }
        }),
    )
    .await?;
    assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);

    let other_ns = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-b/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("other", Some("team-b".to_owned()))?,
            "spec": { "data": { "MODE": "prod" } }
        }),
    )
    .await?;
    assert_eq!(other_ns.status(), StatusCode::CREATED);

    let workload = json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": ObjectMeta::new("needs-config", Some("team-a".to_owned()))?,
        "spec": {
            "containers": [{
                "name": "app",
                "image": "docker.io/library/busybox:1.36",
                "configMapKeyRefs": {
                    "MODE": { "name": "other", "key": "MODE" }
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

    let watch = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/configmaps/watch")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(watch.status(), StatusCode::OK);
    let mut stream = watch.into_body().into_data_stream();
    let created_watch = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/configmaps",
        &json!({
            "apiVersion": "config.rustora.io/v1alpha1",
            "kind": "ConfigMap",
            "metadata": ObjectMeta::new("watched", Some("team-a".to_owned()))?,
            "spec": { "data": { "MODE": "prod" } }
        }),
    )
    .await?;
    assert_eq!(created_watch.status(), StatusCode::CREATED);
    let chunk = tokio::time::timeout(Duration::from_secs(8), stream.next())
        .await?
        .ok_or("watch stream ended")??;
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("watched") || text.contains("ADDED") || text.contains("configmaps"));

    let leader = start_leader(&cfg, metrics.clone(), "cm-api-leader").await?;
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
async fn injected_probe_failure_keeps_ready_false() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-probe-fail");
    let (etcd_store, cfg) = common::connect_real_etcd("probefail", metrics.clone()).await?;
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
    let mut metadata = ObjectMeta::new("failing", Some("team-a".to_owned()))?;
    metadata.annotations.insert(
        "probe.rustora.io/injected-result".to_owned(),
        "Failure".to_owned(),
    );
    let created = post_json(
        app.clone(),
        &admin,
        "/api/v1alpha1/namespaces/team-a/workloads",
        &json!({
            "apiVersion": "workloads.rustora.io/v1alpha1",
            "kind": "Workload",
            "metadata": metadata,
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "docker.io/library/busybox:1.36",
                    "livenessProbe": {
                        "handler": { "tcp": { "port": 8080 } },
                        "periodSeconds": 10,
                        "timeoutSeconds": 1
                    }
                }],
                "restartPolicy": "Always"
            }
        }),
    )
    .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let leader = start_leader(&cfg, metrics.clone(), "probe-fail-leader").await?;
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
                "/api/v1alpha1/namespaces/team-a/workloads/failing",
            )
            .await
            .is_ok_and(|(_, body)| {
                body["status"]["conditions"]
                    .as_array()
                    .is_some_and(|items| {
                        items
                            .iter()
                            .any(|item| item["type"] == "Ready" && item["status"] == "False")
                    })
            })
        }
    })
    .await?;
    Ok(())
}
