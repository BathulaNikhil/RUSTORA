//! WP-P3-04 typed Workload and operator `NodeWorkload` API tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use futures_util::StreamExt;
use http::{Request, StatusCode};
use rustora_api::proto::v1alpha1::ListResourcesRequest;
use rustora_api::proto::v1alpha1::control_plane_resource_service_server::ControlPlaneResourceService;
use rustora_api::{ApiState, ControlPlaneResourceGrpcService, build_router, serve_http};
use rustora_core::{
    ContainerSpec, NodeWorkload, NodeWorkloadSpec, NodeWorkloadStatus, ObjectMeta, RestartPolicy,
    Workload, WorkloadPhase, WorkloadSpec, WorkloadStatus,
};
use rustora_events::EventEngine;
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, ClusterRole, ClusterRoleBinding, PolicyRule, PrincipalKind, RbacAuthorizer, RbacPolicy,
    Role, RoleBinding, RoleRefKind, Subject,
};
use rustora_state::{CompareAndSwap, StateStore};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;
use uuid::Uuid;

fn catalog_rbac_policy() -> RbacPolicy {
    RbacPolicy {
        roles: vec![Role {
            name: "team-a-workload-editor".to_owned(),
            namespace: "team-a".to_owned(),
            rules: vec![
                PolicyRule {
                    api_groups: vec!["workloads.rustora.io".to_owned()],
                    resources: vec!["workloads".to_owned()],
                    verbs: vec![
                        Action::Create,
                        Action::Get,
                        Action::List,
                        Action::Update,
                        Action::Delete,
                        Action::Watch,
                    ],
                },
                PolicyRule {
                    api_groups: vec!["nodes.rustora.io".to_owned()],
                    resources: vec!["nodeworkloads".to_owned()],
                    verbs: vec![Action::Get, Action::List, Action::Update, Action::Watch],
                },
                PolicyRule {
                    api_groups: vec!["config.rustora.io".to_owned()],
                    resources: vec!["configmaps".to_owned()],
                    verbs: vec![Action::List],
                },
                PolicyRule {
                    api_groups: vec!["workloads.rustora.io".to_owned()],
                    resources: vec!["catalog".to_owned()],
                    verbs: vec![Action::Get],
                },
                PolicyRule {
                    api_groups: vec!["platform.rustora.io".to_owned()],
                    resources: vec!["workloads".to_owned(), "widgets".to_owned()],
                    verbs: vec![Action::List, Action::Get],
                },
            ],
        }],
        role_bindings: vec![RoleBinding {
            name: "bind-alice-team-a".to_owned(),
            namespace: "team-a".to_owned(),
            role_kind: RoleRefKind::Role,
            role_name: "team-a-workload-editor".to_owned(),
            subjects: vec![Subject::user("alice@rustora.io")],
        }],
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

fn sample_spec() -> WorkloadSpec {
    WorkloadSpec {
        containers: vec![ContainerSpec {
            name: "app".to_owned(),
            image: "docker.io/library/busybox:1.36".to_owned(),
            command: Vec::new(),
            args: Vec::new(),
            env: std::collections::BTreeMap::new(),
            working_dir: None,
            cpu_limit_millicores: None,
            memory_limit_bytes: None,
            config_map_key_refs: std::collections::BTreeMap::new(),
            liveness_probe: None,
            readiness_probe: None,
            startup_probe: None,
        }],
        restart_policy: RestartPolicy::Always,
        node_name: None,
    }
}

fn create_body(name: &str, namespace: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let metadata = ObjectMeta::new(name, Some(namespace.to_owned()))?;
    Ok(json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": metadata,
        "spec": sample_spec(),
    }))
}

async fn json_body(resp: axum::response::Response) -> Result<Value, Box<dyn std::error::Error>> {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await?;
    Ok(serde_json::from_slice(&bytes)?)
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
    .with_authorizer(Arc::new(RbacAuthorizer::new(catalog_rbac_policy())));
    if let Some((store, keyspace)) = store {
        state = state.with_state_store(store, keyspace);
    }
    build_router(state, Duration::from_secs(10))
}

#[tokio::test]
async fn typed_workload_list_requires_authentication() -> Result<(), Box<dyn std::error::Error>> {
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("phase3-authn"),
        ),
        Duration::from_secs(10),
    );
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn worker_principal_cannot_use_typed_workload_api() -> Result<(), Box<dyn std::error::Error>>
{
    let oidc = common::TestOidcIssuer::generate()?;
    let worker_jwt =
        oidc.issue_token("system:node:worker-a", &[], PrincipalKind::WorkerNode, 300)?;
    let app = auth_app(&oidc, None);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {worker_jwt}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn generic_catalog_plural_is_rejected_after_auth() -> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, None);
    for plural in [
        "workloads",
        "nodeworkloads",
        "configmaps",
        "replicasets",
        "deployments",
        "statefulsets",
        "daemonsets",
        "jobs",
        "cronjobs",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1alpha1/namespaces/team-a/resources/{plural}"
                    ))
                    .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{plural}");
        let body = json_body(resp).await?;
        assert_eq!(body["message"], "typed API required");
    }
    Ok(())
}

#[tokio::test]
async fn unmounted_catalog_kinds_remain_honest_501() -> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let alice = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let app = auth_app(&oidc, None);
    let secrets = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/secrets")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_ne!(secrets.status(), StatusCode::OK);
    let configmaps = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/configmaps")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(configmaps.status(), StatusCode::SERVICE_UNAVAILABLE);
    let node_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/nodeworkloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(node_create.status(), StatusCode::NOT_IMPLEMENTED);
    let catalog = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/catalog")
                .header(http::header::AUTHORIZATION, format!("Bearer {admin}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(catalog.status(), StatusCode::NOT_IMPLEMENTED);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn typed_workload_crud_cas_status_finalizers_and_pagination()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-typed-api");
    let (etcd_store, _cfg) = common::connect_real_etcd("typed-api", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store = Arc::new(etcd_store) as Arc<dyn StateStore>;
    let oidc = common::TestOidcIssuer::generate()?;
    let alice = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let bob = oidc.issue_token("bob@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let app = auth_app(&oidc, Some((store.clone(), keyspace.clone())));

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {bob}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let cross_ns = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-b/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(cross_ns.status(), StatusCode::FORBIDDEN);

    let mut create = create_body("web", "team-a")?;
    create["spec"]["unknownField"] = json!(true);
    let unknown = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(create.to_string()))?,
        )
        .await?;
    assert!(
        unknown.status() == StatusCode::BAD_REQUEST
            || unknown.status() == StatusCode::UNPROCESSABLE_ENTITY
    );

    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_body("web", "team-a")?.to_string()))?,
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Workload = serde_json::from_value(json_body(create_resp).await?)?;
    assert_eq!(created.metadata.generation, 1);
    assert!(created.status.is_none());
    let rv1 = created.metadata.resource_version.as_u64();
    let uid = created.metadata.uid;

    let stored_key = keyspace.catalog_resource_key("Workload", Some("team-a"), "web")?;
    assert!(store.get(&stored_key).await?.is_some());
    let generic_key =
        keyspace.resource_key("platform.rustora.io", "workloads", Some("team-a"), "web")?;
    assert!(store.get(&generic_key).await?.is_none());

    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(get_resp.status(), StatusCode::OK);

    for name in ["web-b", "web-c"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1alpha1/namespaces/team-a/workloads")
                    .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(create_body(name, "team-a")?.to_string()))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let page1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads?limit=1")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(page1.status(), StatusCode::OK);
    let page1_body = json_body(page1).await?;
    assert_eq!(page1_body["items"].as_array().map(Vec::len), Some(1));
    let token = page1_body["continueToken"]
        .as_str()
        .ok_or("expected continueToken")?;
    let page2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1alpha1/namespaces/team-a/workloads?limit=1&continueToken={}",
                    urlencoding_minimal(token)
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(page2.status(), StatusCode::OK);
    let page2_body = json_body(page2).await?;
    assert_eq!(page2_body["items"].as_array().map(Vec::len), Some(1));
    assert_ne!(
        page1_body["items"][0]["metadata"]["name"],
        page2_body["items"][0]["metadata"]["name"]
    );

    let mut update_meta = created.metadata.clone();
    update_meta
        .labels
        .insert("tier".to_owned(), "web".to_owned());
    let metadata_only = json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": update_meta,
        "spec": created.spec,
    });
    let meta_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(metadata_only.to_string()))?,
        )
        .await?;
    assert_eq!(meta_resp.status(), StatusCode::OK);
    let after_meta: Workload = serde_json::from_value(json_body(meta_resp).await?)?;
    assert_eq!(after_meta.metadata.generation, 1);
    let rv_meta = after_meta.metadata.resource_version.as_u64();
    assert!(rv_meta > rv1);

    let mut spec_changed = after_meta.spec.clone();
    spec_changed.restart_policy = RestartPolicy::Never;
    let mut spec_meta = after_meta.metadata.clone();
    spec_meta.uid = uid;
    let spec_update = json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": spec_meta,
        "spec": spec_changed,
    });
    let spec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(spec_update.to_string()))?,
        )
        .await?;
    assert_eq!(spec_resp.status(), StatusCode::OK);
    let after_spec: Workload = serde_json::from_value(json_body(spec_resp).await?)?;
    assert_eq!(after_spec.metadata.generation, 2);

    let stale = json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": after_meta.metadata,
        "spec": after_spec.spec,
    });
    let stale_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(stale.to_string()))?,
        )
        .await?;
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);

    let status_on_main = json!({
        "apiVersion": "workloads.rustora.io/v1alpha1",
        "kind": "Workload",
        "metadata": after_spec.metadata,
        "spec": after_spec.spec,
        "status": {"observedGeneration": 2, "phase": "Pending"},
    });
    let forged = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(status_on_main.to_string()))?,
        )
        .await?;
    assert_eq!(forged.status(), StatusCode::BAD_REQUEST);

    let status_update = json!({
        "metadata": after_spec.metadata,
        "status": WorkloadStatus {
            observed_generation: 2,
            phase: WorkloadPhase::Assigned,
            conditions: Vec::new(),
        },
    });
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web/status")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(status_update.to_string()))?,
        )
        .await?;
    assert_eq!(status_resp.status(), StatusCode::OK);
    let after_status: Workload = serde_json::from_value(json_body(status_resp).await?)?;
    assert_eq!(after_status.metadata.generation, 2);
    assert_eq!(after_status.spec, after_spec.spec);
    assert_eq!(
        after_status.status.as_ref().map(|status| status.phase),
        Some(WorkloadPhase::Assigned)
    );

    let over_observed = json!({
        "metadata": after_status.metadata,
        "status": {"observedGeneration": 9, "phase": "Pending"},
    });
    let over_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web/status")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(over_observed.to_string()))?,
        )
        .await?;
    assert_eq!(over_resp.status(), StatusCode::BAD_REQUEST);

    let concurrent_a = app.clone().oneshot(
        Request::builder()
            .method("PUT")
            .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
            .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "apiVersion": "workloads.rustora.io/v1alpha1",
                    "kind": "Workload",
                    "metadata": after_status.metadata,
                    "spec": after_status.spec,
                })
                .to_string(),
            ))?,
    );
    let mut concurrent_meta = after_status.metadata.clone();
    concurrent_meta
        .annotations
        .insert("race".to_owned(), "b".to_owned());
    let concurrent_b = app.clone().oneshot(
        Request::builder()
            .method("PUT")
            .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
            .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "apiVersion": "workloads.rustora.io/v1alpha1",
                    "kind": "Workload",
                    "metadata": concurrent_meta,
                    "spec": after_status.spec,
                })
                .to_string(),
            ))?,
    );
    let (left, right) = tokio::join!(concurrent_a, concurrent_b);
    let statuses = [left?.status(), right?.status()];
    assert!(statuses.contains(&StatusCode::OK));
    assert!(statuses.contains(&StatusCode::CONFLICT));

    let latest = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    let latest_obj: Workload = serde_json::from_value(json_body(latest).await?)?;
    let mut owner_meta = latest_obj.metadata.clone();
    owner_meta.owner_references = vec![rustora_core::resource::OwnerReference {
        api_version: "apps.rustora.io/v1alpha1".to_owned(),
        kind: "ReplicaSet".to_owned(),
        name: "web-rs".to_owned(),
        uid: Uuid::new_v4(),
        controller: true,
        block_owner_deletion: true,
    }];
    let owner_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "apiVersion": "workloads.rustora.io/v1alpha1",
                        "kind": "Workload",
                        "metadata": owner_meta,
                        "spec": latest_obj.spec,
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(owner_set.status(), StatusCode::OK);
    let owned: Workload = serde_json::from_value(json_body(owner_set).await?)?;
    let mut swapped = owned.metadata.clone();
    swapped.owner_references[0].uid = Uuid::new_v4();
    let swap_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/web")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "apiVersion": "workloads.rustora.io/v1alpha1",
                        "kind": "Workload",
                        "metadata": swapped,
                        "spec": owned.spec,
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(swap_resp.status(), StatusCode::BAD_REQUEST);

    let mut finalizer_body = create_body("locked", "team-a")?;
    finalizer_body["metadata"]["finalizers"] = json!(["keep.workloads.rustora.io"]);
    let locked_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(finalizer_body.to_string()))?,
        )
        .await?;
    assert_eq!(locked_create.status(), StatusCode::CREATED);
    let locked: Workload = serde_json::from_value(json_body(locked_create).await?)?;
    let delete_locked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/v1alpha1/namespaces/team-a/workloads/locked?resourceVersion={}",
                    locked.metadata.resource_version.as_u64()
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(delete_locked.status(), StatusCode::OK);
    let deleting: Workload = serde_json::from_value(json_body(delete_locked).await?)?;
    assert!(deleting.metadata.deletion_timestamp.is_some());
    let still_there = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads/locked")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(still_there.status(), StatusCode::OK);

    let mut clear_finalizers = deleting.metadata.clone();
    clear_finalizers.finalizers.clear();
    let last_finalizer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/workloads/locked")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "apiVersion": "workloads.rustora.io/v1alpha1",
                        "kind": "Workload",
                        "metadata": clear_finalizers,
                        "spec": deleting.spec,
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(last_finalizer.status(), StatusCode::OK);
    let gone = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/workloads/locked")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    let node_meta = ObjectMeta::new("assigned", Some("team-a".to_owned()))?;
    let node_obj = NodeWorkload {
        type_meta: rustora_core::TypeMeta {
            api_version: "nodes.rustora.io/v1alpha1".to_owned(),
            kind: "NodeWorkload".to_owned(),
        },
        metadata: node_meta,
        spec: NodeWorkloadSpec {
            node_name: "worker-a".to_owned(),
            containers: sample_spec().containers,
            restart_policy: RestartPolicy::Always,
            deleted: false,
        },
        status: None,
    };
    let node_key = keyspace.catalog_resource_key("NodeWorkload", Some("team-a"), "assigned")?;
    let node_rv = store
        .put(
            &node_key,
            serde_json::to_vec(&node_obj)?,
            CompareAndSwap::MustNotExist,
        )
        .await?;
    let node_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/nodeworkloads/assigned")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(node_get.status(), StatusCode::OK);
    let mut node_read: NodeWorkload = serde_json::from_value(json_body(node_get).await?)?;
    assert_eq!(node_read.metadata.resource_version, node_rv);
    node_read.metadata.resource_version = node_rv;
    let node_status = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/nodeworkloads/assigned/status")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "metadata": node_read.metadata,
                        "status": NodeWorkloadStatus {
                            observed_generation: 1,
                            phase: rustora_core::NodeWorkloadPhase::Pending,
                            sandbox_id: None,
                            message: None,
                            containers: Vec::new(),
                        },
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(node_status.status(), StatusCode::OK);
    Ok(())
}

fn urlencoding_minimal(value: &str) -> String {
    value.replace('/', "%2F")
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn typed_workload_watch_and_grpc_catalog_cutoff() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("phase3-watch");
    let (etcd_store, _cfg) = common::connect_real_etcd("typed-watch", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();
    let store = Arc::new(etcd_store);
    let oidc = common::TestOidcIssuer::generate()?;
    let alice = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let admin = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let events = EventEngine::with_tracing_dlq(metrics.clone());
    let grpc = ControlPlaneResourceGrpcService::new(
        "rustora-control-plane",
        store.clone() as Arc<dyn StateStore>,
        keyspace.clone(),
        oidc.authenticator.clone(),
        Arc::new(RbacAuthorizer::new(catalog_rbac_policy())),
        Arc::new(common::CapturingAuditSink::new()),
        events,
    );
    let mut list_req = tonic::Request::new(ListResourcesRequest {
        api_group: "platform.rustora.io".to_owned(),
        resource_plural: "workloads".to_owned(),
        namespace: "team-a".to_owned(),
        limit: 10,
    });
    list_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {admin}").parse()?);
    let Err(cutoff) = grpc.list_resources(list_req).await else {
        return Err("generic gRPC workloads plural must be rejected".into());
    };
    assert_eq!(cutoff.code(), tonic::Code::InvalidArgument);

    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(catalog_rbac_policy())))
        .with_state_store(store as Arc<dyn StateStore>, keyspace);
    let app = build_router(state, Duration::from_secs(30));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = serve_http(listener, app, None, async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });
    rustora_security::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let watch_resp = client
        .get(format!(
            "http://{addr}/api/v1alpha1/namespaces/team-a/workloads/watch"
        ))
        .bearer_auth(&alice)
        .send()
        .await?;
    assert_eq!(watch_resp.status(), reqwest::StatusCode::OK);
    let create_resp = client
        .post(format!(
            "http://{addr}/api/v1alpha1/namespaces/team-a/workloads"
        ))
        .bearer_auth(&alice)
        .json(&create_body("watched", "team-a")?)
        .send()
        .await?;
    assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);
    let mut byte_stream = watch_resp.bytes_stream();
    let mut accumulated = String::new();
    let observed = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(chunk) = byte_stream.next().await {
            let bytes = chunk?;
            accumulated.push_str(&String::from_utf8_lossy(&bytes));
            if accumulated.contains("event: watch") && accumulated.contains("watched") {
                return Ok::<bool, reqwest::Error>(true);
            }
        }
        Ok(false)
    })
    .await??;
    assert!(observed, "expected typed watch event, got: {accumulated}");
    drop(byte_stream);
    drop(client);
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    Ok(())
}
