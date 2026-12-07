//! End-to-end Phase 1 Control Plane API (REST + gRPC + TLS/mTLS), Security (OIDC + RBAC + Audit),
//! Event Engine (ordering, retries, dead-letter, isolation), and Observability integration tests.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use futures_util::StreamExt;
use http::{Request, StatusCode};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustora_api::proto::v1alpha1::control_plane_meta_service_server::ControlPlaneMetaService;
use rustora_api::proto::v1alpha1::control_plane_resource_service_server::ControlPlaneResourceService;
use rustora_api::proto::v1alpha1::{
    CreateResourceRequest, DeleteResourceRequest, GetLeadershipStatusRequest, GetResourceRequest,
    ListResourcesRequest, UpdateResourceRequest,
};
use rustora_api::{
    ApiState, ControlPlaneMetaGrpcService, ControlPlaneResourceGrpcService, DeleteResourceResponse,
    ResourceListResponse, build_router, serve_http,
};
use rustora_core::{ObjectEnvelope, RetryPolicy, TlsConfig};
use rustora_events::{
    ConsumerConfig, ConsumerError, DeadLetterRecord, DeadLetterSink, DomainEvent, EventConsumer,
    EventEngine, EventType,
};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    Action, AuditOutcome, ClusterRole, ClusterRoleBinding, PolicyRule, PrincipalKind,
    RbacAuthorizer, RbacPolicy, Role, RoleBinding, RoleRefKind, Subject, build_client_tls_config,
    build_server_tls_config, ensure_crypto_provider,
};
use rustora_state::{LeadershipState, StateStore};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;

#[derive(Debug, Default)]
struct RecordingConsumer {
    received: Arc<Mutex<Vec<DomainEvent>>>,
}

#[async_trait::async_trait]
impl EventConsumer for RecordingConsumer {
    fn name(&self) -> &'static str {
        "recording-consumer"
    }

    async fn handle(&self, event: &DomainEvent) -> std::result::Result<(), ConsumerError> {
        if let Ok(mut guard) = self.received.lock() {
            guard.push(event.clone());
        }
        Ok(())
    }
}

#[derive(Debug)]
struct FlakyThenOkConsumer {
    failures_before_ok: usize,
    attempts: Arc<AtomicUsize>,
    delivered: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl EventConsumer for FlakyThenOkConsumer {
    fn name(&self) -> &'static str {
        "flaky-consumer"
    }

    async fn handle(&self, event: &DomainEvent) -> std::result::Result<(), ConsumerError> {
        let prev = self.attempts.fetch_add(1, Ordering::SeqCst);
        if prev < self.failures_before_ok {
            return Err(ConsumerError::Transient(format!(
                "simulated transient failure #{prev}"
            )));
        }
        if let Ok(mut guard) = self.delivered.lock() {
            guard.push(format!(
                "{}:{}",
                event.partition_key,
                event.resource_version.as_u64()
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct PermanentFailConsumer;

#[async_trait::async_trait]
impl EventConsumer for PermanentFailConsumer {
    fn name(&self) -> &'static str {
        "permanent-fail-consumer"
    }

    async fn handle(&self, _event: &DomainEvent) -> std::result::Result<(), ConsumerError> {
        Err(ConsumerError::Permanent("poison payload".to_owned()))
    }
}

#[derive(Debug)]
struct AlwaysTransientFailConsumer;

#[async_trait::async_trait]
impl EventConsumer for AlwaysTransientFailConsumer {
    fn name(&self) -> &'static str {
        "transient-exhaust-consumer"
    }

    async fn handle(&self, _event: &DomainEvent) -> std::result::Result<(), ConsumerError> {
        Err(ConsumerError::Transient(
            "downstream unavailable".to_owned(),
        ))
    }
}

#[derive(Debug, Default)]
struct CapturingDlq {
    records: Arc<Mutex<Vec<DeadLetterRecord>>>,
}

#[async_trait::async_trait]
impl DeadLetterSink for CapturingDlq {
    async fn record(&self, record: DeadLetterRecord) {
        if let Ok(mut guard) = self.records.lock() {
            guard.push(record);
        }
    }
}

fn sample_rbac_policy() -> RbacPolicy {
    RbacPolicy {
        roles: vec![Role {
            name: "team-a-editor".to_owned(),
            namespace: "team-a".to_owned(),
            rules: vec![PolicyRule {
                api_groups: vec!["platform.rustora.io".to_owned()],
                resources: vec!["workloads".to_owned()],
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
        role_bindings: vec![RoleBinding {
            name: "bind-alice-team-a".to_owned(),
            namespace: "team-a".to_owned(),
            role_kind: RoleRefKind::Role,
            role_name: "team-a-editor".to_owned(),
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

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
#[allow(clippy::too_many_lines)]
async fn rest_crud_security_rbac_audit_events_and_metrics_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("rustora-control-plane");
    let (etcd_store, _cfg) = common::connect_real_etcd("rest-e2e", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();

    let mut health = HealthRegistry::new();
    health.register(etcd_store.clone());

    let oidc = common::TestOidcIssuer::generate()?;
    let audit = common::CapturingAuditSink::new();
    let events = EventEngine::with_tracing_dlq(metrics.clone());

    let received_events = Arc::new(Mutex::new(Vec::<DomainEvent>::new()));
    events
        .register_consumer(
            Arc::new(RecordingConsumer {
                received: Arc::clone(&received_events),
            }),
            ConsumerConfig::default(),
        )
        .await?;

    let state = ApiState::new("rustora-control-plane", health, metrics.clone())
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(sample_rbac_policy())))
        .with_audit_sink(Arc::new(audit.clone()))
        .with_state_store(Arc::new(etcd_store), keyspace)
        .with_events(events.clone());

    let app = build_router(state, Duration::from_secs(10));

    // 1. Readiness check returns 200 OK with healthy etcd.
    let ready = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(ready.status(), StatusCode::OK);

    // 1b. Unknown route returns structured ApiErrorResponse JSON (404 NotFound + requestId).
    let not_found_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/does-not-exist")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);
    let nf_env: rustora_api::ApiErrorResponse = serde_json::from_slice(
        &axum::body::to_bytes(not_found_resp.into_body(), 1024 * 16).await?,
    )?;
    assert_eq!(nf_env.code, rustora_core::ErrorCode::NotFound);
    assert_eq!(nf_env.status, 404);
    assert!(nf_env.request_id.as_deref().is_some_and(|s| !s.is_empty()));

    // 2. Missing Authorization header -> 401 Unauthorized + Denied audit record.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Expired JWT -> 401 Unauthorized.
    let expired_jwt = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, -120)?;
    let expired_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {expired_jwt}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(expired_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid JWT for unauthorized user (deny-by-default) -> 403 Forbidden.
    let bob_jwt = oidc.issue_token("bob@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let denied_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(denied_resp.status(), StatusCode::FORBIDDEN);

    // 5. Alice has RoleBinding in team-a ONLY -> team-b MUST return 403 Forbidden.
    let alice_jwt = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let create_payload = serde_json::to_vec(&json!({
        "kind": "Workload",
        "name": "checkout-api",
        "labels": {"tier": "backend"},
        "spec": {"image": "registry.rustora.io/checkout:1.0.0", "replicas": 2}
    }))?;

    let cross_ns = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-b/resources/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_payload.clone()))?,
        )
        .await?;
    assert_eq!(cross_ns.status(), StatusCode::FORBIDDEN);

    // 6. Create in team-a -> 201 Created with etcd resourceVersion & correlation header.
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .header("x-request-id", "corr-create-001")
                .body(Body::from(create_payload.clone()))?,
        )
        .await?;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_bytes = axum::body::to_bytes(create_resp.into_body(), 1024 * 64).await?;
    let created: ObjectEnvelope<serde_json::Value, serde_json::Value> =
        serde_json::from_slice(&created_bytes)?;
    assert_eq!(created.metadata.name, "checkout-api");
    assert!(created.metadata.resource_version.as_u64() > 0);
    let rv1 = created.metadata.resource_version.as_u64();

    // 7. Duplicate create -> 409 Conflict (AlreadyExists).
    let dup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_payload))?,
        )
        .await?;
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

    // 8. List & Get return the persisted object from real etcd.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list: ResourceListResponse =
        serde_json::from_slice(&axum::body::to_bytes(list_resp.into_body(), 1024 * 64).await?)?;
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].metadata.name, "checkout-api");

    // 9. Update with stale resourceVersion -> 409 Conflict.
    let stale_update = serde_json::to_vec(&json!({
        "kind": "Workload",
        "name": "checkout-api",
        "resourceVersion": rv1 + 50,
        "spec": {"image": "registry.rustora.io/checkout:2.0.0", "replicas": 5}
    }))?;
    let conflict_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads/checkout-api")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(stale_update))?,
        )
        .await?;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    // 10. Update with exact resourceVersion -> 200 OK & incremented generation.
    let valid_update = serde_json::to_vec(&json!({
        "kind": "Workload",
        "name": "checkout-api",
        "resourceVersion": rv1,
        "spec": {"image": "registry.rustora.io/checkout:2.0.0", "replicas": 5}
    }))?;
    let updated_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads/checkout-api")
                .header(http::header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .header("x-request-id", "corr-update-002")
                .body(Body::from(valid_update))?,
        )
        .await?;
    assert_eq!(updated_resp.status(), StatusCode::OK);
    let updated: ObjectEnvelope<serde_json::Value, serde_json::Value> =
        serde_json::from_slice(&axum::body::to_bytes(updated_resp.into_body(), 1024 * 64).await?)?;
    assert_eq!(updated.metadata.generation, 2);
    let rv2 = updated.metadata.resource_version.as_u64();
    assert!(rv2 > rv1);

    // 11. Delete with current resourceVersion -> 200 OK.
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/v1alpha1/namespaces/team-a/resources/workloads/checkout-api?resourceVersion={rv2}"
                ))
                .header(http::header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header("x-request-id", "corr-delete-003")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(del_resp.status(), StatusCode::OK);
    let deleted: DeleteResourceResponse =
        serde_json::from_slice(&axum::body::to_bytes(del_resp.into_body(), 1024 * 64).await?)?;
    assert!(deleted.deleted);

    // 12. Graceful EventEngine drain & assert exact event ordering + correlation IDs.
    events.shutdown().await;
    let delivered = received_events.lock().map_or_default(|g| g.clone());
    assert_eq!(delivered.len(), 3);
    assert_eq!(delivered[0].event_type, EventType::ResourceCreated);
    assert_eq!(delivered[0].correlation_id, "corr-create-001");
    assert_eq!(delivered[1].event_type, EventType::ResourceUpdated);
    assert_eq!(delivered[1].correlation_id, "corr-update-002");
    assert_eq!(delivered[2].event_type, EventType::ResourceDeleted);
    assert_eq!(delivered[2].correlation_id, "corr-delete-003");

    // 13. Assert Audit trail recorded both Denied and Allowed decisions.
    let audit_records = audit.snapshot();
    assert!(
        audit_records
            .iter()
            .any(|e| e.outcome == AuditOutcome::Denied),
        "expected denied audit entries"
    );
    assert!(
        audit_records
            .iter()
            .any(|e| e.outcome == AuditOutcome::Allowed && e.request_id == "corr-create-001"),
        "expected allowed audit entry carrying request_id"
    );

    // 14. Assert /metrics exposes HTTP, etcd, authz, event, and readiness metrics.
    let metrics_resp = app
        .oneshot(Request::builder().uri("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        axum::body::to_bytes(metrics_resp.into_body(), 1024 * 256)
            .await?
            .to_vec(),
    )?;
    assert!(metrics_text.contains("rustora_http_requests_total"));
    assert!(metrics_text.contains("rustora_http_request_duration_seconds"));
    assert!(metrics_text.contains("rustora_etcd_connected 1"));
    assert!(metrics_text.contains("rustora_etcd_operations_total"));
    assert!(metrics_text.contains("rustora_authz_decisions_total"));
    assert!(metrics_text.contains("rustora_events_published_total"));
    assert!(metrics_text.contains("rustora_events_delivered_total"));
    assert!(metrics_text.contains("rustora_service_ready 1"));
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn rest_sse_watch_stream_over_real_http_and_etcd() -> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("rustora-sse-watch");
    let (etcd_store, _cfg) = common::connect_real_etcd("sse-watch", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();

    let oidc = common::TestOidcIssuer::generate()?;
    let alice_jwt = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;

    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(sample_rbac_policy())))
        .with_state_store(Arc::new(etcd_store), keyspace);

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

    ensure_crypto_provider();
    let client = reqwest::Client::new();
    let watch_resp = client
        .get(format!(
            "http://{addr}/api/v1alpha1/namespaces/team-a/watch/workloads"
        ))
        .bearer_auth(&alice_jwt)
        .send()
        .await?;
    assert_eq!(watch_resp.status(), reqwest::StatusCode::OK);

    // Mutate a resource over REST while SSE watch is active.
    let create_resp = client
        .post(format!(
            "http://{addr}/api/v1alpha1/namespaces/team-a/resources/workloads"
        ))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "kind": "Workload",
            "name": "streamed-app",
            "spec": {"replicas": 1}
        }))
        .send()
        .await?;
    assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);

    // Read SSE stream frames until we observe our Put event.
    let mut byte_stream = watch_resp.bytes_stream();
    let mut accumulated = String::new();
    let observed = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(chunk) = byte_stream.next().await {
            let bytes = chunk?;
            accumulated.push_str(&String::from_utf8_lossy(&bytes));
            if accumulated.contains("event: watch") && accumulated.contains("streamed-app") {
                return Ok::<bool, reqwest::Error>(true);
            }
        }
        Ok(false)
    })
    .await??;
    assert!(
        observed,
        "expected SSE watch event containing streamed-app, got: {accumulated}"
    );

    // Close active SSE stream and HTTP keep-alive connections so graceful shutdown drains cleanly.
    drop(byte_stream);
    drop(client);

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn grpc_resource_service_enforces_oidc_rbac_and_persists_to_etcd()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("rustora-grpc-e2e");
    let (etcd_store, _cfg) = common::connect_real_etcd("grpc-e2e", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();

    let oidc = common::TestOidcIssuer::generate()?;
    let audit = common::CapturingAuditSink::new();
    let events = EventEngine::with_tracing_dlq(metrics);

    let grpc_svc = ControlPlaneResourceGrpcService::new(
        "rustora-control-plane",
        Arc::new(etcd_store) as Arc<dyn StateStore>,
        keyspace,
        oidc.authenticator.clone(),
        Arc::new(RbacAuthorizer::new(sample_rbac_policy())),
        Arc::new(audit.clone()),
        events.clone(),
    );

    // 1. Missing bearer token -> UNAUTHENTICATED.
    let Err(unauth_err) = grpc_svc
        .get_resource(tonic::Request::new(GetResourceRequest {
            api_group: "platform.rustora.io".to_owned(),
            resource_plural: "workloads".to_owned(),
            namespace: "team-a".to_owned(),
            name: "grpc-app".to_owned(),
        }))
        .await
    else {
        return Err("unauthenticated gRPC call must fail".into());
    };
    assert_eq!(unauth_err.code(), tonic::Code::Unauthenticated);

    // 2. Unauthorized user -> PERMISSION_DENIED.
    let bob_jwt = oidc.issue_token("bob@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;
    let mut denied_req = tonic::Request::new(GetResourceRequest {
        api_group: "platform.rustora.io".to_owned(),
        resource_plural: "workloads".to_owned(),
        namespace: "team-a".to_owned(),
        name: "grpc-app".to_owned(),
    });
    denied_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {bob_jwt}").parse()?);
    let Err(denied_err) = grpc_svc.get_resource(denied_req).await else {
        return Err("unauthorized gRPC call must be denied".into());
    };
    assert_eq!(denied_err.code(), tonic::Code::PermissionDenied);

    // 3. Authorized cluster admin performs full Create -> Get -> List -> Update -> Delete lifecycle.
    let admin_jwt = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;

    let mut create_req = tonic::Request::new(CreateResourceRequest {
        api_group: "platform.rustora.io".to_owned(),
        resource_plural: "workloads".to_owned(),
        namespace: "team-a".to_owned(),
        name: "grpc-app".to_owned(),
        payload_json: br#"{"replicas":2}"#.to_vec(),
    });
    create_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {admin_jwt}").parse()?);
    let created = grpc_svc.create_resource(create_req).await?.into_inner();
    assert!(created.resource_version > 0);
    assert_eq!(created.payload_json, br#"{"replicas":2}"#);

    let mut list_req = tonic::Request::new(ListResourcesRequest {
        api_group: "platform.rustora.io".to_owned(),
        resource_plural: "workloads".to_owned(),
        namespace: "team-a".to_owned(),
        limit: 50,
    });
    list_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {admin_jwt}").parse()?);
    let listed = grpc_svc.list_resources(list_req).await?.into_inner();
    assert_eq!(listed.items.len(), 1);

    let mut update_req = tonic::Request::new(UpdateResourceRequest {
        api_group: "platform.rustora.io".to_owned(),
        resource_plural: "workloads".to_owned(),
        namespace: "team-a".to_owned(),
        name: "grpc-app".to_owned(),
        expected_resource_version: created.resource_version,
        payload_json: br#"{"replicas":5}"#.to_vec(),
    });
    update_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {admin_jwt}").parse()?);
    let updated = grpc_svc.update_resource(update_req).await?.into_inner();
    assert!(updated.resource_version > created.resource_version);

    let mut del_req = tonic::Request::new(DeleteResourceRequest {
        api_group: "platform.rustora.io".to_owned(),
        resource_plural: "workloads".to_owned(),
        namespace: "team-a".to_owned(),
        name: "grpc-app".to_owned(),
        expected_resource_version: updated.resource_version,
    });
    del_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {admin_jwt}").parse()?);
    let deleted = grpc_svc.delete_resource(del_req).await?.into_inner();
    assert!(deleted.deleted_at_revision > updated.resource_version);

    events.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tls_mtls_http_server_accepts_verified_client_and_rejects_anonymous_client()
-> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let dir = tempfile::tempdir()?;

    // Build real CA + server leaf + client leaf with rcgen.
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "RUSTORA Test Root CA");
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate()?;
    let srv_params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer)?;

    let cli_key = KeyPair::generate()?;
    let cli_params = CertificateParams::new(vec!["rustora-agent.local".to_owned()])?;
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer)?;

    let ca_path = dir.path().join("ca.pem");
    let srv_cert_path = dir.path().join("srv.pem");
    let srv_key_path = dir.path().join("srv.key");
    let cli_cert_path = dir.path().join("cli.pem");
    let cli_key_path = dir.path().join("cli.key");

    std::fs::write(&ca_path, ca_cert.pem())?;
    std::fs::write(&srv_cert_path, srv_cert.pem())?;
    std::fs::write(&srv_key_path, srv_key.serialize_pem())?;
    std::fs::write(&cli_cert_path, cli_cert.pem())?;
    std::fs::write(&cli_key_path, cli_key.serialize_pem())?;

    // Phase 1 regression: unset client_cert_mode + client_ca_path => Required mTLS.
    let tls_cfg = TlsConfig {
        enabled: true,
        cert_path: Some(srv_cert_path),
        key_path: Some(srv_key_path),
        client_ca_path: Some(ca_path.clone()),
        client_cert_mode: None,
    };
    let server_tls = build_server_tls_config(&tls_cfg)?;

    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("rustora-mtls-test"),
        ),
        Duration::from_secs(10),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = serve_http(listener, app, Some(server_tls), async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // 1. Client WITH valid client cert completes mTLS handshake and gets 200 OK on /healthz.
    let mtls_client_cfg = build_client_tls_config(
        &ca_path,
        Some(cli_cert_path.as_path()),
        Some(cli_key_path.as_path()),
    )?;
    let connector = tokio_rustls::TlsConnector::from(mtls_client_cfg);
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let mut tls_stream = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    tls_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response_buf = Vec::new();
    tls_stream.read_to_end(&mut response_buf).await?;
    let response_str = String::from_utf8_lossy(&response_buf);
    assert!(
        response_str.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 over mTLS, got: {response_str}"
    );

    // 2. Client WITHOUT client cert MUST fail mTLS verification.
    let no_cert_client_cfg = build_client_tls_config(&ca_path, None, None)?;
    let anon_connector = tokio_rustls::TlsConnector::from(no_cert_client_cfg);
    let tcp2 = tokio::net::TcpStream::connect(addr).await?;
    let server_name = rustls::pki_types::ServerName::try_from("localhost")?;
    let anon_result = async {
        let mut stream = anon_connector.connect(server_name, tcp2).await?;
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await?;
        Ok::<Vec<u8>, std::io::Error>(buf)
    }
    .await;
    let rejected = match anon_result {
        Err(_) => true,
        Ok(buf) => buf.is_empty(),
    };
    assert!(
        rejected,
        "anonymous TLS client must be rejected when mTLS is enforced"
    );

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn event_engine_guarantees_ordering_retries_dead_letter_and_consumer_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("event-engine-integration");
    let dlq = Arc::new(CapturingDlq::default());
    let engine = EventEngine::new(metrics.clone(), dlq.clone());

    let healthy_received = Arc::new(Mutex::new(Vec::<DomainEvent>::new()));
    let flaky_delivered = Arc::new(Mutex::new(Vec::<String>::new()));

    engine
        .register_consumer(
            Arc::new(RecordingConsumer {
                received: Arc::clone(&healthy_received),
            }),
            ConsumerConfig {
                partition_stripes: 4,
                queue_capacity_per_stripe: 64,
                retry_policy: RetryPolicy {
                    max_attempts: 2,
                    initial_backoff_ms: 5,
                    max_backoff_ms: 20,
                    multiplier: 2,
                },
            },
        )
        .await?;

    engine
        .register_consumer(
            Arc::new(FlakyThenOkConsumer {
                failures_before_ok: 2,
                attempts: Arc::new(AtomicUsize::new(0)),
                delivered: Arc::clone(&flaky_delivered),
            }),
            ConsumerConfig {
                partition_stripes: 2,
                queue_capacity_per_stripe: 64,
                retry_policy: RetryPolicy {
                    max_attempts: 4,
                    initial_backoff_ms: 5,
                    max_backoff_ms: 20,
                    multiplier: 2,
                },
            },
        )
        .await?;

    engine
        .register_consumer(
            Arc::new(PermanentFailConsumer),
            ConsumerConfig {
                partition_stripes: 2,
                queue_capacity_per_stripe: 64,
                retry_policy: RetryPolicy {
                    max_attempts: 3,
                    initial_backoff_ms: 5,
                    max_backoff_ms: 20,
                    multiplier: 2,
                },
            },
        )
        .await?;

    engine
        .register_consumer(
            Arc::new(AlwaysTransientFailConsumer),
            ConsumerConfig {
                partition_stripes: 2,
                queue_capacity_per_stripe: 64,
                retry_policy: RetryPolicy {
                    max_attempts: 3,
                    initial_backoff_ms: 5,
                    max_backoff_ms: 10,
                    multiplier: 2,
                },
            },
        )
        .await?;

    // Publish 10 ordered events on key-A interleaved with 10 on key-B.
    for seq in 1_u64..=10 {
        for key in ["key-a", "key-b"] {
            engine
                .publish(DomainEvent::resource_change(
                    format!("corr-{key}-{seq}"),
                    "test-suite",
                    EventType::ResourceUpdated,
                    key,
                    rustora_core::ResourceVersion(seq),
                    "platform.rustora.io",
                    "workloads",
                    Some("prod".to_owned()),
                    key,
                ))
                .await?;
        }
    }

    engine.shutdown().await;

    // Healthy consumer received all 20 events with strict FIFO ordering per partition_key.
    let all = healthy_received.lock().map_or_default(|g| g.clone());
    assert_eq!(all.len(), 20);
    for key in ["key-a", "key-b"] {
        let seqs: Vec<u64> = all
            .iter()
            .filter(|e| e.partition_key == key)
            .map(|e| e.resource_version.as_u64())
            .collect();
        assert_eq!(seqs, (1..=10).collect::<Vec<u64>>());
    }

    // Flaky consumer recovered after 2 transient failures and processed all 20 events.
    let flaky = flaky_delivered.lock().map_or_default(|g| g.clone());
    assert_eq!(flaky.len(), 20);

    // Permanent-fail consumer sent all 20 events to DLQ immediately (attempts == 1);
    // Transient-exhaust consumer exhausted all 3 attempts before DLQ routing, without blocking others.
    let dlq_records = dlq.records.lock().map_or_default(|g| g.clone());
    let perm_dlq: Vec<_> = dlq_records
        .iter()
        .filter(|r| r.consumer_name == "permanent-fail-consumer")
        .collect();
    let exhaust_dlq: Vec<_> = dlq_records
        .iter()
        .filter(|r| r.consumer_name == "transient-exhaust-consumer")
        .collect();
    assert_eq!(perm_dlq.len(), 20);
    assert!(perm_dlq.iter().all(|r| r.attempts == 1));
    assert_eq!(exhaust_dlq.len(), 20);
    assert!(exhaust_dlq.iter().all(|r| r.attempts == 3));
    Ok(())
}

#[tokio::test]
#[ignore = "requires live etcd server; run with -- --include-ignored"]
async fn active_sse_watch_stream_shuts_down_cleanly_without_hanging()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("rustora-sse-shutdown");
    let (etcd_store, _cfg) = common::connect_real_etcd("sse-shutdown", metrics.clone()).await?;
    let keyspace = etcd_store.keyspace().clone();

    let oidc = common::TestOidcIssuer::generate()?;
    let alice_jwt = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;

    let (sse_shutdown_tx, sse_shutdown_rx) = tokio::sync::watch::channel(false);
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_authenticator(oidc.authenticator.clone())
        .with_authorizer(Arc::new(RbacAuthorizer::new(sample_rbac_policy())))
        .with_state_store(Arc::new(etcd_store), keyspace)
        .with_shutdown(sse_shutdown_rx);

    let app = build_router(state, Duration::from_secs(30));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        serve_http(listener, app, None, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // Keep an active SSE watch client open and intentionally DO NOT drop it before shutdown.
    ensure_crypto_provider();
    let client = reqwest::Client::new();
    let watch_resp = client
        .get(format!(
            "http://{addr}/api/v1alpha1/namespaces/team-a/watch/workloads"
        ))
        .bearer_auth(&alice_jwt)
        .send()
        .await?;
    assert_eq!(watch_resp.status(), reqwest::StatusCode::OK);
    // Verify no permissive wildcard CORS header is emitted.
    assert!(
        watch_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none(),
        "control-plane API must not emit permissive CORS headers by default"
    );

    // Trigger graceful shutdown while SSE client is still holding the connection open.
    let _ = sse_shutdown_tx.send(true);
    let _ = shutdown_tx.send(());

    // Server MUST drain cleanly well under 2 seconds (never hang indefinitely).
    let res = tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .map_err(|_| "serve_http hung on active SSE watch connection during graceful shutdown")??;
    res?;
    drop(watch_resp);
    Ok(())
}

#[tokio::test]
async fn grpc_get_leadership_status_enforces_authn_rbac_and_audit()
-> Result<(), Box<dyn std::error::Error>> {
    let oidc = common::TestOidcIssuer::generate()?;
    let admin_jwt = oidc.issue_token(
        "admin@rustora.io",
        &["platform-admins"],
        PrincipalKind::HumanOidc,
        300,
    )?;
    let alice_jwt = oidc.issue_token("alice@rustora.io", &[], PrincipalKind::HumanOidc, 300)?;

    let (_tx, leadership_rx) = tokio::sync::watch::channel(LeadershipState {
        election_name: "control-plane".to_owned(),
        instance_id: "cp-1".to_owned(),
        is_leader: true,
        current_leader_id: Some("cp-1".to_owned()),
        lease_id: 42,
        fencing_revision: 17,
    });

    // 1. Unconfigured service (authenticator = None) MUST fail closed with UNAUTHENTICATED.
    let unconfigured = ControlPlaneMetaGrpcService::new(HealthRegistry::new())
        .with_leadership(leadership_rx.clone());
    let err = unconfigured
        .get_leadership_status(tonic::Request::new(GetLeadershipStatusRequest {}))
        .await
        .err()
        .ok_or("unconfigured gRPC leadership endpoint must fail closed")?;
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    // 2. Configured service enforces OIDC + RBAC + Audit.
    let audit = Arc::new(common::CapturingAuditSink::default());
    let secured = ControlPlaneMetaGrpcService::new(HealthRegistry::new())
        .with_leadership(leadership_rx)
        .with_security(
            Some(oidc.authenticator.clone()),
            Arc::new(RbacAuthorizer::new(sample_rbac_policy())),
            audit.clone(),
        );

    // Missing token -> UNAUTHENTICATED
    let missing_err = secured
        .get_leadership_status(tonic::Request::new(GetLeadershipStatusRequest {}))
        .await
        .err()
        .ok_or("missing token must fail with UNAUTHENTICATED")?;
    assert_eq!(missing_err.code(), tonic::Code::Unauthenticated);

    // Authenticated user without coordination.rustora.io/leaders permission -> PERMISSION_DENIED
    let mut alice_req = tonic::Request::new(GetLeadershipStatusRequest {});
    alice_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {alice_jwt}").parse()?);
    let denied_err = secured
        .get_leadership_status(alice_req)
        .await
        .err()
        .ok_or("unauthorized user must fail with PERMISSION_DENIED")?;
    assert_eq!(denied_err.code(), tonic::Code::PermissionDenied);

    // Authorized admin -> OK + Allowed audit record
    let mut admin_req = tonic::Request::new(GetLeadershipStatusRequest {});
    admin_req
        .metadata_mut()
        .insert("authorization", format!("Bearer {admin_jwt}").parse()?);
    let ok_resp = secured.get_leadership_status(admin_req).await?.into_inner();
    assert!(ok_resp.is_leader);
    assert_eq!(ok_resp.fencing_revision, 17);

    let events = audit.snapshot();
    assert!(events.len() >= 3);
    assert_eq!(
        events
            .iter()
            .filter(|e| e.outcome == AuditOutcome::Denied)
            .count(),
        2
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.outcome == AuditOutcome::Allowed)
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn unauthenticated_malformed_write_returns_401_before_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = PlatformMetrics::new("rustora-authn-order");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics);
    let app = build_router(state, Duration::from_secs(10));

    // Malformed spec (not an object) AND invalid empty kind — MUST still return 401, not 400!
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1alpha1/namespaces/team-a/resources/workloads")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "kind": "",
                        "name": "BAD_NAME",
                        "spec": "not-an-object"
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}
