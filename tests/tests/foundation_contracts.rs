//! Cross-crate integration and contract verification tests for RUSTORA repository foundation.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use rustora_adapters::provider::{EnvironmentClass, ProviderCapabilities};
use rustora_api::proto::v1alpha1::control_plane_meta_service_server::ControlPlaneMetaService;
use rustora_api::proto::v1alpha1::{CheckHealthRequest, GetPlatformInfoRequest, ServingStatus};
use rustora_api::{ApiState, ControlPlaneMetaGrpcService, build_router};
use rustora_core::PlatformInfo;
use rustora_observability::{
    ComponentHealth, HealthCheck, HealthRegistry, HealthReport, HealthState, PlatformMetrics,
};
use rustora_security::{
    AccessRequest, Action, Authorizer, DenyAllAuthorizer, Principal, PrincipalKind, Redacted,
    ResourceRef,
};
use rustora_state::Keyspace;
use tower::ServiceExt;

#[derive(Debug)]
struct FailingEtcdReadinessCheck {
    component_name: String,
}

impl HealthCheck for FailingEtcdReadinessCheck {
    fn name(&self) -> &str {
        &self.component_name
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ComponentHealth> + Send + '_>> {
        let name = self.component_name.clone();
        Box::pin(async move { ComponentHealth::unhealthy(name, "not yet configured") })
    }
}

#[tokio::test]
async fn readyz_returns_503_when_dependency_unhealthy() -> Result<(), Box<dyn std::error::Error>> {
    let mut registry = HealthRegistry::new();
    registry.register(FailingEtcdReadinessCheck {
        component_name: "etcd-quorum".to_owned(),
    });

    let state = ApiState::new(
        "rustora-control-plane",
        registry,
        PlatformMetrics::new("rustora-control-plane"),
    );
    let app = build_router(state, Duration::from_secs(10));

    let req = Request::builder().uri("/readyz").body(Body::empty())?;
    let resp = app.oneshot(req).await?;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let body = axum::body::to_bytes(resp.into_body(), 1024 * 64).await?;
    let report: HealthReport = serde_json::from_slice(&body)?;
    assert_eq!(report.status, HealthState::Unhealthy);
    assert_eq!(report.components.len(), 1);
    assert_eq!(report.components[0].name, "etcd-quorum");
    Ok(())
}

#[tokio::test]
async fn rest_and_grpc_metadata_contracts_stay_in_sync() -> Result<(), Box<dyn std::error::Error>> {
    let health = HealthRegistry::new();
    let rest_app = build_router(
        ApiState::new(
            "rustora-control-plane",
            health.clone(),
            PlatformMetrics::new("rustora-control-plane"),
        ),
        Duration::from_secs(10),
    );
    let grpc_svc = ControlPlaneMetaGrpcService::new(health);

    let rest_resp = rest_app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/meta")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(rest_resp.status(), StatusCode::OK);
    let rest_bytes = axum::body::to_bytes(rest_resp.into_body(), 1024 * 64).await?;
    let rest_meta: PlatformInfo = serde_json::from_slice(&rest_bytes)?;

    let grpc_meta = grpc_svc
        .get_platform_info(tonic::Request::new(GetPlatformInfoRequest {}))
        .await?
        .into_inner();

    assert_eq!(rest_meta.product, grpc_meta.product);
    assert_eq!(rest_meta.version, grpc_meta.version);
    assert_eq!(rest_meta.api_group, grpc_meta.api_group);
    assert_eq!(rest_meta.api_version, grpc_meta.api_version);
    assert_eq!(
        rest_meta.compatibility_status.as_str(),
        grpc_meta.compatibility_status
    );
    assert_eq!(rest_meta.architecture_phase, grpc_meta.architecture_phase);

    let health_resp = grpc_svc
        .check_health(tonic::Request::new(CheckHealthRequest {
            component: String::new(),
        }))
        .await?
        .into_inner();
    assert_eq!(health_resp.status, i32::from(ServingStatus::Healthy));
    Ok(())
}

#[test]
fn canonical_api_contract_files_exist_in_repository() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let openapi = manifest_dir.join("../api/openapi/v1alpha1/platform.openapi.yaml");
    let proto = manifest_dir.join("../api/proto/rustora/v1alpha1/control_plane.proto");
    assert!(openapi.exists(), "OpenAPI v1alpha1 contract missing");
    assert!(proto.exists(), "Protobuf v1alpha1 contract missing");
}

#[test]
fn native_catalog_openapi_is_honest() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let openapi = std::fs::read_to_string(
        manifest_dir.join("../api/openapi/v1alpha1/platform.openapi.yaml"),
    )?;
    assert!(!openapi.contains("\n  /api/v1:"));
    assert!(!openapi.contains("\n  /api/v1/"));
    assert!(openapi.contains("workloads.rustora.io/v1alpha1"));
    assert!(openapi.contains("/api/v1alpha1/namespaces/{namespace}/workloads"));
    assert!(openapi.contains("/api/v1alpha1/namespaces/{namespace}/nodeworkloads"));
    assert!(openapi.contains("/api/v1alpha1/namespaces/{namespace}/configmaps"));
    assert!(openapi.contains("/api/v1alpha1/catalog"));
    assert!(openapi.contains("NotImplementedError"));
    assert!(openapi.contains("ObjectMeta"));
    assert!(openapi.contains("/api/v1alpha1/nodes/{name}/workloads:"));
    let worker_list = openapi
        .split("/api/v1alpha1/nodes/{name}/workloads:")
        .nth(1)
        .unwrap_or("");
    assert!(worker_list.contains("\"501\":"));
    assert!(
        !worker_list
            .lines()
            .take(20)
            .any(|line| line.contains("\"200\":"))
    );
    let typed_list = openapi
        .split("/api/v1alpha1/namespaces/{namespace}/workloads:")
        .nth(1)
        .unwrap_or("");
    assert!(typed_list.contains("\"200\":"));
    assert!(
        !typed_list
            .lines()
            .take(30)
            .any(|line| line.contains("\"501\":"))
    );
    assert!(openapi.contains("/api/v1alpha1/namespaces/{namespace}/workloads/watch"));
    Ok(())
}

#[test]
fn native_catalog_and_workload_contracts_hold() -> Result<(), Box<dyn std::error::Error>> {
    rustora_core::catalog::validate_catalog_uniqueness()?;
    assert!(rustora_core::reject_generic_catalog_plural("workloads").is_err());
    assert!(rustora_core::reject_generic_catalog_plural("nodeworkloads").is_err());
    assert!(rustora_core::reject_generic_catalog_plural("widgets").is_ok());
    assert!(rustora_core::reject_unknown_catalog_kind("Pod").is_err());
    assert!(rustora_core::reject_unknown_catalog_kind("Secret").is_err());
    let ks = Keyspace::default_rustora();
    let key = ks.catalog_resource_key("Workload", Some("prod"), "web")?;
    assert_eq!(
        key.as_str(),
        "/rustora/v1/workloads.rustora.io/workloads/namespaces/prod/web"
    );
    for entry in rustora_core::CATALOG {
        assert_ne!(entry.group, "");
        assert_eq!(
            entry.api_version().rsplit_once('/').map(|(_, v)| v),
            Some("v1alpha1")
        );
        if entry.kind == "Node" {
            assert!(entry.enabled);
        }
    }
    Ok(())
}

#[tokio::test]
async fn typed_catalog_handlers_require_authentication() -> Result<(), Box<dyn std::error::Error>> {
    let app = build_router(
        ApiState::new(
            "rustora-control-plane",
            HealthRegistry::new(),
            PlatformMetrics::new("rustora-control-plane"),
        ),
        Duration::from_secs(10),
    );
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1alpha1/namespaces/prod/workloads")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[test]
fn worker_agent_manifests_do_not_depend_on_etcd_or_controller()
-> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let agent = std::fs::read_to_string(manifest_dir.join("../apps/rustora-agent/Cargo.toml"))?;
    let node_agent =
        std::fs::read_to_string(manifest_dir.join("../crates/rustora-node-agent/Cargo.toml"))?;
    assert!(!agent.contains("rustora-state"));
    assert!(!agent.contains("rustora-controller"));
    assert!(!agent.contains("etcd-client"));
    assert!(!agent.contains("etcd_client"));
    assert!(!node_agent.contains("rustora-state"));
    assert!(!node_agent.contains("rustora-controller"));
    assert!(!node_agent.contains("etcd-client"));
    assert!(!node_agent.contains("etcd_client"));
    let workspace = std::fs::read_to_string(manifest_dir.join("../Cargo.toml"))?;
    assert!(workspace.contains("crates/rustora-controller"));
    let controller =
        std::fs::read_to_string(manifest_dir.join("../crates/rustora-controller/Cargo.toml"))?;
    assert!(controller.contains("rustora-state"));
    assert!(!controller.contains("rustora-api"));
    assert!(!controller.contains("rustora-adapters"));
    assert!(!controller.contains("etcd-client"));
    assert!(!controller.contains("sqlx"));
    Ok(())
}

#[test]
fn security_and_state_foundational_invariants_hold() -> Result<(), Box<dyn std::error::Error>> {
    // Deny-by-default authorization invariant
    let authz = DenyAllAuthorizer;
    let decision = authz.authorize(&AccessRequest {
        principal: Principal::new("operator@rustora.io", PrincipalKind::HumanOidc),
        action: Action::Delete,
        resource: ResourceRef {
            api_group: "platform.rustora.io".to_owned(),
            resource: "clusters".to_owned(),
            namespace: None,
            name: Some("prod-1".to_owned()),
        },
    })?;
    assert!(!decision.is_allowed());

    // Redacted secret invariant
    let secret = Redacted::new("synthetic-integration-secret".to_owned());
    assert_eq!(format!("{secret:?}"), "[REDACTED]");

    // Etcd keyspace invariant
    let ks = Keyspace::default_rustora();
    let key = ks.resource_key("platform.rustora.io", "clusters", None, "prod-1")?;
    assert_eq!(
        key.as_str(),
        "/rustora/v1/platform.rustora.io/clusters/cluster/prod-1"
    );

    // Infrastructure provider contract invariant
    let caps = ProviderCapabilities {
        provider_name: "bare-metal-profile".to_owned(),
        environment_class: EnvironmentClass::BareMetal,
        supports_load_balancer_provisioning: false,
        supports_disconnected_operation: true,
    };
    assert_eq!(caps.environment_class, EnvironmentClass::BareMetal);
    Ok(())
}
