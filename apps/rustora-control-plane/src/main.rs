//! RUSTORA Control Plane binary entrypoint (`ADR-013`, `ADR-018`–`ADR-021`).
//!
//! Composes:
//! - Authoritative `etcd` v3 state store (`EtcdStateStore`) + readiness probe
//! - `etcd` lease-backed leader election (`LeaderElector`) + leadership transition events
//! - OIDC JWT authenticator + deny-by-default RBAC authorizer + structured audit sink
//! - Reliable Event Engine (`EventEngine`)
//! - Versioned Axum HTTP (or `rustls` TLS/mTLS) REST server + optional Tonic gRPC server
//! - Graceful shutdown draining HTTP/gRPC, flushing events, and revoking leader lease

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, ValueEnum};
use jsonwebtoken::jwk::JwkSet;
use rustora_api::proto::v1alpha1::control_plane_meta_service_server::ControlPlaneMetaServiceServer;
use rustora_api::proto::v1alpha1::control_plane_resource_service_server::ControlPlaneResourceServiceServer;
use rustora_api::{
    ApiState, ControlPlaneMetaGrpcService, ControlPlaneResourceGrpcService, PgAuditSink,
    apply_worker_mtls_security, build_router, build_worker_mtls_security_from_ca_files, serve_http,
};
use rustora_controller::{
    ConfigMapRefController, ControllerManager, CronJobController, DaemonSetController,
    DeploymentController, JobController, ManagerConfig, NodeHealthController, ReplicaSetController,
    StatefulSetController, WorkloadProbeController,
};
use rustora_core::{
    BindConfig, ClientCertMode, LogFormat, PlatformInfo, ResourceVersion, ServiceConfig, TlsConfig,
};
use rustora_events::{DomainEvent, EventEngine, EventType};
use rustora_observability::{HealthRegistry, ObservabilityConfig, PlatformMetrics, init_tracing};
use rustora_security::{
    AuditSink, Authenticator, Authorizer, BootstrapTokenPolicy, CompositeAuditSink,
    DenyAllAuthorizer, OidcConfig, OidcJwtAuthenticator, RbacAuthorizer, RbacPolicy,
    TracingAuditSink, build_server_tls_config, ensure_crypto_provider,
};
use rustora_state::{EtcdConfig, EtcdStateStore, LeaderElectionConfig, LeaderElector, StateStore};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliLogFormat {
    Json,
    Pretty,
}

impl From<CliLogFormat> for LogFormat {
    fn from(value: CliLogFormat) -> Self {
        match value {
            CliLogFormat::Json => Self::Json,
            CliLogFormat::Pretty => Self::Pretty,
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Parser)]
#[command(
    name = "rustora-control-plane",
    version,
    about = "RUSTORA enterprise container orchestration control plane (Phase 1)"
)]
struct Args {
    /// HTTP/HTTPS bind address for REST API, health, readiness, and metrics endpoints.
    #[arg(long, env = "RUSTORA_HTTP_BIND", default_value = "127.0.0.1:8080")]
    http_bind: SocketAddr,

    /// Optional internal gRPC bind address.
    #[arg(long, env = "RUSTORA_GRPC_BIND")]
    grpc_bind: Option<SocketAddr>,

    /// Comma-separated authoritative etcd v3 client endpoints.
    #[arg(
        long,
        env = "RUSTORA_ETCD_ENDPOINTS",
        value_delimiter = ',',
        default_value = "http://127.0.0.1:2379"
    )]
    etcd_endpoints: Vec<String>,

    /// Keyspace prefix inside etcd.
    #[arg(long, env = "RUSTORA_ETCD_KEYSPACE", default_value = "/rustora")]
    etcd_keyspace: String,

    /// Enable TLS/mTLS for authoritative etcd client connections.
    #[arg(long, env = "RUSTORA_ETCD_TLS_ENABLED", default_value_t = false)]
    etcd_tls_enabled: bool,

    /// CA certificate PEM path for verifying etcd server identity.
    #[arg(long, env = "RUSTORA_ETCD_TLS_CA")]
    etcd_tls_ca: Option<PathBuf>,

    /// Client certificate PEM path for etcd mTLS authentication.
    #[arg(long, env = "RUSTORA_ETCD_TLS_CERT")]
    etcd_tls_cert: Option<PathBuf>,

    /// Client private key PEM path for etcd mTLS authentication.
    #[arg(long, env = "RUSTORA_ETCD_TLS_KEY")]
    etcd_tls_key: Option<PathBuf>,

    /// Enable OpenTelemetry tracing span layer (non-blocking per ADR-011).
    #[arg(long, env = "RUSTORA_OTEL_ENABLED", default_value_t = true)]
    enable_otel_tracing: bool,

    /// Leader election lock name.
    #[arg(long, env = "RUSTORA_ELECTION_NAME", default_value = "control-plane")]
    election_name: String,

    /// Unique instance identifier for leader election (defaults to generated cp-<uuid>).
    #[arg(long, env = "RUSTORA_INSTANCE_ID")]
    instance_id: Option<String>,

    /// etcd leader lease TTL in seconds.
    #[arg(long, env = "RUSTORA_LEADER_LEASE_TTL_SECS", default_value_t = 10)]
    leader_lease_ttl_secs: i64,

    /// OIDC issuer URL (when configured, enables cryptographic JWT authentication).
    #[arg(long, env = "RUSTORA_OIDC_ISSUER")]
    oidc_issuer: Option<String>,

    /// OIDC expected audience claim.
    #[arg(long, env = "RUSTORA_OIDC_AUDIENCE", default_value = "rustora-api")]
    oidc_audience: String,

    /// Path to static/air-gapped OIDC JWKS JSON file.
    #[arg(long, env = "RUSTORA_OIDC_JWKS_FILE")]
    oidc_jwks_file: Option<PathBuf>,

    /// Live OIDC JWKS HTTPS URI.
    #[arg(long, env = "RUSTORA_OIDC_JWKS_URI")]
    oidc_jwks_uri: Option<String>,

    /// Path to RBAC policy JSON file (when omitted, strictly fail-closed `DenyAllAuthorizer` is enforced).
    #[arg(long, env = "RUSTORA_RBAC_POLICY_FILE")]
    rbac_policy_file: Option<PathBuf>,

    /// Enable TLS on the HTTP listener.
    #[arg(long, env = "RUSTORA_TLS_ENABLED", default_value_t = false)]
    tls_enabled: bool,

    /// Server TLS certificate chain PEM file.
    #[arg(long, env = "RUSTORA_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Server TLS private key PEM file.
    #[arg(long, env = "RUSTORA_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// Optional client CA PEM file to enforce mTLS client certificate authentication.
    #[arg(long, env = "RUSTORA_TLS_CLIENT_CA")]
    tls_client_ca: Option<PathBuf>,

    /// Offline Root CA certificate PEM (required with Node Issuing Intermediate files for worker mTLS + enrollment).
    #[arg(long, env = "RUSTORA_NODE_ROOT_CA_CERT")]
    node_root_ca_cert: Option<PathBuf>,

    /// Node Issuing Intermediate CA certificate PEM (Gate 2C `node-issuing-ca.crt`).
    #[arg(long, env = "RUSTORA_NODE_ISSUING_CA_CERT")]
    node_issuing_ca_cert: Option<PathBuf>,

    /// Node Issuing Intermediate CA private key PEM (Gate 2C `node-issuing-ca.key`, mode 0600 on Unix).
    #[arg(long, env = "RUSTORA_NODE_ISSUING_CA_KEY")]
    node_issuing_ca_key: Option<PathBuf>,

    /// Structured log output format.
    #[arg(long, env = "RUSTORA_LOG_FORMAT", value_enum, default_value_t = CliLogFormat::Json)]
    log_format: CliLogFormat,

    /// Tracing filter directive.
    #[arg(long, env = "RUSTORA_LOG_FILTER", default_value = "info,rustora=debug")]
    log_filter: String,

    /// Per-request HTTP timeout in seconds.
    #[arg(long, env = "RUSTORA_REQUEST_TIMEOUT_SECS", default_value_t = 30)]
    request_timeout_secs: u64,

    /// Worker heartbeat interval in seconds (`1..=300`, default 10).
    #[arg(long, env = "RUSTORA_HEARTBEAT_INTERVAL_SECS", default_value_t = 10)]
    heartbeat_interval_secs: u64,

    /// Heartbeat grace in seconds (`>= 3 * interval`, default 40).
    #[arg(long, env = "RUSTORA_HEARTBEAT_GRACE_SECS", default_value_t = 40)]
    heartbeat_grace_secs: u64,

    /// PostgreSQL URL for durable security audit persistence (`ADR-029`).
    /// When set, production wiring uses Composite(Tracing, Pg). When unset, tracing-only
    /// remains (dev/test); security-critical paths still fail closed on sink errors.
    #[arg(long, env = "RUSTORA_AUDIT_DATABASE_URL")]
    audit_database_url: Option<String>,

    /// Validate configuration and exit without connecting to etcd or binding sockets.
    #[arg(long)]
    validate_config: bool,
}

#[allow(clippy::too_many_lines)]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    ensure_crypto_provider();
    let args = Args::parse();
    rustora_core::validate_heartbeat_timing(
        args.heartbeat_interval_secs,
        args.heartbeat_grace_secs,
    )
    .context("invalid heartbeat interval/grace configuration")?;

    let instance_id = args
        .instance_id
        .unwrap_or_else(|| format!("cp-{}", Uuid::new_v4().simple()));

    let mut config = ServiceConfig::local_default("rustora-control-plane", args.http_bind.port());
    config.http_bind = BindConfig {
        address: args.http_bind,
    };
    config.log_format = args.log_format.into();
    config.log_filter = args.log_filter;
    config.request_timeout_secs = args.request_timeout_secs;
    // Gate 2C.5 WP1 (`ADR-025`): when a client CA trust bundle is configured, the shared HTTPS
    // listener uses OptionalVerified — missing client certs are allowed at transport layer
    // (OIDC/Bearer/bootstrap), while presented client certs are still fully verified.
    let tls_client_ca = args.tls_client_ca.clone();
    let tls_client_cert_mode = tls_client_ca
        .as_ref()
        .map(|_| ClientCertMode::OptionalVerified);
    config.tls = TlsConfig {
        enabled: args.tls_enabled,
        cert_path: args.tls_cert,
        key_path: args.tls_key,
        client_ca_path: tls_client_ca.clone(),
        client_cert_mode: tls_client_cert_mode,
    };
    config
        .validate()
        .context("control-plane startup configuration failed validation")?;

    let mut etcd_config = EtcdConfig::local_default();
    etcd_config.endpoints = args.etcd_endpoints;
    etcd_config.keyspace_prefix = args.etcd_keyspace.clone();
    etcd_config.tls = TlsConfig {
        enabled: args.etcd_tls_enabled,
        cert_path: args.etcd_tls_cert,
        key_path: args.etcd_tls_key,
        client_ca_path: args.etcd_tls_ca,
        client_cert_mode: None,
    };
    etcd_config
        .validate()
        .context("etcd configuration failed validation")?;

    let mut election_config = LeaderElectionConfig::new(args.election_name, &instance_id);
    election_config.lease_ttl_secs = args.leader_lease_ttl_secs;
    election_config.keyspace_prefix = args.etcd_keyspace;
    election_config
        .validate()
        .context("leader election configuration failed validation")?;

    // Fail-closed security guard for the optional gRPC listener:
    // - Tonic TLS/mTLS listener support is scheduled for Phase 3, so Phase 1 MUST NOT
    //   expose plaintext gRPC on non-loopback network interfaces.
    // - The gRPC listener MUST NOT be started without OIDC authentication configured.
    if let Some(grpc_addr) = args.grpc_bind {
        if !grpc_addr.ip().is_loopback() {
            anyhow::bail!(
                "refusing to bind plaintext gRPC listener on non-loopback address '{grpc_addr}': \
                 Phase 1 restricts --grpc-bind to loopback (127.0.0.1 / ::1) until Phase 3 gRPC TLS/mTLS is wired"
            );
        }
        if args.oidc_issuer.is_none() {
            anyhow::bail!(
                "refusing to start --grpc-bind without OIDC authentication (--oidc-issuer): \
                 protected gRPC services must not be exposed without an authentication configuration"
            );
        }
    }

    // Fail-closed config consistency for worker mTLS (also covered at runtime wiring).
    let ca_complete = args.node_root_ca_cert.is_some()
        && args.node_issuing_ca_cert.is_some()
        && args.node_issuing_ca_key.is_some();
    let ca_partial = args.node_root_ca_cert.is_some()
        || args.node_issuing_ca_cert.is_some()
        || args.node_issuing_ca_key.is_some();
    if ca_partial && !ca_complete {
        anyhow::bail!(
            "incomplete Node Issuing CA configuration: provide all of \
             --node-root-ca-cert, --node-issuing-ca-cert, and --node-issuing-ca-key together"
        );
    }
    if tls_client_ca.is_some() && !ca_complete {
        anyhow::bail!(
            "OptionalVerified client CA requires Node Issuing CA files \
             (--node-root-ca-cert, --node-issuing-ca-cert, --node-issuing-ca-key)"
        );
    }

    if args.validate_config {
        let info = PlatformInfo::current();
        println!(
            "RUSTORA control-plane configuration valid (version={}, phase={}, compatibility={}, instance={})",
            info.version,
            info.architecture_phase,
            info.compatibility_status.as_str(),
            instance_id
        );
        return Ok(());
    }

    let mut obs_config = ObservabilityConfig::from_service_config(&config);
    obs_config.enable_opentelemetry_layer = args.enable_otel_tracing;
    init_tracing(&obs_config).context("failed to initialize structured tracing")?;

    let metrics = PlatformMetrics::new(&config.service_name);
    let events = EventEngine::with_tracing_dlq(metrics.clone());
    let mut pg_audit_handle: Option<Arc<PgAuditSink>> = None;
    let audit_sink: Arc<dyn AuditSink> = if let Some(ref url) = args.audit_database_url {
        let pg = Arc::new(
            PgAuditSink::connect(url)
                .await
                .context("failed to connect durable audit PostgreSQL (ADR-029)")?,
        );
        pg_audit_handle = Some(Arc::clone(&pg));
        Arc::new(CompositeAuditSink::new(vec![
            Arc::new(TracingAuditSink) as Arc<dyn AuditSink>,
            Arc::clone(&pg) as Arc<dyn AuditSink>,
        ]))
    } else {
        tracing::warn!(
            "RUSTORA_AUDIT_DATABASE_URL unset; audit sink is tracing-only (not durable)"
        );
        Arc::new(TracingAuditSink)
    };

    // 1. Authoritative etcd v3 connection (real infrastructure, zero mock fallback).
    let etcd_store = EtcdStateStore::connect(etcd_config, metrics.clone())
        .await
        .context("failed to connect to authoritative etcd cluster")?;
    let keyspace = etcd_store.keyspace().clone();

    let mut health = HealthRegistry::new();
    health.register(etcd_store.clone());

    // 2. etcd lease-backed leader election + leadership transition events.
    let election_name = election_config.election_name.clone();
    let election_handle = LeaderElector::start(&etcd_store, election_config)
        .context("failed to start etcd leader election")?;
    let leadership_rx = election_handle.subscribe();

    let manager_config = ManagerConfig::new(keyspace.clone(), election_name)
        .context("failed to construct controller manager configuration")?;
    let mut manager = ControllerManager::new(manager_config);
    manager.register(Arc::new(ReplicaSetController::new()));
    manager.register(Arc::new(DeploymentController::new()));
    manager.register(Arc::new(JobController::new()));
    manager.register(Arc::new(CronJobController::new()));
    manager.register(Arc::new(DaemonSetController::new()));
    manager.register(Arc::new(StatefulSetController::new()));
    manager.register(Arc::new(ConfigMapRefController::new()));
    manager.register(Arc::new(WorkloadProbeController::new()));
    manager.register(Arc::new(NodeHealthController::with_grace_secs(
        args.heartbeat_grace_secs,
    )));
    let (controller_shutdown_tx, controller_shutdown_rx) = watch::channel(false);
    let controller_task = manager.start(
        Arc::new(etcd_store.clone()),
        metrics.clone(),
        leadership_rx.clone(),
        controller_shutdown_rx,
    );
    tracing::info!("started in-process leader-only controller manager");

    {
        let mut watch_rx = election_handle.subscribe();
        let events_clone = events.clone();
        let svc_name = config.service_name.clone();
        tokio::spawn(async move {
            let mut was_leader = false;
            while watch_rx.changed().await.is_ok() {
                let st = watch_rx.borrow().clone();
                if st.is_leader != was_leader {
                    was_leader = st.is_leader;
                    let ev_type = if st.is_leader {
                        EventType::LeadershipAcquired
                    } else {
                        EventType::LeadershipLost
                    };
                    let _ = events_clone
                        .publish(DomainEvent::resource_change(
                            format!("election-{}", st.lease_id),
                            &svc_name,
                            ev_type,
                            format!("leaders/{}", st.election_name),
                            ResourceVersion(st.fencing_revision),
                            "coordination.rustora.io",
                            "leaders",
                            None,
                            &st.election_name,
                        ))
                        .await;
                }
            }
        });
    }

    // 3. OIDC JWT authenticator (if configured) and deny-by-default RBAC authorizer.
    let authenticator: Option<Arc<dyn Authenticator>> = if let Some(issuer) = args.oidc_issuer {
        let mut oidc_cfg = OidcConfig::new(issuer, args.oidc_audience);
        oidc_cfg.jwks_uri = args.oidc_jwks_uri.clone();

        let initial_jwks = if let Some(ref jwks_path) = args.oidc_jwks_file {
            let raw = fs::read_to_string(jwks_path).with_context(|| {
                format!("failed to read OIDC JWKS file '{}'", jwks_path.display())
            })?;
            serde_json::from_str::<JwkSet>(&raw).context("failed to parse OIDC JWKS JSON")?
        } else {
            JwkSet { keys: Vec::new() }
        };

        let authn = OidcJwtAuthenticator::new(oidc_cfg, initial_jwks)
            .context("failed to initialize OIDC JWT authenticator")?;
        if args.oidc_jwks_uri.is_some() {
            let http_client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .context("failed to build OIDC JWKS HTTP client")?;
            let count = authn
                .refresh_jwks(&http_client)
                .await
                .context("failed to load initial OIDC JWKS from remote URI")?;
            tracing::info!(
                keys = count,
                "loaded initial OIDC JWKS from remote endpoint"
            );
        }
        Some(Arc::new(authn))
    } else {
        tracing::warn!(
            "OIDC issuer not configured: all protected resource routes will fail closed with 401 Unauthenticated"
        );
        None
    };

    let authorizer: Arc<dyn Authorizer> = if let Some(ref policy_path) = args.rbac_policy_file {
        let raw = fs::read_to_string(policy_path).with_context(|| {
            format!(
                "failed to read RBAC policy file '{}'",
                policy_path.display()
            )
        })?;
        let policy: RbacPolicy =
            serde_json::from_str(&raw).context("failed to parse RBAC policy JSON")?;
        Arc::new(RbacAuthorizer::new(policy))
    } else {
        tracing::warn!("RBAC policy file not configured: enforcing fail-closed DenyAllAuthorizer");
        Arc::new(DenyAllAuthorizer)
    };

    let tls_server_config = if config.tls.enabled {
        Some(
            build_server_tls_config(&config.tls)
                .context("failed to build rustls TLS/mTLS server configuration")?,
        )
    } else {
        None
    };

    let (shutdown_tx, _) = broadcast::channel::<()>(1);
    let (sse_shutdown_tx, sse_shutdown_rx) = watch::channel(false);

    let state_arc: Arc<dyn StateStore> = Arc::new(etcd_store);
    let mut api_state = ApiState::new(&config.service_name, health.clone(), metrics.clone())
        .with_authorizer(Arc::clone(&authorizer))
        .with_audit_sink(Arc::clone(&audit_sink))
        .with_state_store(Arc::clone(&state_arc), keyspace.clone())
        .with_events(events.clone())
        .with_leadership(leadership_rx.clone())
        .with_shutdown(sse_shutdown_rx)
        .with_heartbeat_policy(args.heartbeat_interval_secs, args.heartbeat_grace_secs)
        .context("invalid heartbeat interval/grace configuration")?;
    if let Some(ref authn) = authenticator {
        api_state = api_state.with_authenticator(Arc::clone(authn));
    }
    if let Some(pg) = pg_audit_handle {
        api_state = api_state.with_pg_audit(pg);
    }

    // Gate 2C.5 WP7: wire EnrollmentService + ClientCertAuthenticator from approved CA files.
    // When OptionalVerified client CA is configured, worker mTLS requires the full issuing CA
    // material — refuse silent authenticator_not_configured fallback.
    let node_ca_paths = (
        args.node_root_ca_cert.as_ref(),
        args.node_issuing_ca_cert.as_ref(),
        args.node_issuing_ca_key.as_ref(),
    );
    let mut revocation_cache = None;
    match node_ca_paths {
        (Some(root), Some(cert), Some(key)) => {
            let stack = build_worker_mtls_security_from_ca_files(
                Arc::clone(&state_arc),
                keyspace.clone(),
                Arc::clone(&audit_sink),
                metrics.clone(),
                root,
                cert,
                key,
                BootstrapTokenPolicy::default(),
            )
            .context(
                "failed to construct EnrollmentService / ClientCertAuthenticator from Node CA files",
            )?;
            stack.revocation_cache.start().await;
            revocation_cache = Some(Arc::clone(&stack.revocation_cache));
            api_state = apply_worker_mtls_security(api_state, stack);
            tracing::info!(
                "wired Gate 2C.5 worker mTLS authenticator, enrollment service, and Gate 2C.6.5 revocation cache from Node Issuing CA"
            );
        }
        (None, None, None) => {
            if tls_client_ca.is_some() {
                anyhow::bail!(
                    "RUSTORA_TLS_CLIENT_CA / --tls-client-ca is set but Node Issuing CA files are missing: \
                     require --node-root-ca-cert, --node-issuing-ca-cert, and --node-issuing-ca-key \
                     (or RUSTORA_NODE_ROOT_CA_CERT / RUSTORA_NODE_ISSUING_CA_CERT / RUSTORA_NODE_ISSUING_CA_KEY). \
                     Refusing to start with OptionalVerified client CA and no worker authenticator"
                );
            }
            tracing::warn!(
                "Node Issuing CA files not configured: enrollment and worker mTLS routes will fail closed"
            );
        }
        _ => {
            anyhow::bail!(
                "incomplete Node Issuing CA configuration: provide all of \
                 --node-root-ca-cert, --node-issuing-ca-cert, and --node-issuing-ca-key together"
            );
        }
    }

    if !config.tls.enabled && !config.http_bind.address.ip().is_loopback() {
        tracing::warn!(
            bind = %config.http_bind.address,
            "control-plane HTTP listener is bound to a non-loopback interface without TLS; enable --tls-enabled for production deployments"
        );
    }

    let app = build_router(api_state, Duration::from_secs(config.request_timeout_secs));
    let listener = TcpListener::bind(config.http_bind.address)
        .await
        .with_context(|| {
            format!(
                "failed to bind HTTP listener on {}",
                config.http_bind.address
            )
        })?;

    // Optional Tonic gRPC server running alongside HTTP (loopback + OIDC enforced above).
    let grpc_task = if let Some(grpc_addr) = args.grpc_bind {
        let meta_svc = ControlPlaneMetaGrpcService::new(health)
            .with_leadership(leadership_rx)
            .with_security(
                authenticator.clone(),
                Arc::clone(&authorizer),
                Arc::clone(&audit_sink),
            );
        let mut grpc_shutdown_rx = shutdown_tx.subscribe();
        let resource_svc = authenticator.as_ref().map(|authn| {
            ControlPlaneResourceGrpcService::new(
                &config.service_name,
                Arc::clone(&state_arc),
                keyspace,
                Arc::clone(authn),
                Arc::clone(&authorizer),
                Arc::clone(&audit_sink),
                events.clone(),
            )
        });

        Some(tokio::spawn(async move {
            let mut builder = tonic::transport::Server::builder()
                .add_service(ControlPlaneMetaServiceServer::new(meta_svc));
            if let Some(res_svc) = resource_svc {
                builder = builder.add_service(ControlPlaneResourceServiceServer::new(res_svc));
            }
            tracing::info!(bind = %grpc_addr, "RUSTORA control-plane gRPC server started");
            if let Err(err) = builder
                .serve_with_shutdown(grpc_addr, async move {
                    let _ = grpc_shutdown_rx.recv().await;
                })
                .await
            {
                tracing::error!(error = %err, "control-plane gRPC server terminated with error");
            }
        }))
    } else {
        None
    };

    tracing::info!(
        service = %config.service_name,
        instance = %instance_id,
        http_bind = %config.http_bind.address,
        tls_enabled = config.tls.enabled,
        compatibility_status = PlatformInfo::current().compatibility_status.as_str(),
        "RUSTORA Phase 1 control-plane server started"
    );

    let shutdown_tx_for_signal = shutdown_tx.clone();
    let sse_shutdown_tx_for_signal = sse_shutdown_tx.clone();
    serve_http(listener, app, tls_server_config, async move {
        await_shutdown_signal().await;
        let _ = sse_shutdown_tx_for_signal.send(true);
        let _ = shutdown_tx_for_signal.send(());
    })
    .await
    .context("control-plane HTTP/TLS server terminated with error")?;

    let _ = sse_shutdown_tx.send(true);
    let _ = shutdown_tx.send(());
    if let Some(handle) = grpc_task {
        let _ = handle.await;
    }
    if let Some(cache) = revocation_cache {
        cache.stop().await;
    }
    let _ = controller_shutdown_tx.send(true);
    let _ = controller_task.await;
    events.shutdown().await;
    election_handle.shutdown().await;

    tracing::info!(instance = %instance_id, "RUSTORA control-plane shut down cleanly");
    Ok(())
}

/// Waits for process termination signals across platforms (`SIGINT` / Ctrl+C everywhere,
/// plus `SIGTERM` on Unix/Linux containers and Kubernetes pods).
async fn await_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if let Err(err) = res {
                            tracing::error!(error = %err, "failed to listen for Ctrl+C signal");
                        }
                    }
                    _ = sigterm.recv() => {
                        tracing::info!("received SIGTERM; initiating graceful shutdown");
                    }
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler; falling back to Ctrl+C");
                if let Err(ctrl_err) = tokio::signal::ctrl_c().await {
                    tracing::error!(error = %ctrl_err, "failed to install Ctrl+C shutdown signal handler");
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C shutdown signal handler");
        }
    }
}
