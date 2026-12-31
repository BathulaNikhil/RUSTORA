//! Gate 2C.5 WP4 — worker authorization / node self-scoping (real Axum HTTP).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::many_single_char_names
)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{Request as HttpRequest, StatusCode};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustora_api::{
    ApiState, WorkerSession, authorize_session_for_operation, build_router,
    worker_mtls_authz_middleware,
};
use rustora_core::{Result, RustoraError};
use rustora_observability::{HealthRegistry, PlatformMetrics};
use rustora_security::{
    AuditEvent, AuditOutcome, AuditSink, AuditedNodeCa, AuthenticatedNodeSession, CaPolicy,
    ClientCertAuthenticator, EnrollmentRecord, EnrollmentState, IssuedCertificateRecord,
    LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority, NodeIdentity,
    PeerClientCertificate, Principal, PrincipalKind, RevocationLookup, RevocationStatus,
    WorkerCertificateDirectory, WorkerSelfOperation, auth_now_unix, generate_node_keypair_and_csr,
    verify_node_certificate_der,
};
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Debug, Default)]
struct RecordingAudit {
    events: Mutex<Vec<AuditEvent>>,
    fail: Mutex<bool>,
}

#[async_trait]
impl AuditSink for RecordingAudit {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        if *self.fail.lock().unwrap() {
            return Err(RustoraError::unavailable("audit sink unavailable"));
        }
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MemDirectory {
    issued: Mutex<HashMap<String, IssuedCertificateRecord>>,
    enrollments: Mutex<HashMap<Uuid, EnrollmentRecord>>,
}

#[async_trait]
impl WorkerCertificateDirectory for MemDirectory {
    async fn get_issued_certificate(
        &self,
        serial_hex: &str,
    ) -> Result<Option<IssuedCertificateRecord>> {
        Ok(self.issued.lock().unwrap().get(serial_hex).cloned())
    }

    async fn get_enrollment(&self, enrollment_id: Uuid) -> Result<Option<EnrollmentRecord>> {
        Ok(self
            .enrollments
            .lock()
            .unwrap()
            .get(&enrollment_id)
            .cloned())
    }
}

#[derive(Debug, Default)]
struct MemRevocation {
    revoked: Mutex<HashMap<String, bool>>,
}

#[async_trait]
impl RevocationLookup for MemRevocation {
    async fn status(&self, serial_hex: &str) -> Result<RevocationStatus> {
        Ok(
            if *self
                .revoked
                .lock()
                .unwrap()
                .get(serial_hex)
                .unwrap_or(&false)
            {
                RevocationStatus::Revoked
            } else {
                RevocationStatus::NotRevoked
            },
        )
    }
}

struct WorkerFx {
    identity: NodeIdentity,
    leaf_der: Vec<u8>,
    authenticator: Arc<ClientCertAuthenticator>,
    audit: Arc<RecordingAudit>,
}

async fn issue_and_register(
    name: &str,
    dir: &Arc<MemDirectory>,
    ca: &LocalClusterCa,
    issuing_ca_der: &[u8],
) -> Result<(NodeIdentity, Vec<u8>, String)> {
    let identity = NodeIdentity::new(name, Uuid::new_v4())?;
    let (_key, csr) = generate_node_keypair_and_csr(name)?;
    let issued = ca
        .issue_node_certificate(&NodeCertIssueRequest {
            node_name: identity.node_name().to_owned(),
            node_uid: identity.node_uid(),
            csr_pem: csr.clone(),
            requested_ttl_secs: Some(3600),
        })
        .await?;
    let leaf_der = CertificateDer::from_pem_slice(issued.leaf_cert_pem.as_bytes())
        .map_err(|e| RustoraError::internal(e.to_string()))?
        .as_ref()
        .to_vec();
    let verified = verify_node_certificate_der(
        &leaf_der,
        Some(issuing_ca_der),
        Some(&identity),
        None,
        auth_now_unix(),
    )?;
    let enrollment_id = Uuid::new_v4();
    let now = auth_now_unix();
    let enrollment = EnrollmentRecord {
        enrollment_id,
        token_id: "a".repeat(32),
        node_name: identity.node_name().to_owned(),
        node_uid: identity.node_uid(),
        csr_pem: csr,
        csr_spki_sha256_hex: verified.public_key_sha256_hex.clone(),
        poll_token_sha256_hex: "b".repeat(64),
        auto_approve_effective: false,
        state: EnrollmentState::Issued,
        created_at_unix: now,
        updated_at_unix: now,
        expires_at_unix: now + 3600,
        issued_serial_hex: Some(issued.serial_hex.clone()),
        issued_not_before_unix: Some(issued.not_before_unix),
        issued_not_after_unix: Some(issued.not_after_unix),
        issued_cert_chain_pem: Some(issued.cert_chain_pem),
        issued_ca_bundle_pem: Some(issued.ca_bundle_pem),
        decision_by: Some("admin@rustora.io".to_owned()),
        decision_reason: Some("wp4".to_owned()),
        previous_serial_hex: None,
        previous_serial_valid_until_unix: None,
        rotation_generation: 0,
    };
    let record = IssuedCertificateRecord {
        serial_hex: issued.serial_hex.clone(),
        node_name: identity.node_name().to_owned(),
        node_uid: identity.node_uid(),
        enrollment_id,
        spki_sha256_hex: verified.public_key_sha256_hex,
        issuer_serial_hex: ca.issuing_ca_metadata().serial_hex.clone(),
        not_before_unix: issued.not_before_unix,
        not_after_unix: issued.not_after_unix,
        issued_at_unix: now,
    };
    dir.issued
        .lock()
        .unwrap()
        .insert(record.serial_hex.clone(), record);
    dir.enrollments
        .lock()
        .unwrap()
        .insert(enrollment_id, enrollment);
    Ok((identity, leaf_der, issued.serial_hex))
}

async fn build_worker_fx(name: &str) -> Result<WorkerFx> {
    let audit = Arc::new(RecordingAudit::default());
    let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
    let ca = Arc::new(ca);
    let _audited = AuditedNodeCa::new(
        Arc::clone(&ca) as Arc<dyn NodeCertificateAuthority>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    );
    let issuing_ca_der = CertificateDer::from_pem_slice(ca.issuing_ca_cert_pem().as_bytes())
        .map_err(|e| RustoraError::internal(e.to_string()))?
        .as_ref()
        .to_vec();
    let dir = Arc::new(MemDirectory::default());
    let rev = Arc::new(MemRevocation::default());
    let (identity, leaf_der, _serial) =
        issue_and_register(name, &dir, ca.as_ref(), &issuing_ca_der).await?;
    let authenticator = Arc::new(ClientCertAuthenticator::new(
        issuing_ca_der,
        dir as Arc<dyn WorkerCertificateDirectory>,
        rev as Arc<dyn RevocationLookup>,
        Arc::clone(&audit) as Arc<dyn AuditSink>,
    )?);
    Ok(WorkerFx {
        identity,
        leaf_der,
        authenticator,
        audit,
    })
}

async fn inject_peer(
    peer: Option<PeerClientCertificate>,
    mut req: Request,
    next: Next,
) -> Response {
    req.extensions_mut().remove::<PeerClientCertificate>();
    req.extensions_mut().remove::<AuthenticatedNodeSession>();
    if let Some(peer) = peer {
        req.extensions_mut().insert(peer);
    }
    next.run(req).await
}

async fn probe_heartbeat(session: WorkerSession) -> impl IntoResponse {
    (
        StatusCode::OK,
        format!(
            "ok:{}:{}",
            session.session().node_name(),
            session.session().node_uid()
        ),
    )
}

fn peer_from_der(leaf_der: &[u8]) -> PeerClientCertificate {
    PeerClientCertificate::from_rustls_peer_certificates(&[CertificateDer::from(leaf_der.to_vec())])
        .expect("peer")
}

fn build_app(fx: &WorkerFx) -> Router {
    let metrics = PlatformMetrics::new("wp4");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&fx.audit) as Arc<dyn AuditSink>)
        .with_client_cert_authenticator(Arc::clone(&fx.authenticator));
    let peer = peer_from_der(&fx.leaf_der);
    // Outer layer runs first: inject WP2 peer cert, then WP4 authz middleware, then handler.
    Router::new()
        .route(
            "/api/v1alpha1/nodes/{name}/heartbeat",
            post(probe_heartbeat),
        )
        .route("/api/v1alpha1/nodes/{name}/register", put(probe_heartbeat))
        .route("/api/v1alpha1/nodes/{name}/workloads", get(probe_heartbeat))
        .route(
            "/api/v1alpha1/nodes/{name}/workloads/watch",
            get(probe_heartbeat),
        )
        .route(
            "/api/v1alpha1/nodes/{name}/workloads/{namespace}/{workload_name}/status",
            put(probe_heartbeat),
        )
        .layer(from_fn_with_state(
            state.clone(),
            worker_mtls_authz_middleware,
        ))
        .layer(from_fn(move |req, next| {
            let peer = peer.clone();
            async move { inject_peer(Some(peer), req, next).await }
        }))
        .with_state(state)
}

async fn body_text(res: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(res.into_body(), 1024 * 16)
        .await
        .expect("body");
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn wp4_valid_worker_authorizes_own_scope()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let app = build_app(&fx);
    let req = HttpRequest::builder()
        .method("POST")
        .uri("/api/v1alpha1/nodes/worker-a/heartbeat")
        .body(Body::empty())?;
    let res = app.oneshot(req).await?;
    assert_eq!(res.status(), StatusCode::OK);
    let body = body_text(res).await;
    assert!(body.contains("worker-a"));
    assert!(body.contains(&fx.identity.node_uid().to_string()));
    assert!(
        fx.audit
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.outcome == AuditOutcome::Allowed)
    );
    Ok(())
}

#[tokio::test]
async fn wp4_cross_node_path_denied() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let app = build_app(&fx);
    let req = HttpRequest::builder()
        .method("POST")
        .uri("/api/v1alpha1/nodes/worker-b/heartbeat")
        .body(Body::empty())?;
    let res = app.oneshot(req).await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn wp4_missing_peer_unauthenticated() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-miss").await?;
    let metrics = PlatformMetrics::new("wp4-miss");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&fx.audit) as Arc<dyn AuditSink>)
        .with_client_cert_authenticator(Arc::clone(&fx.authenticator));
    let app = Router::new()
        .route(
            "/api/v1alpha1/nodes/{name}/heartbeat",
            post(probe_heartbeat),
        )
        .layer(from_fn_with_state(
            state.clone(),
            worker_mtls_authz_middleware,
        ))
        .layer(from_fn(|req, next| async move {
            inject_peer(None, req, next).await
        }))
        .with_state(state);
    let req = HttpRequest::builder()
        .method("POST")
        .uri("/api/v1alpha1/nodes/worker-miss/heartbeat")
        .body(Body::empty())?;
    let res = app.oneshot(req).await?;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn wp4_spoof_headers_and_query_uid_cannot_change_scope()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let other = Uuid::new_v4();
    let app = build_app(&fx);
    let req = HttpRequest::builder()
        .method("POST")
        .uri(format!(
            "/api/v1alpha1/nodes/worker-a/heartbeat?nodeUid={other}&nodeName=worker-b"
        ))
        .header("x-node-id", "worker-b")
        .header("x-client-cert", "forged")
        .header("x-forwarded-client-cert", "forged")
        .body(Body::empty())?;
    let res = app.oneshot(req).await?;
    // Query asserts mismatch → 403; headers ignored for authority.
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let req_ok = HttpRequest::builder()
        .method("POST")
        .uri(format!(
            "/api/v1alpha1/nodes/worker-a/heartbeat?nodeUid={}",
            fx.identity.node_uid()
        ))
        .header("x-node-id", "impersonator")
        .body(Body::empty())?;
    let res_ok = build_app(&fx).oneshot(req_ok).await?;
    assert_eq!(res_ok.status(), StatusCode::OK);
    let body = body_text(res_ok).await;
    assert!(body.contains("worker-a"));
    assert!(!body.contains("impersonator"));
    Ok(())
}

#[tokio::test]
async fn wp4_concurrent_workers_isolate_sessions()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let a = build_worker_fx("worker-a").await?;
    let b = build_worker_fx("worker-b").await?;

    let (ra, rb) = tokio::join!(
        async {
            build_app(&a)
                .oneshot(
                    HttpRequest::builder()
                        .method("POST")
                        .uri("/api/v1alpha1/nodes/worker-a/heartbeat")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        },
        async {
            build_app(&b)
                .oneshot(
                    HttpRequest::builder()
                        .method("POST")
                        .uri("/api/v1alpha1/nodes/worker-b/heartbeat")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        }
    );
    assert_eq!(ra.status(), StatusCode::OK);
    assert_eq!(rb.status(), StatusCode::OK);
    let ba = body_text(ra).await;
    let bb = body_text(rb).await;
    assert!(ba.contains(&a.identity.node_uid().to_string()));
    assert!(bb.contains(&b.identity.node_uid().to_string()));
    assert!(!ba.contains(&b.identity.node_uid().to_string()));
    assert!(!bb.contains(&a.identity.node_uid().to_string()));
    Ok(())
}

#[tokio::test]
async fn wp4_helper_denies_admin_privilege_and_cross_ownership()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let peer = peer_from_der(&fx.leaf_der);
    let session = fx
        .authenticator
        .authenticate("req", Some(&peer), auth_now_unix())
        .await?;
    assert_eq!(session.principal().kind, PrincipalKind::WorkerNode);
    assert!(
        authorize_session_for_operation(
            &session,
            WorkerSelfOperation::Register,
            "worker-a",
            Some(session.node_uid()),
            Some("worker-a"),
        )
        .is_ok()
    );
    assert!(
        authorize_session_for_operation(
            &session,
            WorkerSelfOperation::Register,
            "worker-b",
            None,
            None,
        )
        .is_err()
    );
    // Worker principal is not an OIDC admin principal.
    assert_ne!(session.principal().kind, PrincipalKind::HumanOidc);
    let admin = Principal::new("admin@rustora.io", PrincipalKind::HumanOidc);
    assert_ne!(session.principal().subject, admin.subject);
    Ok(())
}

#[tokio::test]
async fn wp4_forged_session_extension_cleared_by_middleware()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let metrics = PlatformMetrics::new("wp4-forge");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&fx.audit) as Arc<dyn AuditSink>)
        .with_client_cert_authenticator(Arc::clone(&fx.authenticator));
    let peer = peer_from_der(&fx.leaf_der);
    let app = Router::new()
        .route(
            "/api/v1alpha1/nodes/{name}/heartbeat",
            post(probe_heartbeat),
        )
        .layer(from_fn_with_state(
            state.clone(),
            worker_mtls_authz_middleware,
        ))
        .layer(from_fn(move |mut req: Request, next: Next| {
            let peer = peer.clone();
            async move {
                // Inject peer, then plant a forged session the authz middleware must clear.
                req.extensions_mut().remove::<PeerClientCertificate>();
                req.extensions_mut().insert(peer);
                req.extensions_mut()
                    .insert(AuthenticatedNodeSession::for_tests(
                        NodeIdentity::new("forged-node", Uuid::new_v4()).unwrap(),
                    ));
                next.run(req).await
            }
        }))
        .with_state(state);
    let res = app
        .oneshot(
            HttpRequest::builder()
                .method("POST")
                .uri("/api/v1alpha1/nodes/worker-a/heartbeat")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let body = body_text(res).await;
    assert!(body.contains("worker-a"));
    assert!(!body.contains("forged-node"));
    Ok(())
}

#[tokio::test]
async fn wp4_unknown_operation_is_denied_not_list_workloads()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let app = build_app(&fx);
    let req = HttpRequest::builder()
        .method("GET")
        .uri("/api/v1alpha1/nodes/worker-a/register")
        .body(Body::empty())?;
    let res = app.oneshot(req).await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let events = fx.audit.events.lock().unwrap();
    assert!(events.iter().any(|e| {
        e.outcome == AuditOutcome::Denied
            && e.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("unknown_operation"))
    }));
    assert!(!events.iter().any(|e| {
        e.outcome == AuditOutcome::Allowed
            && e.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("workloads.list"))
    }));
    Ok(())
}

#[tokio::test]
async fn wp4_worker_cannot_use_operator_catalog_path_through_worker_middleware()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let app = build_app(&fx);
    let req = HttpRequest::builder()
        .method("GET")
        .uri("/api/v1alpha1/namespaces/prod/workloads")
        .body(Body::empty())?;
    let res = app.oneshot(req).await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    Ok(())
}

fn production_app(fx: &WorkerFx) -> Router {
    let metrics = PlatformMetrics::new("wp4-prod");
    let state = ApiState::new("rustora-control-plane", HealthRegistry::new(), metrics)
        .with_audit_sink(Arc::clone(&fx.audit) as Arc<dyn AuditSink>)
        .with_client_cert_authenticator(Arc::clone(&fx.authenticator));
    let peer = peer_from_der(&fx.leaf_der);
    build_router(state, Duration::from_secs(10)).layer(from_fn(move |req, next| {
        let peer = peer.clone();
        async move { inject_peer(Some(peer), req, next).await }
    }))
}

#[tokio::test]
async fn wp4_cross_node_list_watch_and_status_never_return_501()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    for (method, uri) in [
        ("GET", "/api/v1alpha1/nodes/worker-b/workloads"),
        ("GET", "/api/v1alpha1/nodes/worker-b/workloads/watch"),
        (
            "PUT",
            "/api/v1alpha1/nodes/worker-b/workloads/default/wl-1/status",
        ),
    ] {
        let app = production_app(&fx);
        let req = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())?;
        let res = app.oneshot(req).await?;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{method} {uri}");
        let body = body_text(res).await;
        assert!(
            !body.contains("deferred to Gate 2D"),
            "cross-node access must not reach 501 handlers: {body}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn wp4_authorized_own_list_watch_status_remain_501()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    for (method, uri) in [
        ("GET", "/api/v1alpha1/nodes/worker-a/workloads"),
        ("GET", "/api/v1alpha1/nodes/worker-a/workloads/watch"),
        (
            "PUT",
            "/api/v1alpha1/nodes/worker-a/workloads/default/wl-1/status",
        ),
    ] {
        let app = production_app(&fx);
        let req = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())?;
        let res = app.oneshot(req).await?;
        assert_eq!(res.status(), StatusCode::NOT_IMPLEMENTED, "{method} {uri}");
    }
    Ok(())
}

#[tokio::test]
async fn wp4_production_unknown_worker_path_is_denied()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    let app = production_app(&fx);
    let req = HttpRequest::builder()
        .method("GET")
        .uri("/api/v1alpha1/nodes/worker-a/not-a-mounted-operation")
        .body(Body::empty())?;
    let res = app.oneshot(req).await?;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let events = fx.audit.events.lock().unwrap();
    assert!(events.iter().any(|e| {
        e.outcome == AuditOutcome::Denied
            && e.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("unknown_operation"))
    }));
    Ok(())
}

#[tokio::test]
async fn wp4_worker_cert_cannot_call_operator_rest_or_admin_revoke()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let fx = build_worker_fx("worker-a").await?;
    for uri in [
        "/api/v1alpha1/leadership",
        "/api/v1alpha1/namespaces/prod/resources/workloads",
        "/api/v1alpha1/enrollments",
    ] {
        let app = production_app(&fx);
        let req = HttpRequest::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())?;
        let res = app.oneshot(req).await?;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
    let app = production_app(&fx);
    let req = HttpRequest::builder()
        .method("POST")
        .uri("/api/v1alpha1/nodes/worker-a/credentials/revoke")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"serialHex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reasonCode":"Admin"}"#,
        ))?;
    let res = app.oneshot(req).await?;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let body = body_text(res).await;
    assert!(
        !body.contains("unknown worker operation"),
        "admin revoke must stay on the OIDC route: {body}"
    );
    Ok(())
}
