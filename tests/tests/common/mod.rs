//! Shared test utilities for RUSTORA Phase 1 integration tests (test-only; never compiled into production binaries).

#![allow(dead_code, unreachable_pub)]

use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm,
    OctetKeyPairParameters, OctetKeyPairType, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rcgen::{KeyPair, PKCS_ED25519};
use rustora_core::Result;
use rustora_observability::PlatformMetrics;
use rustora_security::{AuditEvent, AuditSink, OidcConfig, OidcJwtAuthenticator, PrincipalKind};
use rustora_state::{EtcdConfig, EtcdStateStore};
use serde_json::json;
use uuid::Uuid;

/// Returns configured real etcd endpoints (`RUSTORA_TEST_ETCD_ENDPOINTS` or `http://127.0.0.1:2379`).
pub fn etcd_endpoints() -> Vec<String> {
    std::env::var("RUSTORA_TEST_ETCD_ENDPOINTS")
        .unwrap_or_else(|_| "http://127.0.0.1:2379".to_owned())
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Generates an isolated etcd keyspace prefix per test case so parallel tests never collide.
pub fn unique_keyspace_prefix(label: &str) -> String {
    format!("/rustora-test-{label}-{}", Uuid::new_v4().simple())
}

/// Connects to the real etcd server using an isolated test prefix.
pub async fn connect_real_etcd(
    label: &str,
    metrics: PlatformMetrics,
) -> Result<(EtcdStateStore, EtcdConfig)> {
    let mut cfg = EtcdConfig::local_default();
    cfg.endpoints = etcd_endpoints();
    cfg.keyspace_prefix = unique_keyspace_prefix(label);
    cfg.connect_timeout_secs = 5;
    cfg.request_timeout_secs = 5;
    let store = EtcdStateStore::connect(cfg.clone(), metrics).await?;
    Ok((store, cfg))
}

/// Ephemeral Ed25519 OIDC issuer for real cryptographic JWT signing & JWKS verification in tests.
pub struct TestOidcIssuer {
    pub issuer: String,
    pub audience: String,
    kid: String,
    encoding_key: EncodingKey,
    pub authenticator: Arc<OidcJwtAuthenticator>,
}

impl TestOidcIssuer {
    pub fn generate() -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let issuer = "https://idp.test.rustora.io".to_owned();
        let audience = "rustora-api".to_owned();
        let kid = format!("kid-{}", Uuid::new_v4().simple());

        let key_pair = KeyPair::generate_for(&PKCS_ED25519)?;
        let pkcs8_pem = key_pair.serialize_pem();
        let encoding_key = EncodingKey::from_ed_pem(pkcs8_pem.as_bytes())?;
        let raw_pub = key_pair.public_key_raw();

        let jwk = Jwk {
            common: CommonParameters {
                public_key_use: Some(PublicKeyUse::Signature),
                key_operations: None,
                key_algorithm: Some(KeyAlgorithm::EdDSA),
                key_id: Some(kid.clone()),
                x509_url: None,
                x509_chain: None,
                x509_sha1_fingerprint: None,
                x509_sha256_fingerprint: None,
            },
            algorithm: AlgorithmParameters::OctetKeyPair(OctetKeyPairParameters {
                key_type: OctetKeyPairType::OctetKeyPair,
                curve: EllipticCurve::Ed25519,
                x: base64_url_no_pad(raw_pub),
            }),
        };

        let cfg = OidcConfig::new(&issuer, &audience);
        let authenticator = Arc::new(OidcJwtAuthenticator::new(cfg, JwkSet { keys: vec![jwk] })?);

        Ok(Self {
            issuer,
            audience,
            kid,
            encoding_key,
            authenticator,
        })
    }

    pub fn issue_token(
        &self,
        subject: &str,
        groups: &[&str],
        kind: PrincipalKind,
        ttl_secs: i64,
    ) -> std::result::Result<String, Box<dyn std::error::Error>> {
        self.issue_custom_token(
            &self.issuer,
            &self.audience,
            subject,
            groups,
            kind,
            ttl_secs,
        )
    }

    pub fn issue_custom_token(
        &self,
        issuer: &str,
        audience: &str,
        subject: &str,
        groups: &[&str],
        kind: PrincipalKind,
        ttl_secs: i64,
    ) -> std::result::Result<String, Box<dyn std::error::Error>> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        let exp = now_i64.saturating_add(ttl_secs);
        let kind_str = match kind {
            PrincipalKind::HumanOidc => "human_oidc",
            PrincipalKind::ServiceAccount => "service_account",
            PrincipalKind::WorkerNode => "worker_node",
            PrincipalKind::ControlPlaneComponent => "control_plane_component",
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        let claims = json!({
            "iss": issuer,
            "aud": audience,
            "sub": subject,
            "groups": groups,
            "principal_kind": kind_str,
            "iat": now_i64 - 10,
            "exp": exp,
        });
        Ok(encode(&header, &claims, &self.encoding_key)?)
    }
}

/// Thread-safe in-memory `AuditSink` for asserting exact audit event generation in integration tests.
#[derive(Debug, Default, Clone)]
pub struct CapturingAuditSink {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl CapturingAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.lock().map_or_default(|guard| guard.clone())
    }
}

#[async_trait]
impl AuditSink for CapturingAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event.clone());
        }
        Ok(())
    }
}

fn base64_url_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let (chunks, rem) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}
