//! Cryptographic authentication abstractions and OIDC JWT/JWKS verification (`ADR-020`).

use std::collections::HashSet;
use std::sync::RwLock;

use async_trait::async_trait;
use jsonwebtoken::jwk::{JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use rustora_core::{Result, RustoraError};
use serde::{Deserialize, Serialize};

use crate::identity::{Principal, PrincipalKind, TenantScope};
use crate::secret::Redacted;

/// Incoming authentication material extracted from transport headers or TLS peer identity.
#[derive(Debug, Clone)]
pub enum AuthCredentials {
    /// OAuth2/OIDC `Authorization: Bearer <token>` JWT (redacted in logs).
    BearerToken(Redacted<String>),
}

impl AuthCredentials {
    /// Parses an HTTP `Authorization` header value (`Bearer <token>`).
    pub fn from_authorization_header(header_value: &str) -> Result<Self> {
        let mut parts = header_value.splitn(2, ' ');
        let scheme = parts.next().unwrap_or_default();
        let token = parts.next().unwrap_or_default().trim();

        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(RustoraError::unauthenticated(
                "missing or malformed Bearer authorization header",
            ));
        }

        Ok(Self::BearerToken(Redacted::new(token.to_owned())))
    }
}

/// Pluggable authentication boundary converting verified credentials into a [`Principal`].
#[async_trait]
pub trait Authenticator: Send + Sync + std::fmt::Debug {
    async fn authenticate(&self, credentials: &AuthCredentials) -> Result<Principal>;
}

/// Configuration for OIDC JWT verification and claim mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcConfig {
    /// Expected `iss` claim (exact match).
    pub issuer: String,
    /// Accepted `aud` claim values (at least one required).
    pub audiences: Vec<String>,
    /// Optional JWKS endpoint URL for live key rotation refresh.
    pub jwks_uri: Option<String>,
    /// Claim key containing group membership array (default: `"groups"`).
    pub groups_claim: String,
    /// Optional claim key for principal kind override (`"service_account"`, `"worker_node"`).
    pub principal_kind_claim: String,
    /// Claim keys for multi-tenant scoping.
    pub organization_claim: String,
    pub tenant_claim: String,
    pub project_claim: String,
    /// Clock skew leeway in seconds (bounded to prevent excessive tolerance).
    pub leeway_secs: u64,
}

impl OidcConfig {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audiences: vec![audience.into()],
            jwks_uri: None,
            groups_claim: "groups".to_owned(),
            principal_kind_claim: "rustora_principal_kind".to_owned(),
            organization_claim: "org_id".to_owned(),
            tenant_claim: "tenant_id".to_owned(),
            project_claim: "project_id".to_owned(),
            leeway_secs: 30,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.issuer.trim().is_empty() {
            return Err(RustoraError::invalid_argument("invalid OIDC configuration")
                .with_detail("oidc.issuer", "must not be empty"));
        }
        if self.audiences.is_empty() || self.audiences.iter().any(|a| a.trim().is_empty()) {
            return Err(
                RustoraError::invalid_argument("invalid OIDC configuration").with_detail(
                    "oidc.audiences",
                    "at least one non-empty audience is required",
                ),
            );
        }
        if self.leeway_secs > 300 {
            return Err(RustoraError::invalid_argument("invalid OIDC configuration")
                .with_detail("oidc.leeway_secs", "must not exceed 300 seconds"));
        }
        if let Some(ref uri) = self.jwks_uri {
            let trimmed = uri.trim();
            if !trimmed.starts_with("https://") {
                return Err(RustoraError::invalid_argument("invalid OIDC configuration")
                    .with_detail(
                        "oidc.jwks_uri",
                        "must use https:// to prevent MITM signing key injection",
                    ));
            }
        }
        Ok(())
    }
}

/// Cryptographic OIDC JWT authenticator backed by an asymmetric JWKS keyset.
///
/// Only asymmetric OIDC signature algorithms (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`)
/// are accepted; unsigned tokens and symmetric HMAC confusion attacks are rejected.
#[derive(Debug)]
pub struct OidcJwtAuthenticator {
    config: OidcConfig,
    jwks: RwLock<JwkSet>,
    allowed_algorithms: Vec<Algorithm>,
}

impl OidcJwtAuthenticator {
    pub fn new(config: OidcConfig, initial_jwks: JwkSet) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            jwks: RwLock::new(initial_jwks),
            allowed_algorithms: vec![
                Algorithm::RS256,
                Algorithm::RS384,
                Algorithm::RS512,
                Algorithm::ES256,
                Algorithm::ES384,
                Algorithm::EdDSA,
            ],
        })
    }

    /// Replaces the active JWKS keyset atomically (e.g., after key rotation).
    pub fn update_jwks(&self, jwks: JwkSet) -> Result<()> {
        let mut guard = self
            .jwks
            .write()
            .map_err(|_| RustoraError::internal("JWKS lock poisoned"))?;
        *guard = jwks;
        Ok(())
    }

    /// Fetches and installs a fresh JWKS document from `config.jwks_uri`.
    pub async fn refresh_jwks(&self, http_client: &reqwest::Client) -> Result<usize> {
        let Some(ref uri) = self.config.jwks_uri else {
            return Err(RustoraError::failed_precondition(
                "cannot refresh JWKS because jwks_uri is not configured",
            ));
        };

        let response = http_client.get(uri).send().await.map_err(|err| {
            RustoraError::unavailable(format!("failed to fetch OIDC JWKS from provider: {err}"))
        })?;

        if !response.status().is_success() {
            return Err(RustoraError::unavailable(format!(
                "OIDC JWKS endpoint returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let jwks: JwkSet = response.json().await.map_err(|err| {
            RustoraError::internal(format!("failed to parse OIDC JWKS payload: {err}"))
        })?;
        if jwks.keys.is_empty() {
            return Err(RustoraError::unavailable(
                "OIDC JWKS endpoint returned an empty keyset; preserving existing keys",
            ));
        }
        let count = jwks.keys.len();
        self.update_jwks(jwks)?;
        Ok(count)
    }

    fn verify_jwt(&self, token: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
        let header = decode_header(token)
            .map_err(|_| RustoraError::unauthenticated("malformed JWT header"))?;

        if !self.allowed_algorithms.contains(&header.alg) {
            return Err(RustoraError::unauthenticated(
                "unsupported or disallowed JWT signature algorithm",
            ));
        }

        let decoding_key = {
            let guard = self
                .jwks
                .read()
                .map_err(|_| RustoraError::internal("JWKS lock poisoned"))?;

            let jwk = match header.kid.as_deref() {
                Some(kid) => guard.find(kid),
                None if guard.keys.len() == 1 => guard.keys.first(),
                None => None,
            }
            .ok_or_else(|| {
                RustoraError::unauthenticated("no matching signing key found in OIDC JWKS")
            })?;

            // Reject keys marked for non-signature usage (e.g. encryption keys).
            if let Some(ref key_use) = jwk.common.public_key_use
                && *key_use != PublicKeyUse::Signature
            {
                return Err(RustoraError::unauthenticated(
                    "JWK public key use does not permit JWT signature verification",
                ));
            }

            // Cross-check JWK declared algorithm against JWT header algorithm to block alg confusion.
            if let Some(jwk_alg) = jwk.common.key_algorithm
                && !jwk_algorithm_matches(jwk_alg, header.alg)
            {
                return Err(RustoraError::unauthenticated(
                    "JWT header algorithm does not match JWK declared algorithm",
                ));
            }

            DecodingKey::from_jwk(jwk).map_err(|_| {
                RustoraError::unauthenticated("signing key in JWKS is incompatible with token")
            })?
        };

        let mut validation = Validation::new(header.alg);
        validation.leeway = self.config.leeway_secs;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_issuer(&[&self.config.issuer]);
        let auds: HashSet<String> = self.config.audiences.iter().cloned().collect();
        validation.aud = Some(auds);
        validation.required_spec_claims = ["exp", "iss", "aud", "sub"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let token_data =
            decode::<serde_json::Map<String, serde_json::Value>>(token, &decoding_key, &validation)
                .map_err(|_| {
                    RustoraError::unauthenticated("JWT signature or claims verification failed")
                })?;

        Ok(token_data.claims)
    }

    fn claims_to_principal(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Principal> {
        let subject = claims
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| RustoraError::unauthenticated("JWT missing non-empty 'sub' claim"))?
            .to_owned();

        let kind = match claims
            .get(&self.config.principal_kind_claim)
            .and_then(serde_json::Value::as_str)
        {
            Some("service_account") => PrincipalKind::ServiceAccount,
            Some("worker_node") => PrincipalKind::WorkerNode,
            Some("control_plane_component") => PrincipalKind::ControlPlaneComponent,
            _ => PrincipalKind::HumanOidc,
        };

        let groups = claims
            .get(&self.config.groups_claim)
            .and_then(serde_json::Value::as_array)
            .map_or_default(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });

        let scope = TenantScope {
            organization_id: claims
                .get(&self.config.organization_claim)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            tenant_id: claims
                .get(&self.config.tenant_claim)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            project_id: claims
                .get(&self.config.project_claim)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
        };

        Ok(Principal {
            subject,
            kind,
            groups,
            scope,
        })
    }
}

const fn jwk_algorithm_matches(jwk_alg: KeyAlgorithm, header_alg: Algorithm) -> bool {
    matches!(
        (jwk_alg, header_alg),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::RS384, Algorithm::RS384)
            | (KeyAlgorithm::RS512, Algorithm::RS512)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}

#[async_trait]
impl Authenticator for OidcJwtAuthenticator {
    async fn authenticate(&self, credentials: &AuthCredentials) -> Result<Principal> {
        match credentials {
            AuthCredentials::BearerToken(token) => {
                let claims = self.verify_jwt(token.expose_secret())?;
                self.claims_to_principal(&claims)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use jsonwebtoken::jwk::{
        AlgorithmParameters, CommonParameters, Jwk, KeyAlgorithm, OctetKeyPairParameters,
        OctetKeyPairType, PublicKeyUse,
    };
    use jsonwebtoken::{EncodingKey, Header, encode};
    use rcgen::{KeyPair, PKCS_ED25519};
    use serde_json::json;

    use super::*;

    fn generate_ed25519_test_keypair(
        kid: &str,
    ) -> std::result::Result<(EncodingKey, JwkSet), Box<dyn std::error::Error>> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519)?;
        let pkcs8_pem = key_pair.serialize_pem();
        let encoding_key = EncodingKey::from_ed_pem(pkcs8_pem.as_bytes())?;

        // Extract raw 32-byte Ed25519 public key directly from rcgen KeyPair.
        let raw_pub = key_pair.public_key_raw();
        let x_b64 = base64_url_no_pad(raw_pub);

        let jwk = Jwk {
            common: CommonParameters {
                public_key_use: Some(PublicKeyUse::Signature),
                key_operations: None,
                key_algorithm: Some(KeyAlgorithm::EdDSA),
                key_id: Some(kid.to_owned()),
                x509_url: None,
                x509_chain: None,
                x509_sha1_fingerprint: None,
                x509_sha256_fingerprint: None,
            },
            algorithm: AlgorithmParameters::OctetKeyPair(OctetKeyPairParameters {
                key_type: OctetKeyPairType::OctetKeyPair,
                curve: jsonwebtoken::jwk::EllipticCurve::Ed25519,
                x: x_b64,
            }),
        };

        Ok((encoding_key, JwkSet { keys: vec![jwk] }))
    }

    fn base64_url_no_pad(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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

    #[tokio::test]
    async fn verifies_valid_eddsa_oidc_jwt_and_extracts_principal()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (encoding_key, jwks) = generate_ed25519_test_keypair("test-kid-1")?;
        let authn = OidcJwtAuthenticator::new(
            OidcConfig::new("https://idp.rustora.local", "rustora-api"),
            jwks,
        )?;

        let now = Timestamp::now().as_second();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-kid-1".to_owned());
        let claims = json!({
            "iss": "https://idp.rustora.local",
            "aud": "rustora-api",
            "sub": "alice@rustora.io",
            "exp": now + 600,
            "nbf": now - 5,
            "groups": ["platform-admins", "sre"],
            "tenant_id": "tenant-alpha"
        });
        let token = encode(&header, &claims, &encoding_key)?;

        let creds = AuthCredentials::from_authorization_header(&format!("Bearer {token}"))?;
        let principal = authn.authenticate(&creds).await?;
        assert_eq!(principal.subject, "alice@rustora.io");
        assert_eq!(principal.kind, PrincipalKind::HumanOidc);
        assert_eq!(principal.groups, vec!["platform-admins", "sre"]);
        assert_eq!(principal.scope.tenant_id.as_deref(), Some("tenant-alpha"));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_expired_wrong_issuer_and_wrong_audience_tokens()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (encoding_key, jwks) = generate_ed25519_test_keypair("test-kid-2")?;
        let authn = OidcJwtAuthenticator::new(
            OidcConfig::new("https://idp.rustora.local", "rustora-api"),
            jwks,
        )?;
        let now = Timestamp::now().as_second();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-kid-2".to_owned());

        // Expired token
        let expired = encode(
            &header,
            &json!({
                "iss": "https://idp.rustora.local",
                "aud": "rustora-api",
                "sub": "alice",
                "exp": now - 600
            }),
            &encoding_key,
        )?;
        assert!(
            authn
                .authenticate(&AuthCredentials::BearerToken(Redacted::new(expired)))
                .await
                .is_err()
        );

        // Wrong issuer
        let wrong_iss = encode(
            &header,
            &json!({
                "iss": "https://evil.example",
                "aud": "rustora-api",
                "sub": "alice",
                "exp": now + 600
            }),
            &encoding_key,
        )?;
        assert!(
            authn
                .authenticate(&AuthCredentials::BearerToken(Redacted::new(wrong_iss)))
                .await
                .is_err()
        );

        // Wrong audience
        let wrong_aud = encode(
            &header,
            &json!({
                "iss": "https://idp.rustora.local",
                "aud": "other-service",
                "sub": "alice",
                "exp": now + 600
            }),
            &encoding_key,
        )?;
        assert!(
            authn
                .authenticate(&AuthCredentials::BearerToken(Redacted::new(wrong_aud)))
                .await
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_plaintext_http_jwks_uri() {
        let mut cfg = OidcConfig::new("https://idp.rustora.local", "rustora-api");
        cfg.jwks_uri = Some("http://idp.rustora.local/.well-known/jwks.json".to_owned());
        assert!(cfg.validate().is_err());

        cfg.jwks_uri = Some("https://idp.rustora.local/.well-known/jwks.json".to_owned());
        assert!(cfg.validate().is_ok());
    }

    #[tokio::test]
    async fn rejects_encryption_use_and_algorithm_mismatched_jwk()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (encoding_key, mut jwks) = generate_ed25519_test_keypair("enc-kid")?;
        jwks.keys[0].common.public_key_use = Some(PublicKeyUse::Encryption);
        let authn = OidcJwtAuthenticator::new(
            OidcConfig::new("https://idp.rustora.local", "rustora-api"),
            jwks,
        )?;

        let now = Timestamp::now().as_second();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("enc-kid".to_owned());
        let token = encode(
            &header,
            &json!({
                "iss": "https://idp.rustora.local",
                "aud": "rustora-api",
                "sub": "alice",
                "exp": now + 600
            }),
            &encoding_key,
        )?;
        assert!(
            authn
                .authenticate(&AuthCredentials::BearerToken(Redacted::new(token)))
                .await
                .is_err()
        );

        // Now test JWK algorithm mismatch (JWK claims RS256, header uses EdDSA)
        let (encoding_key2, mut jwks2) = generate_ed25519_test_keypair("mismatch-kid")?;
        jwks2.keys[0].common.key_algorithm = Some(KeyAlgorithm::RS256);
        let authn2 = OidcJwtAuthenticator::new(
            OidcConfig::new("https://idp.rustora.local", "rustora-api"),
            jwks2,
        )?;
        header.kid = Some("mismatch-kid".to_owned());
        let token2 = encode(
            &header,
            &json!({
                "iss": "https://idp.rustora.local",
                "aud": "rustora-api",
                "sub": "alice",
                "exp": now + 600
            }),
            &encoding_key2,
        )?;
        assert!(
            authn2
                .authenticate(&AuthCredentials::BearerToken(Redacted::new(token2)))
                .await
                .is_err()
        );
        Ok(())
    }
}
