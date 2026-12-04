//! Cryptographic bootstrap token generation, constant-time SHA-256 verification,
//! enrollment state records, and certificate serial uniqueness records (Gate 2C.3).
//!
//! Security invariants enforced:
//! - Bootstrap token format: `rbt_<token_id>.<secret>` where `<token_id>` is a 128-bit
//!   CSPRNG lowercase hex identifier (32 chars, valid RFC 1123 label) and `<secret>` is a
//!   256-bit CSPRNG secret encoded as unpadded base64url (43 chars).
//! - Poll token format: `ept_<enrollment_uuidv4>.<secret>` with 256-bit CSPRNG secret.
//! - Raw secrets are wrapped in [`Redacted`] and NEVER serialized into `etcd` records,
//!   `AuditEvent`s, error payloads, or `Debug` output; ONLY SHA-256 digests are persisted.
//! - Token digest comparison uses `subtle::ConstantTimeEq` over decoded 32-byte digests
//!   (constant-time comparison with compiler optimization barrier).
//! - Manual enrollment approval is the default (`allow_global_auto_approve = false`);
//!   automatic approval requires BOTH global policy authorization AND explicit per-token grant.

use std::fmt;

use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use rustora_core::{Result, RustoraError};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::ca::encode_hex_lower;
use crate::node_identity::{NodeIdentity, validate_node_uid_v4, validate_rfc1123_node_name};
use crate::secret::Redacted;

/// Canonical prefix for worker bootstrap tokens (`rbt_<token_id>.<secret>`).
pub const BOOTSTRAP_TOKEN_PREFIX: &str = "rbt_";
/// Canonical prefix for enrollment status polling tokens (`ept_<enrollment_id>.<secret>`).
pub const POLL_TOKEN_PREFIX: &str = "ept_";
/// Byte length of the random `token_id` component (128 bits = 32 lowercase hex chars).
const TOKEN_ID_BYTES: usize = 16;
/// Expected string length of canonical lowercase hex `token_id`.
pub const BOOTSTRAP_TOKEN_ID_HEX_LEN: usize = TOKEN_ID_BYTES * 2;
/// Byte length of the cryptographically random secret (256 bits).
pub const TOKEN_SECRET_BYTES: usize = 32;
/// Exact length of unpadded base64url encoding for 32 random bytes (`ceil(32 * 4 / 3) == 43`).
pub const TOKEN_SECRET_B64_LEN: usize = 43;
/// Default bootstrap token TTL (15 minutes).
pub const DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 15 * 60;
/// Minimum bootstrap token TTL (2 seconds to enable real-time expiry integration tests).
pub const MIN_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 2;
/// Maximum allowed bootstrap token TTL (24 hours).
pub const MAX_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;
/// Maximum length of token revocation or enrollment decision reason strings.
pub const MAX_ENROLLMENT_REASON_LEN: usize = 256;

/// Cluster policy governing bootstrap token lifetimes and auto-approval authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapTokenPolicy {
    pub default_ttl_secs: u64,
    pub min_ttl_secs: u64,
    pub max_ttl_secs: u64,
    /// Global authorization gate for automatic enrollment approval (default: `false`).
    /// Auto-approval succeeds ONLY when BOTH this flag AND the per-token grant are `true`.
    pub allow_global_auto_approve: bool,
}

impl Default for BootstrapTokenPolicy {
    fn default() -> Self {
        Self {
            default_ttl_secs: DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS,
            min_ttl_secs: MIN_BOOTSTRAP_TOKEN_TTL_SECS,
            max_ttl_secs: MAX_BOOTSTRAP_TOKEN_TTL_SECS,
            allow_global_auto_approve: false,
        }
    }
}

impl BootstrapTokenPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.min_ttl_secs < MIN_BOOTSTRAP_TOKEN_TTL_SECS {
            return Err(
                RustoraError::invalid_argument("invalid bootstrap token policy").with_detail(
                    "min_ttl_secs",
                    format!("must be >= {MIN_BOOTSTRAP_TOKEN_TTL_SECS}"),
                ),
            );
        }
        if self.max_ttl_secs > MAX_BOOTSTRAP_TOKEN_TTL_SECS || self.max_ttl_secs < self.min_ttl_secs
        {
            return Err(
                RustoraError::invalid_argument("invalid bootstrap token policy").with_detail(
                    "max_ttl_secs",
                    format!(
                        "must be between min_ttl_secs ({}) and {MAX_BOOTSTRAP_TOKEN_TTL_SECS}",
                        self.min_ttl_secs
                    ),
                ),
            );
        }
        if self.default_ttl_secs < self.min_ttl_secs || self.default_ttl_secs > self.max_ttl_secs {
            return Err(
                RustoraError::invalid_argument("invalid bootstrap token policy").with_detail(
                    "default_ttl_secs",
                    "must fall within [min_ttl_secs, max_ttl_secs]",
                ),
            );
        }
        Ok(())
    }
}

/// Request payload for minting a single-use bootstrap token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapTokenCreateRequest {
    pub ttl_secs: Option<u64>,
    pub allowed_node_name: Option<String>,
    #[serde(default)]
    pub auto_approve: bool,
}

impl BootstrapTokenCreateRequest {
    /// Validates request parameters against the active [`BootstrapTokenPolicy`], failing closed
    /// on out-of-bounds TTL, invalid `allowed_node_name`, or unauthorized `auto_approve`.
    pub fn validate(&self, policy: &BootstrapTokenPolicy) -> Result<u64> {
        policy.validate()?;
        let ttl = self.ttl_secs.unwrap_or(policy.default_ttl_secs);
        if ttl < policy.min_ttl_secs || ttl > policy.max_ttl_secs {
            return Err(RustoraError::invalid_argument(
                "requested bootstrap token TTL is outside policy bounds",
            )
            .with_detail(
                "ttl_secs",
                format!(
                    "must be between {} and {} seconds",
                    policy.min_ttl_secs, policy.max_ttl_secs
                ),
            ));
        }

        if let Some(ref node_name) = self.allowed_node_name {
            validate_rfc1123_node_name(node_name)?;
        }

        if self.auto_approve && !policy.allow_global_auto_approve {
            return Err(RustoraError::permission_denied(
                "auto-approval bootstrap token creation is disabled by cluster policy",
            )
            .with_detail(
                "auto_approve",
                "requires global cluster allow_global_auto_approve=true",
            ));
        }

        Ok(ttl)
    }
}

/// One-time minted bootstrap token returned to an authorized operator.
///
/// The raw secret (`rbt_<token_id>.<secret>`) is wrapped in [`Redacted`] and NEVER persisted.
#[derive(Clone)]
pub struct MintedBootstrapToken {
    pub token_id: String,
    pub raw_token: Redacted<String>,
    pub expires_at_unix: i64,
    pub allowed_node_name: Option<String>,
    pub auto_approve_granted: bool,
}

impl fmt::Debug for MintedBootstrapToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedBootstrapToken")
            .field("token_id", &self.token_id)
            .field("raw_token", &self.raw_token)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("allowed_node_name", &self.allowed_node_name)
            .field("auto_approve_granted", &self.auto_approve_granted)
            .finish()
    }
}

/// Parsed components of a raw bootstrap token (`rbt_<token_id>.<secret>`).
#[derive(Clone)]
pub struct ParsedBootstrapToken {
    pub token_id: String,
    pub secret: Redacted<String>,
}

impl fmt::Debug for ParsedBootstrapToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedBootstrapToken")
            .field("token_id", &self.token_id)
            .field("secret", &self.secret)
            .finish()
    }
}

/// Parsed components of a raw enrollment poll token (`ept_<enrollment_id>.<secret>`).
#[derive(Clone)]
pub struct ParsedPollToken {
    pub enrollment_id: Uuid,
    pub secret: Redacted<String>,
}

impl fmt::Debug for ParsedPollToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedPollToken")
            .field("enrollment_id", &self.enrollment_id)
            .field("secret", &self.secret)
            .finish()
    }
}

/// Authoritative bootstrap token metadata persisted in `etcd`.
///
/// Stores ONLY `secret_sha256_hex` (SHA-256 digest of the 256-bit secret); raw token secrets
/// are NEVER persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapTokenRecord {
    pub token_id: String,
    pub secret_sha256_hex: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub created_by: String,
    pub allowed_node_name: Option<String>,
    pub auto_approve_granted: bool,
    pub consumed: bool,
    pub consumed_at_unix: Option<i64>,
    pub consumed_by_node_name: Option<String>,
    pub consumed_by_node_uid: Option<Uuid>,
    pub enrollment_id: Option<Uuid>,
    pub revoked: bool,
    pub revoked_at_unix: Option<i64>,
    pub revoked_by: Option<String>,
    pub revocation_reason: Option<String>,
}

impl BootstrapTokenRecord {
    /// Verifies that `candidate_secret` matches `secret_sha256_hex` in constant time, then
    /// verifies lifecycle state (not revoked, not consumed, not expired) and `allowed_node_name`.
    ///
    /// Constant-time digest verification ALWAYS runs first so unauthenticated callers cannot
    /// probe token expiration, consumption, revocation, or node restrictions.
    pub fn verify_usable_for_enrollment(
        &self,
        candidate_secret: &Redacted<String>,
        identity: &NodeIdentity,
        now_unix: i64,
    ) -> Result<()> {
        if !verify_token_secret_constant_time(
            candidate_secret.expose_secret(),
            &self.secret_sha256_hex,
        ) {
            return Err(RustoraError::unauthenticated(
                "invalid bootstrap token credentials",
            ));
        }

        if self.revoked {
            return Err(RustoraError::unauthenticated(
                "bootstrap token has been revoked",
            ));
        }

        if self.consumed {
            return Err(RustoraError::unauthenticated(
                "bootstrap token has already been consumed",
            ));
        }

        if now_unix >= self.expires_at_unix {
            return Err(RustoraError::unauthenticated("bootstrap token has expired"));
        }

        if let Some(ref allowed) = self.allowed_node_name
            && allowed != identity.node_name()
        {
            return Err(RustoraError::permission_denied(
                "bootstrap token is restricted to a different node name",
            )
            .with_detail("node_name", "does not match token allowed_node_name"));
        }

        Ok(())
    }
}

/// Authoritative lifecycle state of a worker node enrollment request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnrollmentState {
    Pending,
    Issued,
    Rejected,
    Revoked,
}

/// Authoritative worker enrollment record persisted atomically in `etcd` in the same
/// transaction that marks the bootstrap token consumed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentRecord {
    pub enrollment_id: Uuid,
    pub token_id: String,
    pub node_name: String,
    pub node_uid: Uuid,
    pub csr_pem: String,
    pub csr_spki_sha256_hex: String,
    pub poll_token_sha256_hex: String,
    pub auto_approve_effective: bool,
    pub state: EnrollmentState,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
    pub issued_serial_hex: Option<String>,
    pub issued_not_before_unix: Option<i64>,
    pub issued_not_after_unix: Option<i64>,
    pub issued_cert_chain_pem: Option<String>,
    pub issued_ca_bundle_pem: Option<String>,
    pub decision_by: Option<String>,
    pub decision_reason: Option<String>,
}

/// Authoritative issued certificate serial registry entry persisted in `etcd` with
/// `KeyNotExists` CAS preconditions to enforce cluster-wide certificate serial uniqueness
/// without ever overwriting existing certificate or revocation records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedCertificateRecord {
    pub serial_hex: String,
    pub node_name: String,
    pub node_uid: Uuid,
    pub enrollment_id: Uuid,
    pub spki_sha256_hex: String,
    pub issuer_serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub issued_at_unix: i64,
}

/// Validates a canonical bootstrap `token_id` (32 lowercase hexadecimal ASCII characters).
pub fn validate_bootstrap_token_id(token_id: &str) -> Result<()> {
    if token_id.len() != BOOTSTRAP_TOKEN_ID_HEX_LEN
        || !token_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RustoraError::invalid_argument("invalid bootstrap token ID")
            .with_detail("token_id", "must be 32 lowercase hexadecimal characters"));
    }
    Ok(())
}

/// Validates a canonical X.509 certificate `serial_hex` (16..=40 lowercase hex characters,
/// non-zero, valid RFC 1123 DNS label for `etcd` keyspace safety).
pub fn validate_certificate_serial_hex(serial_hex: &str) -> Result<()> {
    if serial_hex.len() < 16
        || serial_hex.len() > 40
        || !serial_hex.len().is_multiple_of(2)
        || !serial_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || serial_hex.bytes().all(|b| b == b'0')
    {
        return Err(
            RustoraError::invalid_argument("invalid certificate serial_hex").with_detail(
                "serial_hex",
                "must be 16..=40 even-length non-zero lowercase hexadecimal characters",
            ),
        );
    }
    Ok(())
}

/// Generates a cryptographically secure single-use bootstrap token in the approved format
/// `rbt_<token_id>.<secret>` using `ring::rand::SystemRandom` (128-bit ID + 256-bit secret).
///
/// Returns `(token_id, raw_token_redacted, secret_sha256_hex)`.
pub fn generate_bootstrap_token() -> Result<(String, Redacted<String>, String)> {
    let rng = SystemRandom::new();
    let mut id_bytes = [0u8; TOKEN_ID_BYTES];
    let mut secret_bytes = [0u8; TOKEN_SECRET_BYTES];
    rng.fill(&mut id_bytes)
        .map_err(|_| RustoraError::internal("OS CSPRNG failed while generating token_id"))?;
    rng.fill(&mut secret_bytes).map_err(|_| {
        RustoraError::internal("OS CSPRNG failed while generating bootstrap secret")
    })?;

    let token_id = encode_hex_lower(&id_bytes);
    let mut secret = encode_base64url_no_pad(&secret_bytes);
    secret_bytes.zeroize();
    let secret_sha256_hex = sha256_token_secret_hex(&secret);
    let raw_token = format!("{BOOTSTRAP_TOKEN_PREFIX}{token_id}.{secret}");
    secret.zeroize();

    Ok((token_id, Redacted::new(raw_token), secret_sha256_hex))
}

/// Strictly parses a raw bootstrap token (`rbt_<token_id>.<secret>`), rejecting malformed
/// framing, invalid IDs, wrong secret lengths, whitespace, or non-base64url characters.
pub fn parse_bootstrap_token(raw: &str) -> Result<ParsedBootstrapToken> {
    let Some(rest) = raw.strip_prefix(BOOTSTRAP_TOKEN_PREFIX) else {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    };
    let mut parts = rest.split('.');
    let Some(token_id) = parts.next() else {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    };
    let Some(secret) = parts.next() else {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    };
    if parts.next().is_some() {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    }

    if validate_bootstrap_token_id(token_id).is_err() || !is_valid_token_secret_b64(secret) {
        return Err(RustoraError::unauthenticated(
            "invalid bootstrap token format",
        ));
    }

    Ok(ParsedBootstrapToken {
        token_id: token_id.to_owned(),
        secret: Redacted::new(secret.to_owned()),
    })
}

/// Generates a cryptographically secure 256-bit enrollment poll token (`ept_<enrollment_id>.<secret>`).
///
/// Returns `(raw_poll_token_redacted, secret_sha256_hex)`.
pub fn generate_poll_token(enrollment_id: Uuid) -> Result<(Redacted<String>, String)> {
    validate_node_uid_v4(enrollment_id)?;
    let rng = SystemRandom::new();
    let mut secret_bytes = [0u8; TOKEN_SECRET_BYTES];
    rng.fill(&mut secret_bytes)
        .map_err(|_| RustoraError::internal("OS CSPRNG failed while generating poll secret"))?;

    let mut secret = encode_base64url_no_pad(&secret_bytes);
    secret_bytes.zeroize();
    let secret_sha256_hex = sha256_token_secret_hex(&secret);
    let raw_token = format!("{POLL_TOKEN_PREFIX}{enrollment_id}.{secret}");
    secret.zeroize();
    Ok((Redacted::new(raw_token), secret_sha256_hex))
}

/// Strictly parses an enrollment poll token (`ept_<enrollment_id>.<secret>`).
pub fn parse_poll_token(raw: &str) -> Result<ParsedPollToken> {
    let Some(rest) = raw.strip_prefix(POLL_TOKEN_PREFIX) else {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    };
    let mut parts = rest.split('.');
    let (Some(raw_id), Some(secret), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    };
    let Ok(enrollment_id) = Uuid::parse_str(raw_id) else {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    };
    if raw_id.len() != 36
        || enrollment_id.hyphenated().to_string() != raw_id
        || validate_node_uid_v4(enrollment_id).is_err()
        || !is_valid_token_secret_b64(secret)
    {
        return Err(RustoraError::unauthenticated("invalid poll token format"));
    }
    Ok(ParsedPollToken {
        enrollment_id,
        secret: Redacted::new(secret.to_owned()),
    })
}

/// Computes the canonical lowercase SHA-256 hex digest of a token secret.
pub fn sha256_token_secret_hex(secret: &str) -> String {
    let digest_bytes = digest::digest(&digest::SHA256, secret.as_bytes());
    encode_hex_lower(digest_bytes.as_ref())
}

/// Compares `candidate_secret`'s SHA-256 digest against `expected_sha256_hex` in constant time
/// using `subtle::ConstantTimeEq` over raw 32-byte digests.
pub fn verify_token_secret_constant_time(
    candidate_secret: &str,
    expected_sha256_hex: &str,
) -> bool {
    let Some(expected_bytes) = decode_sha256_hex(expected_sha256_hex) else {
        return false;
    };
    let candidate_digest = digest::digest(&digest::SHA256, candidate_secret.as_bytes());
    bool::from(candidate_digest.as_ref().ct_eq(&expected_bytes))
}

fn is_valid_token_secret_b64(secret: &str) -> bool {
    let bytes = secret.as_bytes();
    if bytes.len() != TOKEN_SECRET_B64_LEN
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    // For 32 bytes (256 bits) encoded in unpadded base64url (43 chars = 258 bits),
    // the bottom 2 padding bits of the 43rd character MUST be zero (canonical encoding).
    matches!(
        bytes[TOKEN_SECRET_B64_LEN - 1],
        b'A' | b'E'
            | b'I'
            | b'M'
            | b'Q'
            | b'U'
            | b'Y'
            | b'c'
            | b'g'
            | b'k'
            | b'o'
            | b's'
            | b'w'
            | b'0'
            | b'4'
            | b'8'
    )
}

fn encode_base64url_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let (chunks, rem) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn generates_parses_and_verifies_256bit_bootstrap_and_poll_tokens() -> Result<()> {
        let mut seen_ids = HashSet::new();
        let mut seen_digests = HashSet::new();
        for _ in 0..32 {
            let (token_id, raw, digest_hex) = generate_bootstrap_token()?;
            assert_eq!(token_id.len(), BOOTSTRAP_TOKEN_ID_HEX_LEN);
            assert_eq!(digest_hex.len(), 64);
            assert!(raw.expose_secret().starts_with(BOOTSTRAP_TOKEN_PREFIX));
            assert!(seen_ids.insert(token_id.clone()));
            assert!(seen_digests.insert(digest_hex.clone()));

            let parsed = parse_bootstrap_token(raw.expose_secret())?;
            assert_eq!(parsed.token_id, token_id);
            assert_eq!(parsed.secret.expose_secret().len(), TOKEN_SECRET_B64_LEN);
            assert!(verify_token_secret_constant_time(
                parsed.secret.expose_secret(),
                &digest_hex
            ));

            // Flip one character in secret -> constant-time check rejects.
            let mut wrong = parsed.secret.expose_secret().clone();
            let replacement = if wrong.starts_with('A') { "B" } else { "A" };
            wrong.replace_range(0..1, replacement);
            assert!(!verify_token_secret_constant_time(&wrong, &digest_hex));

            // Redaction check: Debug never leaks raw secret.
            let minted = MintedBootstrapToken {
                token_id: token_id.clone(),
                raw_token: raw.clone(),
                expires_at_unix: 1_900_000_000,
                allowed_node_name: None,
                auto_approve_granted: false,
            };
            assert!(
                !format!("{minted:?}").contains(parsed.secret.expose_secret()),
                "MintedBootstrapToken Debug leaked secret"
            );
            assert!(
                !format!("{parsed:?}").contains(parsed.secret.expose_secret()),
                "ParsedBootstrapToken Debug leaked secret"
            );
        }

        // Poll token round-trip & negative cases.
        let enrollment_id = Uuid::new_v4();
        let (raw_poll, poll_digest) = generate_poll_token(enrollment_id)?;
        let parsed_poll = parse_poll_token(raw_poll.expose_secret())?;
        assert_eq!(parsed_poll.enrollment_id, enrollment_id);
        assert!(verify_token_secret_constant_time(
            parsed_poll.secret.expose_secret(),
            &poll_digest
        ));

        // Malformed tokens rejected fail-closed.
        for bad in [
            "",
            "rbt_short.secret",
            "wrong_0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "rbt_0123456789abcdef0123456789abcdef.short",
            "rbt_0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.extra",
            "rbt_0123456789ABCDEF0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            // Non-canonical trailing bits on 43rd base64url char ('B' has bit 0 set).
            "rbt_0123456789abcdef0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
        ] {
            assert!(parse_bootstrap_token(bad).is_err());
        }
        assert!(!verify_token_secret_constant_time(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "not-a-valid-sha256-hex"
        ));
        Ok(())
    }

    #[test]
    fn enforces_bootstrap_token_policy_and_record_lifecycle_checks() -> Result<()> {
        let default_policy = BootstrapTokenPolicy::default();
        assert!(!default_policy.allow_global_auto_approve);
        default_policy.validate()?;

        // Auto-approve request rejected when global policy disables it.
        let auto_req = BootstrapTokenCreateRequest {
            ttl_secs: Some(600),
            allowed_node_name: Some("worker-01".to_owned()),
            auto_approve: true,
        };
        assert!(auto_req.validate(&default_policy).is_err());

        // Out-of-bounds TTL & invalid RFC 1123 node name rejected.
        assert!(
            BootstrapTokenCreateRequest {
                ttl_secs: Some(MAX_BOOTSTRAP_TOKEN_TTL_SECS + 1),
                allowed_node_name: None,
                auto_approve: false,
            }
            .validate(&default_policy)
            .is_err()
        );
        assert!(
            BootstrapTokenCreateRequest {
                ttl_secs: Some(600),
                allowed_node_name: Some("UPPERCASE_BAD".to_owned()),
                auto_approve: false,
            }
            .validate(&default_policy)
            .is_err()
        );

        // Record verification order: digest mismatch, revoked, consumed, expired, wrong node.
        let (token_id, raw, secret_sha256_hex) = generate_bootstrap_token()?;
        let parsed = parse_bootstrap_token(raw.expose_secret())?;
        let worker1 = NodeIdentity::new("worker-01", Uuid::new_v4())?;
        let worker2 = NodeIdentity::new("worker-02", Uuid::new_v4())?;
        let mut record = BootstrapTokenRecord {
            token_id,
            secret_sha256_hex,
            created_at_unix: 1000,
            expires_at_unix: 2000,
            created_by: "admin@rustora.io".to_owned(),
            allowed_node_name: Some("worker-01".to_owned()),
            auto_approve_granted: false,
            consumed: false,
            consumed_at_unix: None,
            consumed_by_node_name: None,
            consumed_by_node_uid: None,
            enrollment_id: None,
            revoked: false,
            revoked_at_unix: None,
            revoked_by: None,
            revocation_reason: None,
        };

        // Valid case passes.
        record.verify_usable_for_enrollment(&parsed.secret, &worker1, 1500)?;
        // Wrong node name rejected with PermissionDenied.
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker2, 1500)
                .is_err()
        );
        // Expired rejected.
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker1, 2000)
                .is_err()
        );
        // Consumed rejected.
        record.consumed = true;
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker1, 1500)
                .is_err()
        );
        record.consumed = false;
        // Revoked rejected.
        record.revoked = true;
        assert!(
            record
                .verify_usable_for_enrollment(&parsed.secret, &worker1, 1500)
                .is_err()
        );
        Ok(())
    }
}
