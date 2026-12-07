//! Worker mTLS credential staging, validation, and crash-safe activation (`ADR-026` ROTATE-01).
//!
//! Layout under `state_dir` (mode `0700` on Unix):
//! - `node-key.pem` / `node-cert.pem` — active credentials
//! - `node-key.next.pem` / `node-cert.next.pem` — staged replacement
//! - `node-key.prev.pem` / `node-cert.prev.pem` — pre-promote backup for crash recovery
//! - `rotation-journal.json` — durable phase marker (not cluster authority)
//!
//! Durability assumptions: POSIX rename of a single regular file within one directory is atomic.
//! Multi-file credential sets are recovered via the journal + `.prev` backups. On Windows/NTFS,
//! permission bits and parent-directory fsync are best-effort (same as Gate 2B checkpoint).

use std::fs;
use std::path::{Path, PathBuf};

use rcgen::{KeyPair, PublicKeyData};
use ring::digest::{SHA256, digest};
use rustora_core::{Result, RustoraError};
use rustora_security::{
    NodeIdentity, auth_now_unix, encode_hex_lower, verify_issued_node_certificate,
};
use serde::{Deserialize, Serialize};

use crate::state::atomic_write_private_bytes;

const LIVE_KEY: &str = "node-key.pem";
const LIVE_CERT: &str = "node-cert.pem";
const NEXT_KEY: &str = "node-key.next.pem";
const NEXT_CERT: &str = "node-cert.next.pem";
const PREV_KEY: &str = "node-key.prev.pem";
const PREV_CERT: &str = "node-cert.prev.pem";
const JOURNAL: &str = "rotation-journal.json";
const JOURNAL_SCHEMA_VERSION: u32 = 1;
const MAX_CREDENTIAL_FILE_BYTES: u64 = 64 * 1024;

/// Durable local rotation phase (worker-local only; etcd remains authoritative for validity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RotationPhase {
    Idle,
    Staged,
    Promoting,
    Activated,
}

/// Crash-recovery journal for credential promotion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationJournal {
    pub schema_version: u32,
    pub phase: RotationPhase,
    pub rotation_generation: u64,
    pub old_serial_hex: Option<String>,
    pub new_serial_hex: Option<String>,
    pub updated_at_unix: i64,
}

impl RotationJournal {
    #[must_use]
    pub fn idle() -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            phase: RotationPhase::Idle,
            rotation_generation: 0,
            old_serial_hex: None,
            new_serial_hex: None,
            updated_at_unix: auth_now_unix(),
        }
    }
}

/// Metadata accompanying a staged replacement certificate (public material only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedCredentialMeta {
    pub rotation_generation: u64,
    pub old_serial_hex: String,
    pub new_serial_hex: String,
    pub node_name: String,
    pub node_uid: uuid::Uuid,
    pub issuing_ca_pem: Option<String>,
}

/// Outcome of inspecting local live credentials for recovery decisions (WP 2C.6.6).
///
/// Local files are never treated as authoritative proof of cluster validity — callers must
/// still consult control-plane authentication / bootstrap enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveCredentialStatus {
    /// Live key+cert parse and match; leaf is currently within validity at `now_unix`.
    Ready {
        serial_hex: String,
        not_after_unix: i64,
    },
    /// One or both live credential files are absent.
    Missing,
    /// Files present but unreadable/corrupt (including bad PEM).
    Corrupt { detail: String },
    /// Key and certificate public keys do not match.
    KeyCertMismatch,
    /// Leaf is expired or not yet valid at inspection time.
    ExpiredOrNotYetValid { not_after_unix: i64 },
    /// Identity in the certificate does not match the expected node identity.
    IdentityMismatch,
}

/// Filesystem-backed worker credential manager.
#[derive(Debug, Clone)]
pub struct CredentialManager {
    state_dir: PathBuf,
}

impl CredentialManager {
    #[must_use]
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    /// Inspects live credentials without mutating them.
    ///
    /// Returns [`LiveCredentialStatus::Missing`] when recovery via bootstrap re-enrollment
    /// is required because local material cannot be used. Never generates a new `node_uid`.
    pub fn inspect_live_credentials(
        &self,
        expected_identity: Option<&NodeIdentity>,
        now_unix: i64,
    ) -> LiveCredentialStatus {
        let key_path = self.live_key_path();
        let cert_path = self.live_cert_path();
        if !key_path.exists() || !cert_path.exists() {
            return LiveCredentialStatus::Missing;
        }
        let key = match Self::read_regular_file(&key_path) {
            Ok(v) => v,
            Err(err) => {
                return LiveCredentialStatus::Corrupt {
                    detail: err.message().to_owned(),
                };
            }
        };
        let cert = match Self::read_regular_file(&cert_path) {
            Ok(v) => v,
            Err(err) => {
                return LiveCredentialStatus::Corrupt {
                    detail: err.message().to_owned(),
                };
            }
        };
        if let Err(err) = Self::assert_key_matches_certificate(&key, &cert) {
            let _ = err;
            return LiveCredentialStatus::KeyCertMismatch;
        }
        let leaf = match extract_first_certificate_pem(&cert) {
            Ok(v) => v,
            Err(err) => {
                return LiveCredentialStatus::Corrupt {
                    detail: err.message().to_owned(),
                };
            }
        };
        let verified =
            match verify_issued_node_certificate(&leaf, None, expected_identity, None, now_unix) {
                Ok(v) => v,
                Err(err) => {
                    let msg = err.message().to_ascii_lowercase();
                    if msg.contains("expired") || msg.contains("not yet valid") {
                        // Best-effort not_after from a lenient parse is unavailable; report 0.
                        return LiveCredentialStatus::ExpiredOrNotYetValid { not_after_unix: 0 };
                    }
                    if expected_identity.is_some()
                        && (msg.contains("identity") || msg.contains("node"))
                    {
                        return LiveCredentialStatus::IdentityMismatch;
                    }
                    return LiveCredentialStatus::Corrupt {
                        detail: err.message().to_owned(),
                    };
                }
            };
        if now_unix >= verified.not_after_unix || now_unix < verified.not_before_unix {
            return LiveCredentialStatus::ExpiredOrNotYetValid {
                not_after_unix: verified.not_after_unix,
            };
        }
        LiveCredentialStatus::Ready {
            serial_hex: verified.serial_hex,
            not_after_unix: verified.not_after_unix,
        }
    }

    /// True when bootstrap re-enrollment is required before the worker can present mTLS.
    #[must_use]
    pub fn requires_bootstrap_reenroll(&self, status: &LiveCredentialStatus) -> bool {
        !matches!(status, LiveCredentialStatus::Ready { .. })
    }

    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    #[must_use]
    pub fn live_key_path(&self) -> PathBuf {
        self.state_dir.join(LIVE_KEY)
    }

    #[must_use]
    pub fn live_cert_path(&self) -> PathBuf {
        self.state_dir.join(LIVE_CERT)
    }

    /// Recovers interrupted promotions and cleans orphaned `.next` files per ROTATE-01.
    pub fn recover_on_startup(&self) -> Result<RotationJournal> {
        let journal = self.load_journal()?.unwrap_or_else(RotationJournal::idle);
        match journal.phase {
            RotationPhase::Idle | RotationPhase::Activated => {
                self.cleanup_next_files()?;
                if journal.phase == RotationPhase::Activated {
                    let idle = collapse_activated_journal(&journal);
                    self.write_journal(&idle)?;
                    return Ok(idle);
                }
                Ok(journal)
            }
            RotationPhase::Staged => {
                // Crash before promote: discard staged files; keep live credentials.
                self.cleanup_next_files()?;
                let idle = RotationJournal::idle();
                self.write_journal(&idle)?;
                Ok(idle)
            }
            RotationPhase::Promoting => {
                let recovered = self.recover_promoting(&journal)?;
                if recovered.phase == RotationPhase::Activated {
                    let idle = collapse_activated_journal(&recovered);
                    self.write_journal(&idle)?;
                    return Ok(idle);
                }
                Ok(recovered)
            }
        }
    }

    /// Stages replacement key+cert after full validation. Never touches live credentials.
    pub fn stage_replacement(
        &self,
        private_key_pem: &str,
        certificate_pem: &str,
        meta: &StagedCredentialMeta,
    ) -> Result<()> {
        self.validate_replacement(private_key_pem, certificate_pem, meta)?;
        atomic_write_private_bytes(&self.state_dir.join(NEXT_KEY), private_key_pem.as_bytes())?;
        atomic_write_private_bytes(&self.state_dir.join(NEXT_CERT), certificate_pem.as_bytes())?;
        let journal = RotationJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            phase: RotationPhase::Staged,
            rotation_generation: meta.rotation_generation,
            old_serial_hex: Some(meta.old_serial_hex.clone()),
            new_serial_hex: Some(meta.new_serial_hex.clone()),
            updated_at_unix: auth_now_unix(),
        };
        self.write_journal(&journal)?;
        Ok(())
    }

    /// Atomically promotes staged credentials using `.prev` backups for crash recovery.
    pub fn activate_staged(&self) -> Result<RotationJournal> {
        let journal = self
            .load_journal()?
            .ok_or_else(|| RustoraError::failed_precondition("no rotation journal to activate"))?;
        if journal.phase != RotationPhase::Staged && journal.phase != RotationPhase::Promoting {
            return Err(RustoraError::failed_precondition(
                "rotation journal is not in a promotable phase",
            ));
        }

        let next_key = Self::read_regular_file(&self.state_dir.join(NEXT_KEY))?;
        let next_cert = Self::read_regular_file(&self.state_dir.join(NEXT_CERT))?;
        let meta = StagedCredentialMeta {
            rotation_generation: journal.rotation_generation,
            old_serial_hex: journal.old_serial_hex.clone().unwrap_or_default(),
            new_serial_hex: journal.new_serial_hex.clone().ok_or_else(|| {
                RustoraError::failed_precondition("missing new serial in journal")
            })?,
            node_name: String::new(),
            node_uid: uuid::Uuid::nil(),
            issuing_ca_pem: None,
        };
        // Re-validate key/cert pair without node identity when recovering Promoting.
        Self::assert_key_matches_certificate(&next_key, &next_cert)?;

        let mut promoting = journal.clone();
        promoting.phase = RotationPhase::Promoting;
        promoting.updated_at_unix = auth_now_unix();
        self.write_journal(&promoting)?;

        // Backup live credentials when present.
        if self.state_dir.join(LIVE_KEY).exists() {
            let live_key = Self::read_regular_file(&self.state_dir.join(LIVE_KEY))?;
            atomic_write_private_bytes(&self.state_dir.join(PREV_KEY), live_key.as_bytes())?;
        }
        if self.state_dir.join(LIVE_CERT).exists() {
            let live_cert = Self::read_regular_file(&self.state_dir.join(LIVE_CERT))?;
            atomic_write_private_bytes(&self.state_dir.join(PREV_CERT), live_cert.as_bytes())?;
        }

        atomic_write_private_bytes(&self.state_dir.join(LIVE_KEY), next_key.as_bytes())?;
        atomic_write_private_bytes(&self.state_dir.join(LIVE_CERT), next_cert.as_bytes())?;

        // Verify promoted pair.
        let live_key = Self::read_regular_file(&self.state_dir.join(LIVE_KEY))?;
        let live_cert = Self::read_regular_file(&self.state_dir.join(LIVE_CERT))?;
        if let Err(err) = Self::assert_key_matches_certificate(&live_key, &live_cert) {
            self.restore_prev_backup()?;
            return Err(err);
        }
        let _ = meta;

        self.cleanup_next_files()?;
        let mut activated = promoting;
        activated.phase = RotationPhase::Activated;
        activated.updated_at_unix = auth_now_unix();
        self.write_journal(&activated)?;
        Ok(activated)
    }

    /// Validates replacement certificate profile, identity binding, and private-key match.
    ///
    /// `certificate_pem` may be a single leaf or a leaf-first chain (renew/delivery response).
    pub fn validate_replacement(
        &self,
        private_key_pem: &str,
        certificate_pem: &str,
        meta: &StagedCredentialMeta,
    ) -> Result<()> {
        if private_key_pem.contains("BEGIN CERTIFICATE") || certificate_pem.contains("PRIVATE KEY")
        {
            return Err(RustoraError::invalid_argument(
                "credential PEM fields appear swapped or contain unexpected material",
            ));
        }
        let leaf_pem = extract_first_certificate_pem(certificate_pem)?;
        let identity = NodeIdentity::new(&meta.node_name, meta.node_uid)?;
        let issuing = meta.issuing_ca_pem.as_deref();
        let verified = verify_issued_node_certificate(
            &leaf_pem,
            issuing,
            Some(&identity),
            None,
            auth_now_unix(),
        )?;
        if verified.serial_hex != meta.new_serial_hex {
            return Err(RustoraError::failed_precondition(
                "replacement certificate serial does not match delivery metadata",
            ));
        }
        Self::assert_key_matches_certificate(private_key_pem, &leaf_pem)?;
        let key_spki = spki_sha256_hex_from_key_pem(private_key_pem)?;
        if key_spki != verified.public_key_sha256_hex {
            return Err(RustoraError::failed_precondition(
                "replacement private key does not match certificate public key",
            ));
        }
        Ok(())
    }

    fn recover_promoting(&self, journal: &RotationJournal) -> Result<RotationJournal> {
        let live_key_path = self.state_dir.join(LIVE_KEY);
        let live_cert_path = self.state_dir.join(LIVE_CERT);
        if live_key_path.exists() && live_cert_path.exists() {
            let key = Self::read_regular_file(&live_key_path)?;
            let cert = Self::read_regular_file(&live_cert_path)?;
            if Self::assert_key_matches_certificate(&key, &cert).is_ok() {
                self.cleanup_next_files()?;
                let mut activated = journal.clone();
                activated.phase = RotationPhase::Activated;
                activated.updated_at_unix = auth_now_unix();
                self.write_journal(&activated)?;
                return Ok(activated);
            }
        }
        self.restore_prev_backup()?;
        self.cleanup_next_files()?;
        let idle = RotationJournal::idle();
        self.write_journal(&idle)?;
        Ok(idle)
    }

    fn restore_prev_backup(&self) -> Result<()> {
        let prev_key = self.state_dir.join(PREV_KEY);
        let prev_cert = self.state_dir.join(PREV_CERT);
        if prev_key.exists() {
            let bytes = Self::read_regular_file(&prev_key)?;
            atomic_write_private_bytes(&self.state_dir.join(LIVE_KEY), bytes.as_bytes())?;
        }
        if prev_cert.exists() {
            let bytes = Self::read_regular_file(&prev_cert)?;
            atomic_write_private_bytes(&self.state_dir.join(LIVE_CERT), bytes.as_bytes())?;
        }
        Ok(())
    }

    fn cleanup_next_files(&self) -> Result<()> {
        for name in [NEXT_KEY, NEXT_CERT] {
            let path = self.state_dir.join(name);
            if path.exists() {
                reject_symlink(&path)?;
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }

    fn write_journal(&self, journal: &RotationJournal) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(journal).map_err(|err| {
            RustoraError::internal(format!("failed to serialize rotation journal: {err}"))
        })?;
        atomic_write_private_bytes(&self.state_dir.join(JOURNAL), &bytes)
    }

    fn load_journal(&self) -> Result<Option<RotationJournal>> {
        let path = self.state_dir.join(JOURNAL);
        if !path.exists() {
            return Ok(None);
        }
        let raw = Self::read_regular_file(&path)?;
        let journal: RotationJournal = serde_json::from_str(&raw).map_err(|err| {
            RustoraError::failed_precondition(format!("corrupt rotation journal: {err}"))
        })?;
        if journal.schema_version != JOURNAL_SCHEMA_VERSION {
            return Err(RustoraError::failed_precondition(format!(
                "unsupported rotation journal schema {}",
                journal.schema_version
            )));
        }
        Ok(Some(journal))
    }

    fn read_regular_file(path: &Path) -> Result<String> {
        reject_symlink(path)?;
        let meta = fs::metadata(path).map_err(|err| {
            RustoraError::internal(format!("failed to stat '{}': {err}", path.display()))
        })?;
        if !meta.is_file() {
            return Err(RustoraError::failed_precondition(format!(
                "'{}' must be a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_CREDENTIAL_FILE_BYTES {
            return Err(RustoraError::failed_precondition(format!(
                "'{}' exceeds maximum credential size",
                path.display()
            )));
        }
        fs::read_to_string(path).map_err(|err| {
            RustoraError::internal(format!("failed to read '{}': {err}", path.display()))
        })
    }

    fn assert_key_matches_certificate(key_pem: &str, cert_pem: &str) -> Result<()> {
        let leaf_pem = extract_first_certificate_pem(cert_pem)?;
        let key_spki = spki_sha256_hex_from_key_pem(key_pem)?;
        let verified = verify_issued_node_certificate(
            &leaf_pem,
            None,
            None,
            Some(&key_spki),
            auth_now_unix(),
        )?;
        if verified.public_key_sha256_hex != key_spki {
            return Err(RustoraError::failed_precondition(
                "certificate public key does not match private key",
            ));
        }
        Ok(())
    }
}

fn collapse_activated_journal(journal: &RotationJournal) -> RotationJournal {
    let mut idle = RotationJournal::idle();
    idle.rotation_generation = journal.rotation_generation;
    idle.new_serial_hex.clone_from(&journal.new_serial_hex);
    idle.old_serial_hex.clone_from(&journal.old_serial_hex);
    idle
}

/// Extracts the first `CERTIFICATE` PEM block from a leaf or leaf-first chain.
fn extract_first_certificate_pem(pem: &str) -> Result<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN).ok_or_else(|| {
        RustoraError::invalid_argument("certificate PEM missing BEGIN CERTIFICATE block")
    })?;
    let after_begin = start + BEGIN.len();
    let end_rel = pem[after_begin..].find(END).ok_or_else(|| {
        RustoraError::invalid_argument("certificate PEM missing END CERTIFICATE block")
    })?;
    let end = after_begin + end_rel + END.len();
    Ok(pem[start..end].trim().to_owned())
}

fn reject_symlink(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        RustoraError::internal(format!("failed to inspect '{}': {err}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(RustoraError::failed_precondition(format!(
            "refusing symlink credential path '{}'",
            path.display()
        )));
    }
    Ok(())
}

fn spki_sha256_hex_from_key_pem(key_pem: &str) -> Result<String> {
    let key = KeyPair::from_pem(key_pem).map_err(|err| {
        RustoraError::invalid_argument(format!("invalid worker private key PEM: {err}"))
    })?;
    // Must hash full SubjectPublicKeyInfo DER (matches `x509.public_key().raw` / CSR SPKI).
    Ok(encode_hex_lower(
        digest(&SHA256, &key.subject_public_key_info()).as_ref(),
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use rustora_security::{
        CaPolicy, LocalClusterCa, NodeCertIssueRequest, NodeCertificateAuthority,
        generate_node_keypair_and_csr,
    };
    use tempfile::tempdir;
    use uuid::Uuid;

    async fn issue_fixture(
        node_name: &str,
    ) -> Result<(String, String, String, StagedCredentialMeta, String)> {
        let (ca, _root) = LocalClusterCa::generate_ephemeral_two_tier(CaPolicy::default())?;
        let uid = Uuid::new_v4();
        let (key, csr) = generate_node_keypair_and_csr(node_name)?;
        let issued = ca
            .issue_node_certificate(&NodeCertIssueRequest {
                node_name: node_name.to_owned(),
                node_uid: uid,
                csr_pem: csr,
                requested_ttl_secs: Some(3600),
            })
            .await?;
        let meta = StagedCredentialMeta {
            rotation_generation: 1,
            old_serial_hex: "aa".repeat(16),
            new_serial_hex: issued.serial_hex.clone(),
            node_name: node_name.to_owned(),
            node_uid: uid,
            issuing_ca_pem: Some(ca.issuing_ca_cert_pem().to_owned()),
        };
        Ok((
            key.expose_secret().clone(),
            issued.leaf_cert_pem,
            issued.serial_hex,
            meta,
            ca.issuing_ca_cert_pem().to_owned(),
        ))
    }

    #[tokio::test]
    async fn stages_validates_and_activates_with_key_cert_match() -> Result<()> {
        let dir = tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let mgr = CredentialManager::new(dir.path());
        let (key, cert, _serial, meta, _) = issue_fixture("rot-worker").await?;

        // Seed live credentials with a distinct generation-0 pair.
        let (old_key, old_cert, _, _, _) = issue_fixture("rot-worker").await?;
        atomic_write_private_bytes(&mgr.live_key_path(), old_key.as_bytes())?;
        atomic_write_private_bytes(&mgr.live_cert_path(), old_cert.as_bytes())?;

        mgr.stage_replacement(&key, &cert, &meta)?;
        assert!(dir.path().join(NEXT_KEY).exists());
        let activated = mgr.activate_staged()?;
        assert_eq!(activated.phase, RotationPhase::Activated);
        assert_eq!(
            activated.new_serial_hex.as_deref(),
            Some(meta.new_serial_hex.as_str())
        );
        assert!(!dir.path().join(NEXT_KEY).exists());

        let live_key = fs::read_to_string(mgr.live_key_path()).unwrap();
        assert!(live_key.contains("PRIVATE KEY"));
        Ok(())
    }

    #[tokio::test]
    async fn recover_on_startup_discards_staged_next_files() -> Result<()> {
        let dir = tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let mgr = CredentialManager::new(dir.path());
        let (key, cert, _, meta, _) = issue_fixture("rot-recover").await?;
        atomic_write_private_bytes(&mgr.live_key_path(), key.as_bytes())?;
        atomic_write_private_bytes(&mgr.live_cert_path(), cert.as_bytes())?;
        mgr.stage_replacement(&key, &cert, &meta)?;
        let recovered = mgr.recover_on_startup()?;
        assert_eq!(recovered.phase, RotationPhase::Idle);
        assert!(!dir.path().join(NEXT_KEY).exists());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_key_certificate_mismatch() -> Result<()> {
        let dir = tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let mgr = CredentialManager::new(dir.path());
        let (key1, _cert1, _, mut meta, _) = issue_fixture("rot-mismatch").await?;
        let (_key2, cert2, serial2, _, _) = issue_fixture("rot-mismatch").await?;
        meta.new_serial_hex = serial2;
        assert!(mgr.stage_replacement(&key1, &cert2, &meta).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn recover_promoting_with_valid_live_completes_activation() -> Result<()> {
        let dir = tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let mgr = CredentialManager::new(dir.path());
        let (key, cert, serial, meta, _) = issue_fixture("rot-promote").await?;
        atomic_write_private_bytes(&mgr.live_key_path(), key.as_bytes())?;
        atomic_write_private_bytes(&mgr.live_cert_path(), cert.as_bytes())?;
        mgr.write_journal(&RotationJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            phase: RotationPhase::Promoting,
            rotation_generation: meta.rotation_generation,
            old_serial_hex: Some(meta.old_serial_hex.clone()),
            new_serial_hex: Some(serial),
            updated_at_unix: auth_now_unix(),
        })?;
        let recovered = mgr.recover_on_startup()?;
        assert_eq!(recovered.phase, RotationPhase::Idle);
        assert_eq!(
            recovered.rotation_generation, meta.rotation_generation,
            "activated journal should retain generation when collapsed to idle"
        );
        assert!(mgr.live_key_path().exists());
        Ok(())
    }

    #[tokio::test]
    async fn recover_promoting_restores_prev_when_live_mismatch() -> Result<()> {
        let dir = tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let mgr = CredentialManager::new(dir.path());
        let (old_key, old_cert, _, _, _) = issue_fixture("rot-prev").await?;
        let (new_key, new_cert, new_serial, meta, _) = issue_fixture("rot-prev").await?;
        atomic_write_private_bytes(&mgr.state_dir.join(PREV_KEY), old_key.as_bytes())?;
        atomic_write_private_bytes(&mgr.state_dir.join(PREV_CERT), old_cert.as_bytes())?;
        // Simulate torn promote: live key/cert from different generations.
        atomic_write_private_bytes(&mgr.live_key_path(), new_key.as_bytes())?;
        atomic_write_private_bytes(&mgr.live_cert_path(), old_cert.as_bytes())?;
        atomic_write_private_bytes(&mgr.state_dir.join(NEXT_KEY), new_key.as_bytes())?;
        atomic_write_private_bytes(&mgr.state_dir.join(NEXT_CERT), new_cert.as_bytes())?;
        mgr.write_journal(&RotationJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            phase: RotationPhase::Promoting,
            rotation_generation: meta.rotation_generation,
            old_serial_hex: Some(meta.old_serial_hex),
            new_serial_hex: Some(new_serial),
            updated_at_unix: auth_now_unix(),
        })?;
        let recovered = mgr.recover_on_startup()?;
        assert_eq!(recovered.phase, RotationPhase::Idle);
        let restored = fs::read_to_string(mgr.live_key_path()).unwrap();
        assert_eq!(restored, old_key);
        assert!(!dir.path().join(NEXT_KEY).exists());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_corrupt_rotation_journal() -> Result<()> {
        let dir = tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let mgr = CredentialManager::new(dir.path());
        atomic_write_private_bytes(&dir.path().join(JOURNAL), b"{not-valid-json")?;
        let err = mgr.recover_on_startup().expect_err("corrupt journal");
        assert!(err.to_string().contains("corrupt rotation journal"));
        Ok(())
    }

    #[tokio::test]
    async fn inspect_live_credentials_reports_missing_corrupt_mismatch_and_ready() -> Result<()> {
        let dir = tempdir().map_err(|e| RustoraError::internal(e.to_string()))?;
        let mgr = CredentialManager::new(dir.path());
        let now = auth_now_unix();
        assert_eq!(
            mgr.inspect_live_credentials(None, now),
            LiveCredentialStatus::Missing
        );
        assert!(mgr.requires_bootstrap_reenroll(&LiveCredentialStatus::Missing));

        atomic_write_private_bytes(&mgr.live_key_path(), b"not-a-key")?;
        atomic_write_private_bytes(&mgr.live_cert_path(), b"not-a-cert")?;
        assert!(matches!(
            mgr.inspect_live_credentials(None, now),
            LiveCredentialStatus::Corrupt { .. } | LiveCredentialStatus::KeyCertMismatch
        ));

        let (key1, cert1, serial, meta, _) = issue_fixture("insp-ready").await?;
        atomic_write_private_bytes(&mgr.live_key_path(), key1.as_bytes())?;
        atomic_write_private_bytes(&mgr.live_cert_path(), cert1.as_bytes())?;
        let identity = NodeIdentity::new(&meta.node_name, meta.node_uid)?;
        match mgr.inspect_live_credentials(Some(&identity), now) {
            LiveCredentialStatus::Ready {
                serial_hex,
                not_after_unix,
            } => {
                assert_eq!(serial_hex, serial);
                assert!(not_after_unix > now);
            }
            other => panic!("expected Ready, got {other:?}"),
        }

        let (_key2, cert2, _, _, _) = issue_fixture("insp-ready").await?;
        atomic_write_private_bytes(&mgr.live_cert_path(), cert2.as_bytes())?;
        assert_eq!(
            mgr.inspect_live_credentials(Some(&identity), now),
            LiveCredentialStatus::KeyCertMismatch
        );

        // Restore matching pair, then probe exclusive notAfter boundary.
        atomic_write_private_bytes(&mgr.live_cert_path(), cert1.as_bytes())?;
        let leaf = extract_first_certificate_pem(&cert1)?;
        let verified = verify_issued_node_certificate(&leaf, None, Some(&identity), None, now)?;
        assert!(matches!(
            mgr.inspect_live_credentials(Some(&identity), verified.not_after_unix),
            LiveCredentialStatus::ExpiredOrNotYetValid { .. }
        ));
        Ok(())
    }
}
