//! Atomic local worker checkpoint store for crash-restart recovery (`ADR-022`).
//!
//! Stores node identity metadata and last observed workload execution records so a
//! restarted worker agent never loses its persistent `node_uid` or enrollment tracking.
//! The worker NEVER treats this checkpoint as an authoritative substitute for control-plane
//! desired state (`02-SYSTEM-ARCHITECTURE.md` §2.3).
//!
//! # Platform Security Semantics
//! - **Unix / Linux (Production Worker Target):** The state directory is created with mode
//!   `0700` via `DirBuilderExt::mode` (and tightened if pre-existing), private files are
//!   created with mode `0600`, symlinks are rejected via `symlink_metadata`, and atomic
//!   writes execute `write_all` -> `File::sync_all` -> `rename` -> parent-directory `sync_all`.
//! - **Windows (Development / Test Build Target Only — see `P2-LIM-08`):** Standard POSIX
//!   permission bits (`0700`/`0600`) and parent-directory `fsync` do not apply on NTFS;
//!   files inherit the parent directory's Windows DACL. Production worker deployments are
//!   Linux-only (`02-SYSTEM-ARCHITECTURE.md` §10).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use jiff::Timestamp;
use rustora_core::{
    NodeWorkloadStatus, ResourceVersion, Result, RustoraError, validate_dns_subdomain,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const CHECKPOINT_FILENAME: &str = "agent-checkpoint.json";
const CHECKPOINT_TMP_PREFIX: &str = ".agent-checkpoint.json.";
const CHECKPOINT_TMP_SUFFIX: &str = ".tmp";
const CHECKPOINT_SCHEMA_VERSION: u32 = 1;
/// Hard ceiling on checkpoint file size read into memory (4 MiB) to prevent local memory exhaustion.
const MAX_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;

/// Persistent local checkpoint written atomically to disk on state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCheckpoint {
    pub schema_version: u32,
    pub node_uid: Uuid,
    pub node_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_serial_hex: Option<String>,
    pub last_synced_resource_version: ResourceVersion,
    #[serde(default)]
    pub observed_workloads: BTreeMap<String, NodeWorkloadStatus>,
    pub updated_at: Timestamp,
}

impl AgentCheckpoint {
    pub fn new(node_name: impl Into<String>) -> Self {
        Self {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            node_uid: Uuid::new_v4(),
            node_name: node_name.into(),
            enrollment_id: None,
            cert_serial_hex: None,
            last_synced_resource_version: ResourceVersion::UNSET,
            observed_workloads: BTreeMap::new(),
            updated_at: Timestamp::now(),
        }
    }
}

/// Thread-safe, atomic filesystem-backed checkpoint manager.
#[derive(Debug)]
pub struct LocalStateStore {
    state_dir: PathBuf,
    checkpoint_path: PathBuf,
    current: Mutex<AgentCheckpoint>,
}

impl LocalStateStore {
    /// Read-only verification helper for CLI `--preflight`.
    ///
    /// If `state_dir` does not yet exist or contains no checkpoint, returns `Ok(None)` without
    /// modifying disk. If a checkpoint exists, validates symlink safety, size ceiling, JSON
    /// integrity, schema version, non-nil `node_uid`, and `node_name` ownership.
    pub fn verify_existing(
        state_dir: impl AsRef<Path>,
        node_name: &str,
    ) -> Result<Option<AgentCheckpoint>> {
        validate_dns_subdomain(node_name, "agent.node_name")?;
        let dir = state_dir.as_ref();
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(RustoraError::failed_precondition(format!(
                        "worker state path '{}' must be a regular directory (symlinks rejected)",
                        dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(RustoraError::internal(format!(
                    "failed to inspect worker state directory '{}': {err}",
                    dir.display()
                )));
            }
        }

        let checkpoint_path = dir.join(CHECKPOINT_FILENAME);
        match fs::symlink_metadata(&checkpoint_path) {
            Ok(_) => read_and_validate_checkpoint(&checkpoint_path, node_name, false).map(Some),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(RustoraError::internal(format!(
                "failed to inspect worker checkpoint '{}': {err}",
                checkpoint_path.display()
            ))),
        }
    }

    /// Initializes the state directory (`0700` on Unix), removes orphaned temporary files left
    /// by prior interrupted writes, and loads an existing checkpoint (tightening to `0600` on
    /// Unix) or creates and atomically persists a fresh one with a newly generated `node_uid`.
    pub fn open_or_init(state_dir: impl AsRef<Path>, node_name: &str) -> Result<Self> {
        validate_dns_subdomain(node_name, "agent.node_name")?;
        let dir = state_dir.as_ref().to_path_buf();
        ensure_private_dir(&dir)?;
        cleanup_stale_checkpoint_temps(&dir);

        let checkpoint_path = dir.join(CHECKPOINT_FILENAME);
        let checkpoint = match fs::symlink_metadata(&checkpoint_path) {
            Ok(_) => read_and_validate_checkpoint(&checkpoint_path, node_name, true)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let fresh = AgentCheckpoint::new(node_name);
                atomic_write_private_json(&checkpoint_path, &fresh)?;
                fresh
            }
            Err(err) => {
                return Err(RustoraError::internal(format!(
                    "failed to inspect worker checkpoint '{}': {err}",
                    checkpoint_path.display()
                )));
            }
        };

        Ok(Self {
            state_dir: dir,
            checkpoint_path,
            current: Mutex::new(checkpoint),
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn snapshot(&self) -> Result<AgentCheckpoint> {
        let guard = self
            .current
            .lock()
            .map_err(|_| RustoraError::internal("local state store lock poisoned"))?;
        Ok(guard.clone())
    }

    /// Atomically mutates and persists the checkpoint to disk (temp file + fsync + rename +
    /// Unix parent-dir fsync). On persistence error, in-memory state remains unchanged.
    pub fn update<F>(&self, mutate: F) -> Result<AgentCheckpoint>
    where
        F: FnOnce(&mut AgentCheckpoint),
    {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| RustoraError::internal("local state store lock poisoned"))?;
        let mut next = guard.clone();
        mutate(&mut next);
        if next.node_uid.is_nil() {
            return Err(RustoraError::invalid_argument(
                "checkpoint mutation attempted to clear node_uid to nil",
            ));
        }
        next.updated_at = Timestamp::now();
        atomic_write_private_json(&self.checkpoint_path, &next)?;
        *guard = next.clone();
        Ok(next)
    }
}

fn read_and_validate_checkpoint(
    checkpoint_path: &Path,
    expected_node_name: &str,
    enforce_permissions: bool,
) -> Result<AgentCheckpoint> {
    let meta = fs::symlink_metadata(checkpoint_path).map_err(|err| {
        RustoraError::internal(format!(
            "failed to inspect worker checkpoint '{}': {err}",
            checkpoint_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RustoraError::failed_precondition(format!(
            "worker checkpoint '{}' must be a regular file (symlinks rejected)",
            checkpoint_path.display()
        )));
    }
    if meta.len() > MAX_CHECKPOINT_BYTES {
        return Err(RustoraError::failed_precondition(format!(
            "worker checkpoint '{}' exceeds maximum size of {MAX_CHECKPOINT_BYTES} bytes",
            checkpoint_path.display()
        )));
    }

    #[cfg(unix)]
    if enforce_permissions {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(checkpoint_path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            RustoraError::internal(format!(
                "failed to enforce 0600 permissions on '{}': {err}",
                checkpoint_path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = enforce_permissions;

    let raw = fs::read_to_string(checkpoint_path).map_err(|err| {
        RustoraError::internal(format!(
            "failed to read worker checkpoint '{}': {err}",
            checkpoint_path.display()
        ))
    })?;
    let parsed: AgentCheckpoint = serde_json::from_str(&raw).map_err(|err| {
        RustoraError::failed_precondition(format!(
            "corrupted worker checkpoint '{}': {err}",
            checkpoint_path.display()
        ))
    })?;
    if parsed.schema_version != CHECKPOINT_SCHEMA_VERSION {
        return Err(RustoraError::failed_precondition(format!(
            "unsupported worker checkpoint schema version {}",
            parsed.schema_version
        )));
    }
    if parsed.node_uid.is_nil() {
        return Err(RustoraError::failed_precondition(
            "corrupted worker checkpoint: node_uid must not be nil",
        ));
    }
    if parsed.node_name != expected_node_name {
        return Err(RustoraError::failed_precondition(format!(
            "state directory belongs to node '{}', refusing to start as '{expected_node_name}'",
            parsed.node_name
        )));
    }
    Ok(parsed)
}

/// Best-effort cleanup of orphaned `.agent-checkpoint.json.<id>.tmp` files left behind if the
/// process was terminated (`SIGKILL`/power loss) mid-write prior to `fs::rename`.
fn cleanup_stale_checkpoint_temps(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(CHECKPOINT_TMP_PREFIX) || !name.ends_with(CHECKPOINT_TMP_SUFFIX) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            if let Err(err) = fs::remove_file(&path) {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to remove stale temporary checkpoint file"
                );
            } else {
                tracing::info!(
                    path = %path.display(),
                    "removed stale temporary checkpoint file left by prior interrupted write"
                );
            }
        }
    }
}

/// Writes a private file atomically (`0600` on Unix) via sibling temporary file, file `fsync`,
/// atomic `rename`, and Unix parent-directory `fsync`.
pub fn atomic_write_private_bytes(target_path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target_path.parent().ok_or_else(|| {
        RustoraError::invalid_argument(format!(
            "target path '{}' has no parent directory",
            target_path.display()
        ))
    })?;
    ensure_private_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(target_path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(RustoraError::failed_precondition(format!(
            "refusing to overwrite symlink or directory at '{}'",
            target_path.display()
        )));
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));

    let mut file = create_private_file(&tmp_path)?;
    file.write_all(bytes).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        RustoraError::internal(format!(
            "failed to write temporary file '{}': {err}",
            tmp_path.display()
        ))
    })?;
    file.sync_all().map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        RustoraError::internal(format!(
            "failed to fsync temporary file '{}': {err}",
            tmp_path.display()
        ))
    })?;
    drop(file);

    fs::rename(&tmp_path, target_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        RustoraError::internal(format!(
            "failed to atomically replace '{}': {err}",
            target_path.display()
        ))
    })?;

    sync_parent_dir(parent)?;
    Ok(())
}

fn atomic_write_private_json<T: Serialize>(target_path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| {
        RustoraError::internal(format!("failed to serialize local checkpoint JSON: {err}"))
    })?;
    atomic_write_private_bytes(target_path, &bytes)
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RustoraError::failed_precondition(format!(
                    "worker state path '{}' must be a regular directory (symlinks rejected)",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|create_err| {
                        RustoraError::internal(format!(
                            "failed to create private worker state directory '{}': {create_err}",
                            dir.display()
                        ))
                    })?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir).map_err(|create_err| {
                    RustoraError::internal(format!(
                        "failed to create worker state directory '{}': {create_err}",
                        dir.display()
                    ))
                })?;
            }
        }
        Err(err) => {
            return Err(RustoraError::internal(format!(
                "failed to inspect worker state directory '{}': {err}",
                dir.display()
            )));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            RustoraError::internal(format!(
                "failed to set 0700 permissions on '{}': {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| {
                RustoraError::internal(format!(
                    "failed to create private temporary file '{}': {err}",
                    path.display()
                ))
            })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                let _ = fs::remove_file(path);
                RustoraError::internal(format!(
                    "failed to enforce 0600 permissions on '{}': {err}",
                    path.display()
                ))
            })?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| {
                RustoraError::internal(format!(
                    "failed to create temporary file '{}': {err}",
                    path.display()
                ))
            })
    }
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn sync_parent_dir(parent: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir_handle = fs::File::open(parent).map_err(|err| {
            RustoraError::internal(format!(
                "failed to open parent directory '{}' for fsync: {err}",
                parent.display()
            ))
        })?;
        dir_handle.sync_all().map_err(|err| {
            RustoraError::internal(format!(
                "failed to fsync parent directory '{}': {err}",
                parent.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rustora_core::ErrorCode;

    use super::*;

    #[test]
    fn persists_node_uid_across_restarts_and_blocks_node_name_mismatch() -> Result<()> {
        let dir = tempfile::tempdir()
            .map_err(|e| RustoraError::internal(format!("tempdir failed: {e}")))?;

        let store1 = LocalStateStore::open_or_init(dir.path(), "worker-01")?;
        let snap1 = store1.snapshot()?;
        store1.update(|cp| {
            cp.enrollment_id = Some("enroll-123".to_owned());
            cp.last_synced_resource_version = ResourceVersion(42);
        })?;
        drop(store1);

        // Reopen as same node -> preserves node_uid and checkpoint state.
        let store2 = LocalStateStore::open_or_init(dir.path(), "worker-01")?;
        let snap2 = store2.snapshot()?;
        assert_eq!(snap2.node_uid, snap1.node_uid);
        assert_eq!(snap2.enrollment_id.as_deref(), Some("enroll-123"));
        assert_eq!(snap2.last_synced_resource_version, ResourceVersion(42));

        // Reopening same state dir with a different node_name MUST fail closed.
        let mismatch = LocalStateStore::open_or_init(dir.path(), "worker-02");
        assert!(mismatch.is_err());
        Ok(())
    }

    #[test]
    fn detects_corrupted_truncated_nil_uid_and_unsupported_schema_checkpoints() -> Result<()> {
        let dir = tempfile::tempdir()
            .map_err(|e| RustoraError::internal(format!("tempdir failed: {e}")))?;
        let cp_path = dir.path().join(CHECKPOINT_FILENAME);

        // 1. Truncated partial JSON -> fail closed with FailedPrecondition, do not overwrite.
        fs::write(&cp_path, b"{\"schemaVersion\":1,\"nodeUid\":")
            .map_err(|e| RustoraError::internal(format!("write failed: {e}")))?;
        let err = LocalStateStore::open_or_init(dir.path(), "worker-01")
            .err()
            .ok_or_else(|| RustoraError::internal("expected corruption error"))?;
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        // Original corrupted bytes preserved for operator forensics (not silently regenerated).
        let still_corrupted = fs::read_to_string(&cp_path)
            .map_err(|e| RustoraError::internal(format!("read failed: {e}")))?;
        assert!(still_corrupted.starts_with("{\"schemaVersion\":1"));

        // 2. Unsupported schema version -> fail closed.
        let mut bad_schema = AgentCheckpoint::new("worker-01");
        bad_schema.schema_version = 999;
        fs::write(
            &cp_path,
            serde_json::to_vec(&bad_schema)
                .map_err(|e| RustoraError::internal(format!("ser failed: {e}")))?,
        )
        .map_err(|e| RustoraError::internal(format!("write failed: {e}")))?;
        assert!(LocalStateStore::open_or_init(dir.path(), "worker-01").is_err());

        // 3. Nil node_uid -> fail closed.
        let mut nil_uid = AgentCheckpoint::new("worker-01");
        nil_uid.node_uid = Uuid::nil();
        fs::write(
            &cp_path,
            serde_json::to_vec(&nil_uid)
                .map_err(|e| RustoraError::internal(format!("ser failed: {e}")))?,
        )
        .map_err(|e| RustoraError::internal(format!("write failed: {e}")))?;
        assert!(LocalStateStore::open_or_init(dir.path(), "worker-01").is_err());

        // 4. Oversized checkpoint (> 4 MiB) -> fail closed without reading unbounded data.
        let oversized = vec![b' '; usize::try_from(MAX_CHECKPOINT_BYTES + 1).unwrap_or(usize::MAX)];
        fs::write(&cp_path, &oversized)
            .map_err(|e| RustoraError::internal(format!("write failed: {e}")))?;
        let oversized_err = LocalStateStore::open_or_init(dir.path(), "worker-01")
            .err()
            .ok_or_else(|| RustoraError::internal("expected oversized error"))?;
        assert_eq!(oversized_err.code(), ErrorCode::FailedPrecondition);
        Ok(())
    }

    #[test]
    fn cleans_up_orphaned_partial_tmp_files_while_preserving_committed_checkpoint() -> Result<()> {
        let dir = tempfile::tempdir()
            .map_err(|e| RustoraError::internal(format!("tempdir failed: {e}")))?;

        let store1 = LocalStateStore::open_or_init(dir.path(), "worker-01")?;
        let original_uid = store1.snapshot()?.node_uid;
        drop(store1);

        // Simulate a SIGKILL mid-write leaving a truncated sibling .tmp file on disk.
        let orphan_tmp = dir
            .path()
            .join(".agent-checkpoint.json.deadbeefdeadbeef.tmp");
        fs::write(&orphan_tmp, b"{\"partial\":true")
            .map_err(|e| RustoraError::internal(format!("write tmp failed: {e}")))?;
        assert!(orphan_tmp.exists());

        // Reopening must recover committed checkpoint untouched AND remove the orphaned .tmp file.
        let store2 = LocalStateStore::open_or_init(dir.path(), "worker-01")?;
        assert_eq!(store2.snapshot()?.node_uid, original_uid);
        assert!(!orphan_tmp.exists());
        Ok(())
    }

    #[test]
    fn verify_existing_is_read_only_and_detects_corruption() -> Result<()> {
        let dir = tempfile::tempdir()
            .map_err(|e| RustoraError::internal(format!("tempdir failed: {e}")))?;
        let fresh_subdir = dir.path().join("does-not-exist-yet");

        // Must return Ok(None) and NOT create the directory on disk.
        assert!(LocalStateStore::verify_existing(&fresh_subdir, "worker-01")?.is_none());
        assert!(!fresh_subdir.exists());

        // After init, verify_existing returns Some(checkpoint).
        let store = LocalStateStore::open_or_init(&fresh_subdir, "worker-01")?;
        let expected_uid = store.snapshot()?.node_uid;
        drop(store);

        let verified = LocalStateStore::verify_existing(&fresh_subdir, "worker-01")?
            .ok_or_else(|| RustoraError::internal("expected existing checkpoint"))?;
        assert_eq!(verified.node_uid, expected_uid);

        // Wrong node_name fails closed.
        assert!(LocalStateStore::verify_existing(&fresh_subdir, "worker-02").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn enforces_unix_0700_dir_0600_file_and_tightens_broad_permissions() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()
            .map_err(|e| RustoraError::internal(format!("tempdir failed: {e}")))?;
        let state_dir = dir.path().join("state");
        let store = LocalStateStore::open_or_init(&state_dir, "worker-01")?;
        drop(store);

        let cp_path = state_dir.join(CHECKPOINT_FILENAME);
        let dir_mode = fs::metadata(&state_dir)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        let file_mode = fs::metadata(&cp_path)
            .map_err(|e| RustoraError::internal(e.to_string()))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);

        // Widen permissions externally, then reopen -> must tighten back to 0700 / 0600.
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755))
            .map_err(|e| RustoraError::internal(e.to_string()))?;
        fs::set_permissions(&cp_path, fs::Permissions::from_mode(0o644))
            .map_err(|e| RustoraError::internal(e.to_string()))?;

        let _reopened = LocalStateStore::open_or_init(&state_dir, "worker-01")?;
        assert_eq!(
            fs::metadata(&state_dir)
                .map_err(|e| RustoraError::internal(e.to_string()))?
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&cp_path)
                .map_err(|e| RustoraError::internal(e.to_string()))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_state_dir_and_checkpoint_file() -> Result<()> {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir()
            .map_err(|e| RustoraError::internal(format!("tempdir failed: {e}")))?;
        let state_dir = dir.path().join("state");
        let _store = LocalStateStore::open_or_init(&state_dir, "worker-01")?;

        // 1. Symlinked state dir must be rejected.
        let link_dir = dir.path().join("state-link");
        symlink(&state_dir, &link_dir).map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(LocalStateStore::open_or_init(&link_dir, "worker-01").is_err());
        assert!(LocalStateStore::verify_existing(&link_dir, "worker-01").is_err());

        // 2. Symlinked checkpoint file inside a real directory must be rejected.
        let dir2 = dir.path().join("state-with-link-file");
        fs::create_dir_all(&dir2).map_err(|e| RustoraError::internal(e.to_string()))?;
        let decoy = dir.path().join("decoy.json");
        fs::write(&decoy, b"{}").map_err(|e| RustoraError::internal(e.to_string()))?;
        let cp_link = dir2.join(CHECKPOINT_FILENAME);
        symlink(&decoy, &cp_link).map_err(|e| RustoraError::internal(e.to_string()))?;
        assert!(LocalStateStore::open_or_init(&dir2, "worker-01").is_err());
        assert!(atomic_write_private_bytes(&cp_link, b"test").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn parent_directory_fsync_succeeds_on_atomic_checkpoint_updates() -> Result<()> {
        let dir = tempfile::tempdir()
            .map_err(|e| RustoraError::internal(format!("tempdir failed: {e}")))?;
        let state_dir = dir.path().join("fsync-state");
        let store = LocalStateStore::open_or_init(&state_dir, "worker-fsync")?;

        sync_parent_dir(&state_dir)?;
        for rev in 1_u64..=5 {
            store.update(|cp| {
                cp.last_synced_resource_version = ResourceVersion(rev);
            })?;
        }
        drop(store);

        let reopened = LocalStateStore::open_or_init(&state_dir, "worker-fsync")?;
        assert_eq!(
            reopened.snapshot()?.last_synced_resource_version,
            ResourceVersion(5)
        );
        Ok(())
    }
}
