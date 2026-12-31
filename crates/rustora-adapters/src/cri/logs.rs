//! The log directory of a sandbox (`G2E-DEC-12`).
//!
//! The path is `<root>/<uid>/<attempt>`. Both parts come from the validated identity, so the
//! path cannot leave the root. The directory is created with mode `0750`. An existing
//! directory is accepted only when it is a real directory, owned by root or by this process,
//! and not writable by other users.

use std::path::{Path, PathBuf};

use crate::error::{RuntimeError, RuntimeResult};
use crate::spec::SandboxIdentity;

/// Mode of every directory that the adapter creates for logs.
#[cfg(unix)]
pub(super) const LOG_DIR_MODE: u32 = 0o750;

/// The log directory of one sandbox attempt.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidSpec`] when the identity is invalid or the root is not
/// absolute.
pub(super) fn sandbox_log_dir(root: &Path, identity: &SandboxIdentity) -> RuntimeResult<PathBuf> {
    identity.validate()?;
    // The configuration accepts only a path that starts with `/`, also on Windows, where that
    // path is not absolute for the local filesystem. The CRI path always uses `/`.
    let root_text = root
        .to_str()
        .ok_or_else(|| invalid("the log root must be valid UTF-8"))?;
    if !root_text.starts_with('/') || root_text.ends_with('/') {
        return Err(invalid("the log root must be an absolute path"));
    }
    let dir = PathBuf::from(format!("{root_text}/{}/{}", identity.uid, identity.attempt));
    if !dir.starts_with(root) {
        return Err(invalid("the log directory would leave the log root"));
    }
    Ok(dir)
}

/// Creates the log directory, or checks the one that is already there.
///
/// On a platform without Unix file modes the path is only built. The runtime calls of that
/// platform fail before this is reached.
///
/// # Errors
///
/// Returns [`RuntimeError::FailedPrecondition`] when a path is a symlink, is not a directory,
/// has the wrong owner, or is writable by other users.
pub(super) fn prepare_log_dir(root: &Path, identity: &SandboxIdentity) -> RuntimeResult<PathBuf> {
    let dir = sandbox_log_dir(root, identity)?;
    #[cfg(unix)]
    {
        let root_text = root
            .to_str()
            .ok_or_else(|| invalid("the log root must be valid UTF-8"))?;
        let uid_dir = PathBuf::from(format!("{root_text}/{}", identity.uid));
        ensure_directory(root)?;
        ensure_directory(&uid_dir)?;
        ensure_directory(&dir)?;
    }
    Ok(dir)
}

#[cfg(unix)]
fn ensure_directory(path: &Path) -> RuntimeResult<()> {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    match fs::symlink_metadata(path) {
        Ok(metadata) => check_directory(path, &metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(LOG_DIR_MODE);
            builder
                .create(path)
                .map_err(|error| refused(path, &error.to_string()))?;
            // The umask can clear bits, so the mode is set again.
            fs::set_permissions(path, fs::Permissions::from_mode(LOG_DIR_MODE))
                .map_err(|error| refused(path, &error.to_string()))?;
            let metadata =
                fs::symlink_metadata(path).map_err(|error| refused(path, &error.to_string()))?;
            check_directory(path, &metadata)
        }
        Err(error) => Err(refused(path, &error.to_string())),
    }
}

#[cfg(unix)]
fn check_directory(path: &Path, metadata: &std::fs::Metadata) -> RuntimeResult<()> {
    use std::os::unix::fs::MetadataExt;

    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(refused(path, "it is not a real directory"));
    }
    let owner = metadata.uid();
    let me = nix_uid();
    if owner != 0 && owner != me {
        return Err(refused(path, "it is owned by another user"));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(refused(path, "other users can write to it"));
    }
    Ok(())
}

/// The user ID of this process, read from `/proc/self`.
#[cfg(unix)]
fn nix_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map_or(u32::MAX, |metadata| metadata.uid())
}

#[cfg(unix)]
fn refused(path: &Path, reason: &str) -> RuntimeError {
    RuntimeError::FailedPrecondition {
        detail: format!("log directory {} is not usable: {reason}", path.display()),
    }
}

fn invalid(detail: &str) -> RuntimeError {
    RuntimeError::InvalidSpec {
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> SandboxIdentity {
        SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            attempt: 3,
        }
    }

    #[test]
    fn log_path_stays_under_the_root() -> RuntimeResult<()> {
        let root = Path::new("/var/log/rustora/pods");
        let dir = sandbox_log_dir(root, &identity())?;
        assert_eq!(
            dir,
            Path::new("/var/log/rustora/pods/0f8fad5b-d9cb-469f-a165-70867728950e/3")
        );
        Ok(())
    }

    #[test]
    fn log_path_cannot_leave_the_root() {
        let root = Path::new("/var/log/rustora/pods");
        let mut bad = identity();
        bad.uid = "../escape".to_owned();
        assert!(sandbox_log_dir(root, &bad).is_err());
        assert!(sandbox_log_dir(Path::new("relative"), &identity()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn log_directory_modes_and_symlink_refusal() -> RuntimeResult<()> {
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let root = std::env::temp_dir().join(format!(
            "rustora-g2e-logs-{}-{}",
            std::process::id(),
            identity().attempt
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).map_err(|error| RuntimeError::Internal {
            detail: error.to_string(),
        })?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o750)).map_err(|error| {
            RuntimeError::Internal {
                detail: error.to_string(),
            }
        })?;

        let dir = prepare_log_dir(&root, &identity())?;
        let mode = fs::symlink_metadata(&dir)
            .map_err(|error| RuntimeError::Internal {
                detail: error.to_string(),
            })?
            .mode()
            & 0o777;
        assert_eq!(mode, 0o750);

        let link_root = root.join("link-root");
        let target = root.join("target");
        fs::create_dir(&target).map_err(|error| RuntimeError::Internal {
            detail: error.to_string(),
        })?;
        symlink(&target, &link_root).map_err(|error| RuntimeError::Internal {
            detail: error.to_string(),
        })?;
        assert!(prepare_log_dir(&link_root, &identity()).is_err());

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).map_err(|error| {
            RuntimeError::Internal {
                detail: error.to_string(),
            }
        })?;
        assert!(prepare_log_dir(&root, &identity()).is_err());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
