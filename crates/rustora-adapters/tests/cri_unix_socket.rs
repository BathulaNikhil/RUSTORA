//! Socket trust rules (`G2E-DEC-11`) with real sockets, file modes and peer credentials.
//! No container runtime is involved.

#![cfg(unix)]

use std::error::Error;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustora_adapters::{
    ContainerRuntimeAdapter, ContainerdRuntimeAdapter, RuntimeConfig, RuntimeError,
};
use rustora_core::RetryPolicy;
use tempfile::TempDir;
use tokio::net::UnixListener;

type TestResult = Result<(), Box<dyn Error>>;

fn adapter(socket: &Path) -> Result<ContainerdRuntimeAdapter, RuntimeError> {
    let second = Duration::from_secs(1);
    ContainerdRuntimeAdapter::connect(RuntimeConfig {
        socket_path: socket.to_path_buf(),
        connect_timeout: second,
        operation_timeout: second,
        queue_timeout: second,
        retry_policy: RetryPolicy {
            max_attempts: 1,
            ..RetryPolicy::default()
        },
        ..RuntimeConfig::for_node("worker-01")
    })
}

async fn connect_error(socket: &Path) -> Result<RuntimeError, Box<dyn Error>> {
    let result = adapter(socket)?.version().await;
    Ok(result.err().ok_or("the call succeeded without a runtime")?)
}

async fn assert_untrusted(socket: &Path, expected: &str) -> TestResult {
    match connect_error(socket).await? {
        RuntimeError::UntrustedSocket { path, reason } => {
            assert_eq!(path, socket.display().to_string());
            assert!(reason.contains(expected), "{reason}");
            Ok(())
        }
        other => Err(format!("expected an untrusted socket, got {other:?}").into()),
    }
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(mode))
}

/// The umask may allow group writes, so the mode is set explicitly.
fn private_dir(parent: &Path, name: &str) -> std::io::Result<PathBuf> {
    let path = parent.join(name);
    fs::create_dir(&path)?;
    set_mode(&path, 0o700)?;
    Ok(path)
}

/// A socket that accepts connections in the kernel's queue but never answers.
fn silent_socket(dir: &Path) -> std::io::Result<(PathBuf, UnixListener)> {
    let path = dir.join("cri.sock");
    let listener = UnixListener::bind(&path)?;
    set_mode(&path, 0o600)?;
    Ok((path, listener))
}

fn refuse_root() -> TestResult {
    if fs::metadata("/proc/self")?.uid() == 0 {
        return Err("run this test as a normal user: root ignores file modes".into());
    }
    Ok(())
}

#[tokio::test]
async fn missing_socket() -> TestResult {
    let dir = TempDir::new()?;
    for path in [
        dir.path().join("cri.sock"),
        dir.path().join("no-such-dir/cri.sock"),
    ] {
        assert_eq!(
            connect_error(&path).await?,
            RuntimeError::SocketMissing {
                path: path.display().to_string()
            }
        );
    }
    Ok(())
}

#[tokio::test]
async fn refused_socket() -> TestResult {
    let dir = TempDir::new()?;
    let (path, listener) = silent_socket(dir.path())?;
    drop(listener);
    let error = connect_error(&path).await?;
    assert!(
        matches!(error, RuntimeError::RuntimeUnavailable { .. }),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test]
async fn regular_file_is_untrusted() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("cri.sock");
    fs::write(&path, "")?;
    set_mode(&path, 0o600)?;
    assert_untrusted(&path, "not a socket").await
}

#[tokio::test]
async fn world_writable_socket_is_untrusted() -> TestResult {
    let dir = TempDir::new()?;
    let (path, _listener) = silent_socket(dir.path())?;
    set_mode(&path, 0o666)?;
    assert_untrusted(&path, "writable by everyone").await
}

#[tokio::test]
async fn symlinked_socket_is_untrusted() -> TestResult {
    let dir = TempDir::new()?;
    let (path, _listener) = silent_socket(dir.path())?;
    let link = dir.path().join("link.sock");
    symlink(&path, &link)?;
    assert_untrusted(&link, "symbolic link").await
}

#[tokio::test]
async fn symlinked_parent_is_accepted() -> TestResult {
    let dir = TempDir::new()?;
    let real = private_dir(dir.path(), "run")?;
    let (_path, _listener) = silent_socket(&real)?;
    let link = dir.path().join("var-run");
    symlink(&real, &link)?;
    // The connection is opened and used. Only the answer is missing.
    assert_eq!(
        connect_error(&link.join("cri.sock")).await?,
        RuntimeError::DeadlineExceeded
    );
    Ok(())
}

#[tokio::test]
async fn world_writable_parent_is_untrusted() -> TestResult {
    let dir = TempDir::new()?;
    let open = private_dir(dir.path(), "open")?;
    let inner = private_dir(&open, "inner")?;
    let (path, _listener) = silent_socket(&inner)?;
    // Every directory counts, not only the last one.
    set_mode(&open, 0o777)?;
    assert_untrusted(&path, "writable by everyone").await?;
    set_mode(&open, 0o1777)?;
    assert_eq!(
        connect_error(&path).await?,
        RuntimeError::DeadlineExceeded,
        "a sticky directory is safe"
    );
    Ok(())
}

#[tokio::test]
async fn unreadable_parent_is_permission_denied() -> TestResult {
    refuse_root()?;
    let dir = TempDir::new()?;
    let closed = private_dir(dir.path(), "closed")?;
    let inner = private_dir(&closed, "inner")?;
    let (path, _listener) = silent_socket(&inner)?;
    set_mode(&closed, 0o000)?;
    let direct = connect_error(&closed.join("cri.sock")).await;
    let nested = connect_error(&path).await;
    // Otherwise the directory cannot be deleted.
    set_mode(&closed, 0o700)?;
    for error in [direct?, nested?] {
        assert!(
            matches!(error, RuntimeError::PermissionDenied { .. }),
            "{error:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn unreadable_socket_is_permission_denied() -> TestResult {
    refuse_root()?;
    let dir = TempDir::new()?;
    let (path, _listener) = silent_socket(dir.path())?;
    set_mode(&path, 0o000)?;
    let error = connect_error(&path).await?;
    assert!(
        matches!(error, RuntimeError::PermissionDenied { .. }),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test]
async fn silent_socket_hits_deadline() -> TestResult {
    let dir = TempDir::new()?;
    let (path, _listener) = silent_socket(dir.path())?;
    let started = Instant::now();
    assert_eq!(connect_error(&path).await?, RuntimeError::DeadlineExceeded);
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    Ok(())
}

#[tokio::test]
async fn trust_is_checked_again_on_reconnect() -> TestResult {
    let dir = TempDir::new()?;
    let (path, _listener) = silent_socket(dir.path())?;
    let adapter = adapter(&path)?;
    // The first connection is trusted. The missing answer makes the adapter drop it.
    assert_eq!(adapter.version().await, Err(RuntimeError::DeadlineExceeded));
    set_mode(&path, 0o666)?;
    assert!(matches!(
        adapter.version().await,
        Err(RuntimeError::UntrustedSocket { .. })
    ));
    set_mode(&path, 0o600)?;
    assert_eq!(adapter.version().await, Err(RuntimeError::DeadlineExceeded));
    Ok(())
}
