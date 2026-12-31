//! Decides whether the CRI socket may be used (`G2E-DEC-11`).
//!
//! The rules are pure functions, so they are tested on every platform. Rule 1, a clean
//! absolute path, is checked by [`super::config::RuntimeConfig::validate`]. The other rules
//! run in the connector for every connection.

#![cfg_attr(
    not(any(unix, test)),
    expect(dead_code, reason = "sockets are opened only on Unix")
)]

const ROOT: u32 = 0;
const STICKY: u32 = 0o1000;
const GROUP_WRITE: u32 = 0o020;
const WORLD_WRITE: u32 = 0o002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileKind {
    Directory,
    Socket,
    Symlink,
    Other,
}

/// What the rules need to know about one file. Symbolic links are not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathFacts {
    pub(crate) kind: FileKind,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

/// Why a file or peer is not trusted. The text is fixed, so it is safe to log.
pub(crate) type Verdict = Result<(), &'static str>;

const fn is_trusted_uid(uid: u32, agent_uid: u32) -> bool {
    uid == ROOT || uid == agent_uid
}

/// Rule 3, for every directory from the root to the socket's parent. Anyone who can write to
/// one of them can replace the socket, unless the sticky bit protects foreign files.
pub(crate) const fn check_ancestor(facts: &PathFacts, agent_uid: u32) -> Verdict {
    if !matches!(facts.kind, FileKind::Directory) {
        return Err("a parent of the socket is not a directory");
    }
    if !is_trusted_uid(facts.uid, agent_uid) {
        return Err("a parent directory is owned by another user");
    }
    if facts.mode & STICKY != 0 {
        return Ok(());
    }
    if facts.mode & WORLD_WRITE != 0 {
        return Err("a parent directory is writable by everyone");
    }
    if facts.mode & GROUP_WRITE != 0 && facts.gid != ROOT {
        return Err("a parent directory is writable by a group other than root");
    }
    Ok(())
}

/// Rules 2 and 4, for the socket itself.
pub(crate) const fn check_socket(facts: &PathFacts, agent_uid: u32) -> Verdict {
    match facts.kind {
        FileKind::Socket => {}
        FileKind::Symlink => return Err("the socket path is a symbolic link"),
        FileKind::Directory | FileKind::Other => return Err("the path is not a socket"),
    }
    if !is_trusted_uid(facts.uid, agent_uid) {
        return Err("the socket is owned by another user");
    }
    if facts.mode & WORLD_WRITE != 0 {
        return Err("the socket is writable by everyone");
    }
    Ok(())
}

/// Rule 5, for the process at the other end of the connection.
pub(crate) const fn check_peer(peer_uid: u32, agent_uid: u32) -> Verdict {
    if is_trusted_uid(peer_uid, agent_uid) {
        Ok(())
    } else {
        Err("the process behind the socket belongs to another user")
    }
}

#[cfg(unix)]
pub(crate) use on_unix::open_trusted;

#[cfg(unix)]
mod on_unix {
    use std::io;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::path::{Path, PathBuf};

    use tokio::net::UnixStream;

    use super::{FileKind, PathFacts, Verdict, check_ancestor, check_peer, check_socket};
    use crate::cri::error_map::map_io_error;
    use crate::error::{RuntimeError, RuntimeResult};

    /// Connects to `path` if every rule holds. The caller limits the time.
    pub(crate) async fn open_trusted(path: &Path) -> RuntimeResult<UnixStream> {
        let shown = path.display().to_string();
        let trusted = |verdict: Verdict| {
            verdict.map_err(|reason| RuntimeError::UntrustedSocket {
                path: shown.clone(),
                reason: reason.to_owned(),
            })
        };

        let agent_uid = own_uid().map_err(|err| map_io_error(&shown, &err))?;
        let configured = path.to_path_buf();
        // These calls block. A stalled file system must not stall the runtime's threads.
        let files = tokio::task::spawn_blocking(move || inspect(&configured))
            .await
            .map_err(|_| RuntimeError::Internal {
                detail: "the socket check did not finish".to_owned(),
            })?
            .map_err(|err| map_io_error(&shown, &err))?;
        for ancestor in &files.ancestors {
            trusted(check_ancestor(ancestor, agent_uid))?;
        }
        trusted(check_socket(&files.socket, agent_uid))?;

        let stream = UnixStream::connect(&files.resolved)
            .await
            .map_err(|err| map_io_error(&shown, &err))?;
        // The path may have changed since it was checked. This looks at the real peer.
        let peer = stream
            .peer_cred()
            .map_err(|err| map_io_error(&shown, &err))?;
        trusted(check_peer(peer.uid(), agent_uid))?;
        Ok(stream)
    }

    /// The effective uid of this process, as another process would see it.
    fn own_uid() -> io::Result<u32> {
        let (one, _other) = UnixStream::pair()?;
        Ok(one.peer_cred()?.uid())
    }

    struct Files {
        resolved: PathBuf,
        ancestors: Vec<PathFacts>,
        socket: PathFacts,
    }

    fn inspect(path: &Path) -> io::Result<Files> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let parent = std::fs::canonicalize(parent)?;
        let ancestors = parent
            .ancestors()
            .map(facts)
            .collect::<io::Result<Vec<_>>>()?;
        let resolved = parent.join(name);
        Ok(Files {
            socket: facts(&resolved)?,
            resolved,
            ancestors,
        })
    }

    fn facts(path: &Path) -> io::Result<PathFacts> {
        let metadata = std::fs::symlink_metadata(path)?;
        let file_type = metadata.file_type();
        let kind = if file_type.is_dir() {
            FileKind::Directory
        } else if file_type.is_socket() {
            FileKind::Socket
        } else if file_type.is_symlink() {
            FileKind::Symlink
        } else {
            FileKind::Other
        };
        Ok(PathFacts {
            kind,
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: u32 = 1000;
    const OTHER: u32 = 1001;

    fn file(kind: FileKind, uid: u32, gid: u32, mode: u32) -> PathFacts {
        PathFacts {
            kind,
            uid,
            gid,
            mode,
        }
    }

    #[test]
    fn trust_rules_table() {
        use FileKind::{Directory, Other, Socket, Symlink};

        for (facts, trusted) in [
            (file(Directory, ROOT, ROOT, 0o040_755), true),
            (file(Directory, AGENT, AGENT, 0o040_700), true),
            (file(Directory, ROOT, ROOT, 0o040_775), true),
            (file(Directory, ROOT, ROOT, 0o041_777), true),
            (file(Directory, ROOT, 50, 0o041_775), true),
            (file(Directory, OTHER, ROOT, 0o040_755), false),
            (file(Directory, OTHER, ROOT, 0o041_777), false),
            (file(Directory, ROOT, ROOT, 0o040_777), false),
            (file(Directory, AGENT, AGENT, 0o040_702), false),
            (file(Directory, ROOT, 50, 0o040_775), false),
            (file(Symlink, ROOT, ROOT, 0o120_755), false),
            (file(Other, ROOT, ROOT, 0o100_644), false),
        ] {
            assert_eq!(check_ancestor(&facts, AGENT).is_ok(), trusted, "{facts:?}");
        }

        for (facts, trusted) in [
            (file(Socket, ROOT, ROOT, 0o140_660), true),
            (file(Socket, ROOT, 50, 0o140_660), true),
            (file(Socket, AGENT, AGENT, 0o140_755), true),
            (file(Socket, OTHER, ROOT, 0o140_660), false),
            (file(Socket, ROOT, ROOT, 0o140_666), false),
            (file(Socket, AGENT, AGENT, 0o140_602), false),
            (file(Symlink, ROOT, ROOT, 0o120_755), false),
            (file(Directory, ROOT, ROOT, 0o040_755), false),
            (file(Other, ROOT, ROOT, 0o100_600), false),
        ] {
            assert_eq!(check_socket(&facts, AGENT).is_ok(), trusted, "{facts:?}");
        }

        assert!(check_peer(ROOT, AGENT).is_ok());
        assert!(check_peer(AGENT, AGENT).is_ok());
        assert!(check_peer(OTHER, AGENT).is_err());
        // The overflow uid of an unmapped user in a user namespace.
        assert!(check_peer(65_534, AGENT).is_err());
        assert!(check_peer(AGENT, ROOT).is_err());
    }
}
