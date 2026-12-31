//! CRI client configuration and validation (`G2E-DEC-23`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use rustora_core::{RetryPolicy, validate_dns_subdomain};

use crate::error::{RuntimeError, RuntimeResult};

/// Default production containerd CRI socket.
pub const DEFAULT_CRI_SOCKET: &str = "/run/containerd/containerd.sock";
/// Default CRI API version requested from the runtime.
pub const CRI_API_VERSION: &str = "v1";
/// Default root directory for pod logs.
pub const DEFAULT_LOG_ROOT: &str = "/var/log/rustora/pods";

/// Linux limits a socket address to 108 bytes including the final zero byte.
const MAX_SOCKET_PATH_BYTES: usize = 107;
const MAX_RETRY_ATTEMPTS: u32 = 10;

/// Bounded runtime client configuration. Start from [`RuntimeConfig::for_node`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Name of this node. Every object the adapter creates or changes belongs to it.
    pub node_name: String,
    /// Absolute path of the CRI socket.
    pub socket_path: PathBuf,
    /// Limit for one attempt to connect, including the socket trust checks.
    pub connect_timeout: Duration,
    /// Limit for one operation: queueing, connecting, all attempts and the call itself.
    pub operation_timeout: Duration,
    /// Like `operation_timeout`, for image pulls.
    pub pull_timeout: Duration,
    /// Limit for waiting until another operation has finished.
    pub queue_timeout: Duration,
    /// Limit for one readiness probe.
    pub probe_timeout: Duration,
    /// Longest grace period accepted when a container is stopped.
    pub max_stop_grace: Duration,
    /// Concurrent operations other than pulls and probes.
    pub max_concurrent_operations: usize,
    pub max_concurrent_pulls: usize,
    /// Attempts and backoff for failures that are safe to retry.
    pub retry_policy: RetryPolicy,
    /// Absolute path of the directory for pod logs.
    pub log_root: PathBuf,
}

impl RuntimeConfig {
    /// The documented defaults for one node.
    #[must_use]
    pub fn for_node(node_name: impl Into<String>) -> Self {
        Self {
            node_name: node_name.into(),
            socket_path: PathBuf::from(DEFAULT_CRI_SOCKET),
            connect_timeout: Duration::from_secs(5),
            operation_timeout: Duration::from_secs(30),
            pull_timeout: Duration::from_mins(5),
            queue_timeout: Duration::from_secs(10),
            probe_timeout: Duration::from_secs(5),
            max_stop_grace: Duration::from_mins(2),
            max_concurrent_operations: 8,
            max_concurrent_pulls: 2,
            retry_policy: RetryPolicy::default(),
            log_root: PathBuf::from(DEFAULT_LOG_ROOT),
        }
    }

    /// Validates every setting.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidConfiguration`] that names the first invalid setting.
    pub fn validate(&self) -> RuntimeResult<()> {
        validate_dns_subdomain(&self.node_name, "node_name")
            .map_err(|_| invalid("node_name must be a DNS subdomain"))?;
        validate_path("socket_path", &self.socket_path)?;
        if self.socket_path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
            return Err(invalid(format!(
                "socket_path must be at most {MAX_SOCKET_PATH_BYTES} bytes"
            )));
        }
        validate_path("log_root", &self.log_root)?;

        validate_seconds("connect_timeout", self.connect_timeout, 1, 30)?;
        validate_seconds("operation_timeout", self.operation_timeout, 1, 120)?;
        validate_seconds("pull_timeout", self.pull_timeout, 1, 900)?;
        validate_seconds("queue_timeout", self.queue_timeout, 1, 60)?;
        validate_seconds("probe_timeout", self.probe_timeout, 1, 30)?;
        validate_seconds("max_stop_grace", self.max_stop_grace, 0, 600)?;
        for (name, value) in [
            ("connect_timeout", self.connect_timeout),
            ("queue_timeout", self.queue_timeout),
        ] {
            if value > self.operation_timeout {
                return Err(invalid(format!(
                    "{name} must not be longer than operation_timeout"
                )));
            }
        }

        validate_count(
            "max_concurrent_operations",
            self.max_concurrent_operations,
            64,
        )?;
        validate_count("max_concurrent_pulls", self.max_concurrent_pulls, 16)?;

        if !(1..=MAX_RETRY_ATTEMPTS).contains(&self.retry_policy.max_attempts) {
            return Err(invalid(format!(
                "retry_policy.max_attempts must be between 1 and {MAX_RETRY_ATTEMPTS}"
            )));
        }
        self.retry_policy
            .validate("retry_policy")
            .map_err(|err| invalid(err.message()))
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

fn invalid(detail: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidConfiguration {
        detail: detail.into(),
    }
}

/// Checks the text of the path. `Path::is_absolute` is false for `/run/...` on Windows, and
/// `Path::components` silently drops `.` parts.
fn validate_path(name: &str, path: &Path) -> RuntimeResult<()> {
    let text = path
        .to_str()
        .ok_or_else(|| invalid(format!("{name} must be valid UTF-8")))?;
    if !text.starts_with('/') || text.ends_with('/') {
        return Err(invalid(format!(
            "{name} must be an absolute path without a trailing slash"
        )));
    }
    if text.split('/').any(|part| matches!(part, "." | "..")) {
        return Err(invalid(format!("{name} must not contain . or .. parts")));
    }
    if text.chars().any(char::is_control) {
        return Err(invalid(format!(
            "{name} must not contain control characters"
        )));
    }
    Ok(())
}

fn validate_seconds(name: &str, value: Duration, min: u64, max: u64) -> RuntimeResult<()> {
    if value.subsec_nanos() == 0 && (min..=max).contains(&value.as_secs()) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{name} must be a whole number of seconds from {min} to {max}"
        )))
    }
}

fn validate_count(name: &str, value: usize, max: usize) -> RuntimeResult<()> {
    if (1..=max).contains(&value) {
        Ok(())
    } else {
        Err(invalid(format!("{name} must be between 1 and {max}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(change: impl FnOnce(&mut RuntimeConfig)) -> RuntimeConfig {
        let mut config = RuntimeConfig::for_node("worker-01");
        change(&mut config);
        config
    }

    fn is_rejected(config: &RuntimeConfig, name: &str) -> bool {
        matches!(
            config.validate(),
            Err(RuntimeError::InvalidConfiguration { detail }) if detail.contains(name)
        )
    }

    #[test]
    fn defaults_are_valid() {
        assert_eq!(config(|_| {}).validate(), Ok(()));
    }

    #[test]
    fn config_bounds_table() {
        type Setter<T> = fn(&mut RuntimeConfig, T);
        // The operation timeout is raised so that it does not limit the other settings.
        let durations: [(&str, Setter<u64>, u64, u64); 6] = [
            (
                "connect_timeout",
                |c, v| c.connect_timeout = Duration::from_secs(v),
                1,
                30,
            ),
            (
                "operation_timeout",
                |c, v| {
                    c.connect_timeout = Duration::from_secs(1);
                    c.queue_timeout = Duration::from_secs(1);
                    c.operation_timeout = Duration::from_secs(v);
                },
                1,
                120,
            ),
            (
                "pull_timeout",
                |c, v| c.pull_timeout = Duration::from_secs(v),
                1,
                900,
            ),
            (
                "queue_timeout",
                |c, v| c.queue_timeout = Duration::from_secs(v),
                1,
                60,
            ),
            (
                "probe_timeout",
                |c, v| c.probe_timeout = Duration::from_secs(v),
                1,
                30,
            ),
            (
                "max_stop_grace",
                |c, v| c.max_stop_grace = Duration::from_secs(v),
                0,
                600,
            ),
        ];
        for (name, set, min, max) in durations {
            let with = |value| {
                config(|c| {
                    c.operation_timeout = Duration::from_mins(2);
                    set(c, value);
                })
            };
            assert_eq!(with(min).validate(), Ok(()), "{name}={min}");
            assert_eq!(with(max).validate(), Ok(()), "{name}={max}");
            assert!(is_rejected(&with(max + 1), name), "{name}={}", max + 1);
            if min > 0 {
                assert!(is_rejected(&with(min - 1), name), "{name}={}", min - 1);
            }
        }

        let counts: [(&str, Setter<usize>, usize); 3] = [
            (
                "max_concurrent_operations",
                |c, v| c.max_concurrent_operations = v,
                64,
            ),
            (
                "max_concurrent_pulls",
                |c, v| c.max_concurrent_pulls = v,
                16,
            ),
            (
                "max_attempts",
                |c, v| c.retry_policy.max_attempts = u32::try_from(v).unwrap_or(u32::MAX),
                10,
            ),
        ];
        for (name, set, max) in counts {
            assert_eq!(config(|c| set(c, 1)).validate(), Ok(()), "{name}");
            assert_eq!(config(|c| set(c, max)).validate(), Ok(()), "{name}");
            assert!(is_rejected(&config(|c| set(c, 0)), name), "{name}");
            assert!(is_rejected(&config(|c| set(c, max + 1)), name), "{name}");
        }
    }

    #[test]
    fn settings_must_fit_together() {
        let slow_connect = config(|c| {
            c.operation_timeout = Duration::from_secs(10);
            c.connect_timeout = Duration::from_secs(11);
        });
        assert!(is_rejected(&slow_connect, "connect_timeout"));
        let slow_queue = config(|c| {
            c.operation_timeout = Duration::from_secs(10);
            c.queue_timeout = Duration::from_secs(11);
        });
        assert!(is_rejected(&slow_queue, "queue_timeout"));
        let fraction = config(|c| c.probe_timeout = Duration::from_millis(1500));
        assert!(is_rejected(&fraction, "probe_timeout"));
        let backoff = config(|c| c.retry_policy.initial_backoff_ms = 0);
        assert!(backoff.validate().is_err());
        for name in ["", "BAD_NODE"] {
            let node = config(|c| c.node_name = name.to_owned());
            assert!(is_rejected(&node, "node_name"), "{name}");
        }
    }

    #[test]
    fn socket_path_must_be_absolute_and_clean() {
        let too_long = format!("/{}", "a".repeat(MAX_SOCKET_PATH_BYTES));
        for bad in [
            "",
            "/",
            "containerd.sock",
            "run/containerd.sock",
            "./containerd.sock",
            "/run/../tmp/containerd.sock",
            "/run/./containerd.sock",
            "/run/containerd/..",
            "/run/containerd/",
            "/run/a\nb.sock",
            "C:\\run\\containerd.sock",
            "unix:///run/containerd/containerd.sock",
            &too_long,
        ] {
            let cfg = config(|c| c.socket_path = PathBuf::from(bad));
            assert!(is_rejected(&cfg, "socket_path"), "{bad}");
        }
        for good in ["/run/containerd/containerd.sock", "/run/..a/b..sock"] {
            let cfg = config(|c| c.socket_path = PathBuf::from(good));
            assert_eq!(cfg.validate(), Ok(()), "{good}");
        }
        for bad in ["", "/", "logs", "/var/../logs"] {
            let cfg = config(|c| c.log_root = PathBuf::from(bad));
            assert!(is_rejected(&cfg, "log_root"), "{bad}");
        }
    }
}
