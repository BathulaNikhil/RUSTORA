//! Worker agent configuration and strict startup validation (`ADR-022`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use rustora_core::{LogFormat, Result, RetryPolicy, RustoraError, validate_dns_subdomain};
use serde::{Deserialize, Serialize};

const MAX_AGENT_LABELS: usize = 64;
const MAX_LABEL_KEY_LEN: usize = 253;
const MAX_LABEL_VALUE_LEN: usize = 253;
const MAX_LOG_FILTER_LEN: usize = 512;

const fn default_cri_connect_timeout_secs() -> u64 {
    5
}
const fn default_cri_operation_timeout_secs() -> u64 {
    30
}
const fn default_cri_pull_timeout_secs() -> u64 {
    300
}
const fn default_cri_max_concurrent_operations() -> usize {
    8
}

/// System and agent resource reservations deducted from host capacity to compute allocatable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceReservationConfig {
    pub cpu_millicores: u64,
    pub memory_bytes: u64,
    pub ephemeral_storage_bytes: u64,
    pub max_pods: u32,
}

impl Default for ResourceReservationConfig {
    fn default() -> Self {
        Self {
            cpu_millicores: 100,
            memory_bytes: 256 * 1024 * 1024,
            ephemeral_storage_bytes: 1024 * 1024 * 1024,
            max_pods: 110,
        }
    }
}

/// Validated configuration for [`crate::WorkerDaemon`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    /// RFC 1123 node identifier unique within the cluster.
    pub node_name: String,
    /// Control-plane HTTPS base URL (e.g., `https://control-plane.internal:8443`).
    pub control_plane_url: String,
    /// Path to PEM cluster CA bundle used to verify control-plane TLS server identity.
    pub ca_cert_path: Option<PathBuf>,
    /// Local diagnostics HTTP bind address (`/healthz`, `/readyz`, `/metrics`). Loopback by default.
    pub diagnostics_bind: SocketAddr,
    /// Explicit opt-in required to bind unauthenticated diagnostics to a non-loopback address.
    #[serde(default)]
    pub allow_non_loopback_diagnostics: bool,
    /// Persistent local state directory (keys, certs, atomic checkpoint; mode 0700 on Unix).
    pub state_dir: PathBuf,
    /// CRI runtime Unix Domain Socket path (default `/run/containerd/containerd.sock`).
    pub cri_socket_path: PathBuf,
    /// CRI connection timeout in seconds (`1..=30`).
    #[serde(default = "default_cri_connect_timeout_secs")]
    pub cri_connect_timeout_secs: u64,
    /// CRI operation timeout in seconds (`1..=120`).
    #[serde(default = "default_cri_operation_timeout_secs")]
    pub cri_operation_timeout_secs: u64,
    /// CRI image pull timeout in seconds (`1..=900`).
    #[serde(default = "default_cri_pull_timeout_secs")]
    pub cri_pull_timeout_secs: u64,
    /// Maximum concurrent CRI operations (`1..=64`).
    #[serde(default = "default_cri_max_concurrent_operations")]
    pub cri_max_concurrent_operations: usize,
    /// Heartbeat reporting cadence in seconds (`1..=300`).
    pub heartbeat_interval_secs: u64,
    /// Per-RPC HTTP request timeout in seconds (`1..=120`).
    pub request_timeout_secs: u64,
    /// Maximum concurrent background reconciliation tasks (`1..=64`).
    pub max_concurrent_tasks: usize,
    /// Bounded queue capacity for incoming workload reconciliation items (`1..=4096`).
    pub reconcile_queue_capacity: usize,
    /// Graceful shutdown drain timeout in seconds (`1..=60`).
    pub shutdown_drain_timeout_secs: u64,
    /// Bounded retry policy for transient control-plane and runtime operations.
    pub retry_policy: RetryPolicy,
    /// System/agent resource reservation subtracted from host capacity.
    pub reservations: ResourceReservationConfig,
    /// Optional static node labels reported on registration.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Log format (`json` or `pretty`).
    pub log_format: LogFormat,
    /// Tracing filter directive.
    pub log_filter: String,
}

impl AgentConfig {
    /// Creates a safe loopback default configuration suitable for local development and tests.
    pub fn local_default(node_name: impl Into<String>, state_dir: PathBuf) -> Self {
        Self {
            node_name: node_name.into(),
            control_plane_url: "https://127.0.0.1:8443".to_owned(),
            ca_cert_path: None,
            diagnostics_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9091),
            allow_non_loopback_diagnostics: false,
            state_dir,
            cri_socket_path: PathBuf::from("/run/containerd/containerd.sock"),
            cri_connect_timeout_secs: default_cri_connect_timeout_secs(),
            cri_operation_timeout_secs: default_cri_operation_timeout_secs(),
            cri_pull_timeout_secs: default_cri_pull_timeout_secs(),
            cri_max_concurrent_operations: default_cri_max_concurrent_operations(),
            heartbeat_interval_secs: 10,
            request_timeout_secs: 15,
            max_concurrent_tasks: 8,
            reconcile_queue_capacity: 256,
            shutdown_drain_timeout_secs: 10,
            retry_policy: RetryPolicy::default(),
            reservations: ResourceReservationConfig::default(),
            labels: BTreeMap::new(),
            log_format: LogFormat::Json,
            log_filter: "info,rustora=debug".to_owned(),
        }
    }

    /// Returns a log-safe control-plane origin string (`https://<authority>`), stripping any
    /// accidental query, fragment, or userinfo components.
    pub fn sanitized_control_plane_url(&self) -> String {
        let trimmed = self.control_plane_url.trim();
        let Some(rest) = trimmed.strip_prefix("https://") else {
            return "<invalid-url>".to_owned();
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let host_part = authority.rsplit('@').next().unwrap_or_default();
        if host_part.is_empty() {
            "<invalid-url>".to_owned()
        } else {
            format!("https://{host_part}")
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_dns_subdomain(&self.node_name, "agent.node_name")?;
        validate_https_control_plane_url(&self.control_plane_url)?;

        if !self.diagnostics_bind.ip().is_loopback() && !self.allow_non_loopback_diagnostics {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                    "agent.diagnostics_bind",
                    "non-loopback diagnostics listener requires explicit allow_non_loopback_diagnostics opt-in",
                ),
            );
        }

        if self.state_dir.as_os_str().is_empty() {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.state_dir", "must not be empty"),
            );
        }

        self.validate_cri_settings()?;

        if self.heartbeat_interval_secs == 0 || self.heartbeat_interval_secs > 300 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.heartbeat_interval_secs", "must be between 1 and 300"),
            );
        }

        if self.request_timeout_secs == 0 || self.request_timeout_secs > 120 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.request_timeout_secs", "must be between 1 and 120"),
            );
        }

        if self.max_concurrent_tasks == 0 || self.max_concurrent_tasks > 64 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.max_concurrent_tasks", "must be between 1 and 64"),
            );
        }

        if self.reconcile_queue_capacity == 0 || self.reconcile_queue_capacity > 4096 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                    "agent.reconcile_queue_capacity",
                    "must be between 1 and 4096",
                ),
            );
        }

        if self.shutdown_drain_timeout_secs == 0 || self.shutdown_drain_timeout_secs > 60 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                    "agent.shutdown_drain_timeout_secs",
                    "must be between 1 and 60",
                ),
            );
        }

        if self.reservations.max_pods == 0 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.reservations.max_pods", "must be >= 1"),
            );
        }

        if self.labels.len() > MAX_AGENT_LABELS {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                    "agent.labels",
                    format!("must contain at most {MAX_AGENT_LABELS} labels"),
                ),
            );
        }
        for (k, v) in &self.labels {
            if k.trim().is_empty() || k.len() > MAX_LABEL_KEY_LEN || k.chars().any(char::is_control)
            {
                return Err(
                    RustoraError::invalid_argument("invalid worker agent configuration")
                        .with_detail("agent.labels", "label keys must be 1..=253 printable bytes"),
                );
            }
            if v.len() > MAX_LABEL_VALUE_LEN || v.chars().any(char::is_control) {
                return Err(
                    RustoraError::invalid_argument("invalid worker agent configuration")
                        .with_detail(
                            "agent.labels",
                            "label values must be <= 253 printable bytes",
                        ),
                );
            }
        }

        if self.log_filter.trim().is_empty()
            || self.log_filter.len() > MAX_LOG_FILTER_LEN
            || self.log_filter.chars().any(char::is_control)
        {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.log_filter", "must be 1..=512 printable bytes"),
            );
        }

        self.retry_policy.validate("agent.retry_policy")?;
        Ok(())
    }

    pub const fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(self.heartbeat_interval_secs)
    }

    pub const fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    pub const fn shutdown_drain_timeout(&self) -> Duration {
        Duration::from_secs(self.shutdown_drain_timeout_secs)
    }

    fn validate_cri_settings(&self) -> Result<()> {
        if self.cri_socket_path.as_os_str().is_empty() {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.cri_socket_path", "must not be empty"),
            );
        }
        if self.cri_connect_timeout_secs == 0 || self.cri_connect_timeout_secs > 30 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.cri_connect_timeout_secs", "must be between 1 and 30"),
            );
        }
        if self.cri_operation_timeout_secs == 0 || self.cri_operation_timeout_secs > 120 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                    "agent.cri_operation_timeout_secs",
                    "must be between 1 and 120",
                ),
            );
        }
        if self.cri_pull_timeout_secs == 0 || self.cri_pull_timeout_secs > 900 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.cri_pull_timeout_secs", "must be between 1 and 900"),
            );
        }
        if self.cri_max_concurrent_operations == 0 || self.cri_max_concurrent_operations > 64 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                    "agent.cri_max_concurrent_operations",
                    "must be between 1 and 64",
                ),
            );
        }
        Ok(())
    }

    #[must_use]
    pub fn runtime_config(&self) -> rustora_adapters::RuntimeConfig {
        let defaults = rustora_adapters::RuntimeConfig::for_node(&self.node_name);
        let operation_timeout = Duration::from_secs(self.cri_operation_timeout_secs);
        rustora_adapters::RuntimeConfig {
            socket_path: self.cri_socket_path.clone(),
            connect_timeout: Duration::from_secs(self.cri_connect_timeout_secs),
            operation_timeout,
            pull_timeout: Duration::from_secs(self.cri_pull_timeout_secs),
            // Not configurable yet, and it must not be longer than the operation timeout.
            queue_timeout: defaults.queue_timeout.min(operation_timeout),
            max_concurrent_operations: self.cri_max_concurrent_operations,
            ..defaults
        }
    }
}

fn validate_https_control_plane_url(raw: &str) -> Result<()> {
    let cp_url = raw.trim();
    let Some(rest) = cp_url.strip_prefix("https://") else {
        return Err(
            RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                "agent.control_plane_url",
                "must use https:// (mTLS/TLS transport is mandatory per ADR-023)",
            ),
        );
    };
    if rest.is_empty()
        || cp_url.chars().any(|c| c.is_whitespace() || c.is_control())
        || cp_url.contains('@')
        || cp_url.contains('?')
        || cp_url.contains('#')
    {
        return Err(
            RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                "agent.control_plane_url",
                "must be a valid HTTPS origin without embedded credentials, query strings, fragments, or whitespace",
            ),
        );
    }

    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(
            RustoraError::invalid_argument("invalid worker agent configuration")
                .with_detail("agent.control_plane_url", "must include a valid host"),
        );
    }

    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, suffix)) = after_open.split_once(']') else {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.control_plane_url", "unterminated IPv6 host literal"),
            );
        };
        if ipv6_host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.control_plane_url", "invalid IPv6 host literal"),
            );
        }
        let port = if suffix.is_empty() {
            None
        } else if let Some(p) = suffix.strip_prefix(':') {
            Some(p)
        } else {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration")
                    .with_detail("agent.control_plane_url", "invalid authority suffix"),
            );
        };
        (ipv6_host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };

    if host.is_empty()
        || (host.parse::<IpAddr>().is_err()
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
    {
        return Err(
            RustoraError::invalid_argument("invalid worker agent configuration")
                .with_detail("agent.control_plane_url", "invalid host name or IP address"),
        );
    }

    if let Some(port_str) = port_opt {
        let port = port_str.parse::<u16>().map_err(|_| {
            RustoraError::invalid_argument("invalid worker agent configuration")
                .with_detail("agent.control_plane_url", "invalid TCP port in URL")
        })?;
        if port == 0 {
            return Err(
                RustoraError::invalid_argument("invalid worker agent configuration").with_detail(
                    "agent.control_plane_url",
                    "port must be between 1 and 65535",
                ),
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_agent_config_is_valid() {
        let cfg = AgentConfig::local_default("worker-01", PathBuf::from("/var/lib/rustora-agent"));
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.sanitized_control_plane_url(), "https://127.0.0.1:8443");
    }

    #[test]
    fn rejects_plaintext_credentials_query_and_unbounded_limits() {
        let mut cfg =
            AgentConfig::local_default("worker-01", PathBuf::from("/var/lib/rustora-agent"));

        for bad_url in [
            "http://control-plane.local:8080",
            "https://user:supersecret@control-plane.local:8443",
            "https://control-plane.local:8443?token=leak",
            "https://control-plane.local:8443#frag",
            "https:///",
            "https://control-plane.local:99999",
            "https://control-plane.local:0",
            "https://[::1",
        ] {
            cfg.control_plane_url = bad_url.to_owned();
            assert!(cfg.validate().is_err(), "expected rejection for {bad_url}");
        }

        cfg.control_plane_url = "https://[::1]:8443".to_owned();
        assert!(cfg.validate().is_ok());

        cfg.control_plane_url = "https://control-plane.local:8443".to_owned();
        cfg.max_concurrent_tasks = 0;
        assert!(cfg.validate().is_err());

        cfg.max_concurrent_tasks = 65;
        assert!(cfg.validate().is_err());

        cfg.max_concurrent_tasks = 8;
        cfg.reconcile_queue_capacity = 5000;
        assert!(cfg.validate().is_err());

        cfg.reconcile_queue_capacity = 128;
        cfg.heartbeat_interval_secs = 0;
        assert!(cfg.validate().is_err());

        cfg.heartbeat_interval_secs = 10;
        cfg.log_filter = String::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn enforces_loopback_diagnostics_bind_by_default() {
        let mut cfg =
            AgentConfig::local_default("worker-01", PathBuf::from("/var/lib/rustora-agent"));
        cfg.diagnostics_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9091);
        assert!(cfg.validate().is_err());

        cfg.allow_non_loopback_diagnostics = true;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn runtime_config_is_valid_and_ignores_the_control_plane_retry_policy() {
        let mut cfg =
            AgentConfig::local_default("worker-01", PathBuf::from("/var/lib/rustora-agent"));
        cfg.retry_policy.max_attempts = 1;
        cfg.cri_connect_timeout_secs = 3;
        cfg.cri_operation_timeout_secs = 4;
        let runtime = cfg.runtime_config();
        assert_eq!(runtime.validate(), Ok(()));
        assert_eq!(runtime.node_name, "worker-01");
        assert_eq!(runtime.queue_timeout, Duration::from_secs(4));
        assert_eq!(runtime.retry_policy, RetryPolicy::default());
    }

    #[test]
    fn rejects_invalid_node_name_and_oversized_labels() {
        let cfg = AgentConfig::local_default("BAD_NODE", PathBuf::from("/var/lib/rustora-agent"));
        assert!(cfg.validate().is_err());

        let mut cfg2 =
            AgentConfig::local_default("worker-01", PathBuf::from("/var/lib/rustora-agent"));
        for idx in 0..65 {
            cfg2.labels.insert(format!("label-{idx}"), "v".to_owned());
        }
        assert!(cfg2.validate().is_err());
    }
}
