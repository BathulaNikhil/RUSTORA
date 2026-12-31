//! Probe specification contracts (`OD-P3-16`).
//!
//! Probe execution is not performed here. Results are injected until Gate 2F.

use serde::{Deserialize, Serialize};

use crate::error::{Result, RustoraError};
use crate::resource::{validate_dns_label, validate_observed_generation};

/// Maximum probe command arguments.
pub const MAX_PROBE_COMMAND_ARGS: usize = 16;
/// Maximum probe command argument length.
pub const MAX_PROBE_COMMAND_ARG_LEN: usize = 256;
/// Maximum probe period or timeout in seconds.
pub const MAX_PROBE_SECONDS: u32 = 300;
/// Maximum probe threshold.
pub const MAX_PROBE_THRESHOLD: u32 = 10;

/// Probe handler. Exec commands are bounded and never executed by this contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ProbeHandler {
    /// Bounded argument vector. No shell is invoked.
    Exec { command: Vec<String> },
    /// HTTP GET against a container port.
    HttpGet { path: String, port: u16 },
    /// TCP connect against a container port.
    Tcp { port: u16 },
}

/// Timing and threshold configuration for one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeSpec {
    pub handler: ProbeHandler,
    #[serde(default)]
    pub initial_delay_seconds: u32,
    #[serde(default = "default_period")]
    pub period_seconds: u32,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u32,
    #[serde(default = "default_success")]
    pub success_threshold: u32,
    #[serde(default = "default_failure")]
    pub failure_threshold: u32,
}

fn default_period() -> u32 {
    10
}

fn default_timeout() -> u32 {
    1
}

fn default_success() -> u32 {
    1
}

fn default_failure() -> u32 {
    3
}

impl ProbeSpec {
    /// Validates bounded timing and handler configuration.
    pub fn validate(&self, field: &str) -> Result<()> {
        if self.period_seconds == 0 || self.period_seconds > MAX_PROBE_SECONDS {
            return Err(
                RustoraError::invalid_argument("invalid probe period").with_detail(
                    format!("{field}.periodSeconds"),
                    format!("must be 1..={MAX_PROBE_SECONDS}"),
                ),
            );
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > MAX_PROBE_SECONDS {
            return Err(
                RustoraError::invalid_argument("invalid probe timeout").with_detail(
                    format!("{field}.timeoutSeconds"),
                    format!("must be 1..={MAX_PROBE_SECONDS}"),
                ),
            );
        }
        if self.timeout_seconds > self.period_seconds {
            return Err(
                RustoraError::invalid_argument("invalid probe timeout").with_detail(
                    format!("{field}.timeoutSeconds"),
                    "must be <= periodSeconds",
                ),
            );
        }
        if self.initial_delay_seconds > MAX_PROBE_SECONDS {
            return Err(
                RustoraError::invalid_argument("invalid probe initial delay").with_detail(
                    format!("{field}.initialDelaySeconds"),
                    format!("must be 0..={MAX_PROBE_SECONDS}"),
                ),
            );
        }
        if self.success_threshold == 0 || self.success_threshold > MAX_PROBE_THRESHOLD {
            return Err(
                RustoraError::invalid_argument("invalid probe success threshold").with_detail(
                    format!("{field}.successThreshold"),
                    format!("must be 1..={MAX_PROBE_THRESHOLD}"),
                ),
            );
        }
        if self.failure_threshold == 0 || self.failure_threshold > MAX_PROBE_THRESHOLD {
            return Err(
                RustoraError::invalid_argument("invalid probe failure threshold").with_detail(
                    format!("{field}.failureThreshold"),
                    format!("must be 1..={MAX_PROBE_THRESHOLD}"),
                ),
            );
        }
        match &self.handler {
            ProbeHandler::Exec { command } => {
                if command.is_empty() || command.len() > MAX_PROBE_COMMAND_ARGS {
                    return Err(RustoraError::invalid_argument("invalid probe exec command")
                        .with_detail(
                            format!("{field}.exec.command"),
                            format!("must contain 1..={MAX_PROBE_COMMAND_ARGS} arguments"),
                        ));
                }
                if command.iter().any(|arg| {
                    arg.is_empty()
                        || arg.len() > MAX_PROBE_COMMAND_ARG_LEN
                        || arg.chars().any(char::is_control)
                }) {
                    return Err(RustoraError::invalid_argument("invalid probe exec command")
                        .with_detail(
                            format!("{field}.exec.command"),
                            "arguments must be bounded printable values",
                        ));
                }
            }
            ProbeHandler::HttpGet { path, port } => {
                if *port == 0 {
                    return Err(RustoraError::invalid_argument("invalid probe port")
                        .with_detail(format!("{field}.httpGet.port"), "must be 1..=65535"));
                }
                if path.is_empty() || path.len() > 256 || !path.starts_with('/') {
                    return Err(RustoraError::invalid_argument("invalid probe HTTP path")
                        .with_detail(
                            format!("{field}.httpGet.path"),
                            "must start with '/' and be <= 256 bytes",
                        ));
                }
            }
            ProbeHandler::Tcp { port } => {
                if *port == 0 {
                    return Err(RustoraError::invalid_argument("invalid probe port")
                        .with_detail(format!("{field}.tcp.port"), "must be 1..=65535"));
                }
            }
        }
        Ok(())
    }
}

/// Injected probe result. This is not a live runtime observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeResult {
    Success,
    Failure,
    Unknown,
}

/// Validates an injected probe observation generation.
pub fn validate_probe_observation(observed_generation: u64, generation: u64) -> Result<()> {
    validate_observed_generation(observed_generation, generation)
}

/// Validates a container name used by probe contracts.
pub fn validate_probe_container_name(name: &str) -> Result<()> {
    validate_dns_label(name, "container.name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unbounded_or_inverted_timings() {
        let mut probe = ProbeSpec {
            handler: ProbeHandler::Tcp { port: 8080 },
            initial_delay_seconds: 0,
            period_seconds: 10,
            timeout_seconds: 1,
            success_threshold: 1,
            failure_threshold: 3,
        };
        assert!(probe.validate("livenessProbe").is_ok());
        probe.timeout_seconds = 11;
        assert!(probe.validate("livenessProbe").is_err());
        probe.timeout_seconds = 1;
        probe.handler = ProbeHandler::Exec {
            command: vec!["/bin/true".to_owned(); 17],
        };
        assert!(probe.validate("livenessProbe").is_err());
    }
}
