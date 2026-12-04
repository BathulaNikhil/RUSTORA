//! Shared typed configuration and fail-fast validation primitives (`ADR-015`).

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{ErrorDetail, Result, RustoraError};

/// Structured log output format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Structured JSON logs (default for production environments).
    #[default]
    Json,
    /// Human-readable compact logs for local development.
    Pretty,
}

/// Network bind configuration for HTTP or gRPC listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindConfig {
    pub address: SocketAddr,
}

impl BindConfig {
    pub fn validate(&self, field_prefix: &str) -> Result<()> {
        if self.address.port() == 0 {
            return Err(
                RustoraError::invalid_argument("invalid bind configuration").with_detail(
                    format!("{field_prefix}.address"),
                    "explicit non-zero port is required for service configuration",
                ),
            );
        }
        Ok(())
    }
}

/// TLS configuration paths for encrypted transport / mTLS boundaries.
///
/// Key material itself is never embedded in configuration structs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfig {
    pub enabled: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub client_ca_path: Option<PathBuf>,
}

impl TlsConfig {
    pub fn validate(&self, field_prefix: &str) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }

        let mut details = Vec::new();
        if self
            .cert_path
            .as_ref()
            .is_none_or(|p| p.as_os_str().is_empty())
        {
            details.push(ErrorDetail::new(
                format!("{field_prefix}.cert_path"),
                "required when TLS is enabled",
            ));
        }
        if self
            .key_path
            .as_ref()
            .is_none_or(|p| p.as_os_str().is_empty())
        {
            details.push(ErrorDetail::new(
                format!("{field_prefix}.key_path"),
                "required when TLS is enabled",
            ));
        }

        if details.is_empty() {
            Ok(())
        } else {
            Err(RustoraError::invalid_argument("invalid TLS configuration").with_details(details))
        }
    }
}

/// Baseline configuration shared by RUSTORA network services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub service_name: String,
    pub http_bind: BindConfig,
    pub log_format: LogFormat,
    pub log_filter: String,
    pub request_timeout_secs: u64,
    pub tls: TlsConfig,
}

impl ServiceConfig {
    /// Constructs a safe local loopback default configuration for a named service.
    pub fn local_default(service_name: impl Into<String>, port: u16) -> Self {
        Self {
            service_name: service_name.into(),
            http_bind: BindConfig {
                address: SocketAddr::from(([127, 0, 0, 1], port)),
            },
            log_format: LogFormat::Json,
            log_filter: "info,rustora=debug".to_owned(),
            request_timeout_secs: 30,
            tls: TlsConfig::default(),
        }
    }

    /// Validates all configuration invariants before a service starts accepting traffic.
    pub fn validate(&self) -> Result<()> {
        if self.service_name.trim().is_empty() {
            return Err(
                RustoraError::invalid_argument("invalid service configuration")
                    .with_detail("service_name", "must not be empty"),
            );
        }
        if self.request_timeout_secs == 0 || self.request_timeout_secs > 3600 {
            return Err(
                RustoraError::invalid_argument("invalid service configuration")
                    .with_detail("request_timeout_secs", "must be between 1 and 3600 seconds"),
            );
        }
        self.http_bind.validate("http_bind")?;
        self.tls.validate("tls")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_service_config_is_valid() {
        let cfg = ServiceConfig::local_default("rustora-control-plane", 8080);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn zero_port_is_rejected() {
        let cfg = ServiceConfig::local_default("rustora-control-plane", 0);
        let err = cfg.validate();
        assert!(err.is_err());
    }

    #[test]
    fn enabled_tls_requires_cert_and_key_paths() {
        let mut cfg = ServiceConfig::local_default("rustora-control-plane", 8443);
        cfg.tls.enabled = true;
        let result = cfg.validate();
        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.details().len(), 2);
        }
    }

    #[test]
    fn enabled_tls_with_paths_validates() {
        let mut cfg = ServiceConfig::local_default("rustora-control-plane", 8443);
        cfg.tls = TlsConfig {
            enabled: true,
            cert_path: Some(PathBuf::from("/etc/rustora/tls/server.crt")),
            key_path: Some(PathBuf::from("/etc/rustora/tls/server.key")),
            client_ca_path: Some(PathBuf::from("/etc/rustora/tls/ca.crt")),
        };
        assert!(cfg.validate().is_ok());
    }
}
