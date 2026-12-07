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

/// Client certificate authentication mode for a `rustls` server listener (`ADR-025`).
///
/// Optional client authentication does **not** mean optional certificate verification:
/// a presented client certificate is always chain-verified against the configured client CA trust
/// store. Invalid presented certificates must fail the TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCertMode {
    /// Every peer must present a client certificate that verifies against `client_ca_path`.
    Required,
    /// Peers may omit a client certificate. If a certificate is presented, it must verify.
    ///
    /// Approved Gate 2C.5 shared HTTPS listener mode (`PROPOSAL-2C5-TLS-01`).
    OptionalVerified,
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
    /// Explicit client-certificate mode for HTTPS listeners.
    ///
    /// When `None`:
    /// - no `client_ca_path` → no client authentication
    /// - `client_ca_path` set → [`ClientCertMode::Required`] (Phase 1 backward-compatible default)
    ///
    /// Control-plane shared HTTPS with a client CA must set
    /// [`ClientCertMode::OptionalVerified`] (`ADR-025`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_mode: Option<ClientCertMode>,
}

impl TlsConfig {
    /// Resolves the effective client-certificate mode for server TLS construction.
    pub fn effective_client_cert_mode(&self) -> Result<Option<ClientCertMode>> {
        match (self.client_ca_path.as_ref(), self.client_cert_mode) {
            (None, None) => Ok(None),
            (None, Some(mode)) => Err(RustoraError::invalid_argument(
                "tls.client_ca_path is required when tls.client_cert_mode is set",
            )
            .with_detail(
                "client_cert_mode",
                format!("{mode:?} requires a non-empty client CA trust store path"),
            )),
            (Some(path), None) if path.as_os_str().is_empty() => Err(
                RustoraError::invalid_argument("tls.client_ca_path must not be empty")
                    .with_detail("client_ca_path", "empty path"),
            ),
            (Some(_), None) => Ok(Some(ClientCertMode::Required)),
            (Some(path), Some(_)) if path.as_os_str().is_empty() => Err(
                RustoraError::invalid_argument("tls.client_ca_path must not be empty")
                    .with_detail("client_ca_path", "empty path"),
            ),
            (Some(_), Some(mode)) => Ok(Some(mode)),
        }
    }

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

        if let Err(err) = self.effective_client_cert_mode() {
            for detail in err.details() {
                details.push(ErrorDetail::new(
                    format!("{field_prefix}.{}", detail.field),
                    detail.reason.clone(),
                ));
            }
            if err.details().is_empty() {
                details.push(ErrorDetail::new(
                    format!("{field_prefix}.client_cert_mode"),
                    err.message().to_owned(),
                ));
            }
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
            client_cert_mode: None,
        };
        assert!(cfg.validate().is_ok());
        assert_eq!(
            cfg.tls.effective_client_cert_mode().ok(),
            Some(Some(ClientCertMode::Required))
        );
    }

    #[test]
    fn optional_verified_requires_client_ca_path() {
        let mut cfg = ServiceConfig::local_default("rustora-control-plane", 8443);
        cfg.tls = TlsConfig {
            enabled: true,
            cert_path: Some(PathBuf::from("/etc/rustora/tls/server.crt")),
            key_path: Some(PathBuf::from("/etc/rustora/tls/server.key")),
            client_ca_path: None,
            client_cert_mode: Some(ClientCertMode::OptionalVerified),
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn optional_verified_with_client_ca_validates() {
        let mut cfg = ServiceConfig::local_default("rustora-control-plane", 8443);
        cfg.tls = TlsConfig {
            enabled: true,
            cert_path: Some(PathBuf::from("/etc/rustora/tls/server.crt")),
            key_path: Some(PathBuf::from("/etc/rustora/tls/server.key")),
            client_ca_path: Some(PathBuf::from("/etc/rustora/tls/client-cas.crt")),
            client_cert_mode: Some(ClientCertMode::OptionalVerified),
        };
        assert!(cfg.validate().is_ok());
        assert_eq!(
            cfg.tls.effective_client_cert_mode().ok(),
            Some(Some(ClientCertMode::OptionalVerified))
        );
    }
}
