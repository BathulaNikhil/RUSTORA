//! mTLS HTTPS client for Gate 2D register and heartbeat. Never talks to etcd.

use std::path::Path;
use std::time::Duration;

use reqwest::{Client, StatusCode};
use rustora_core::{
    Node, NodeHeartbeatInput, NodeHeartbeatResponse, NodeRegistrationInput, Result, RustoraError,
};
use rustora_security::build_client_tls_config;

/// Authenticated control-plane client bound to one worker identity.
#[derive(Debug, Clone)]
pub struct NodeControlPlaneClient {
    http: Client,
    base_url: String,
    node_name: String,
}

impl NodeControlPlaneClient {
    /// Builds an mTLS client from PEM files. The worker never receives etcd credentials.
    pub fn from_pem_files(
        base_url: impl Into<String>,
        node_name: impl Into<String>,
        ca_cert_path: &Path,
        cert_path: &Path,
        key_path: &Path,
        timeout: Duration,
    ) -> Result<Self> {
        let tls = build_client_tls_config(ca_cert_path, Some(cert_path), Some(key_path))?;
        let http = Client::builder()
            .use_preconfigured_tls((*tls).clone())
            .timeout(timeout)
            .https_only(true)
            .build()
            .map_err(|_| RustoraError::internal("failed to build worker HTTPS client"))?;
        Ok(Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            node_name: node_name.into(),
        })
    }

    /// Registers or reconnects this node.
    pub async fn register(&self, input: &NodeRegistrationInput) -> Result<(u16, Node)> {
        let url = format!(
            "{}/api/v1alpha1/nodes/{}/register",
            self.base_url, self.node_name
        );
        let response = self
            .http
            .put(url)
            .json(input)
            .send()
            .await
            .map_err(|_| RustoraError::unavailable("node registration request failed"))?;
        let status = response.status();
        if status == StatusCode::CREATED || status == StatusCode::OK {
            let node = response.json::<Node>().await.map_err(|_| {
                RustoraError::internal("node registration response was not a Node object")
            })?;
            return Ok((status.as_u16(), node));
        }
        Err(map_status_with_body(status, "registration", response).await)
    }

    /// Submits a heartbeat for this node.
    pub async fn heartbeat(&self, input: &NodeHeartbeatInput) -> Result<NodeHeartbeatResponse> {
        let url = format!(
            "{}/api/v1alpha1/nodes/{}/heartbeat",
            self.base_url, self.node_name
        );
        let response = self
            .http
            .post(url)
            .json(input)
            .send()
            .await
            .map_err(|_| RustoraError::unavailable("node heartbeat request failed"))?;
        let status = response.status();
        if status == StatusCode::OK {
            return response.json::<NodeHeartbeatResponse>().await.map_err(|_| {
                RustoraError::internal("node heartbeat response was not a NodeHeartbeatResponse")
            });
        }
        Err(map_status_with_body(status, "heartbeat", response).await)
    }
}

async fn map_status_with_body(
    status: StatusCode,
    op: &str,
    response: reqwest::Response,
) -> RustoraError {
    let body = response.text().await.unwrap_or_default();
    if status.as_u16() == 409 && body.to_ascii_lowercase().contains("revoked") {
        return RustoraError::conflict("node is revoked");
    }
    // The server reports exhausted CAS retries as 409; unlike an identity conflict it is retryable.
    if status.as_u16() == 409 && body.contains("concurrent update") {
        return RustoraError::unavailable(format!("{op} conflicted with a concurrent update"));
    }
    map_status(status, op)
}

fn map_status(status: StatusCode, op: &str) -> RustoraError {
    match status.as_u16() {
        400 => RustoraError::invalid_argument(format!("{op} rejected as invalid")),
        401 => RustoraError::unauthenticated(format!("{op} authentication failed")),
        403 => RustoraError::permission_denied(format!("{op} authorization failed")),
        404 => RustoraError::not_found(format!("{op} target node was not found")),
        409 => RustoraError::conflict(format!("{op} conflicted with current node state")),
        503 => RustoraError::unavailable(format!("{op} control plane unavailable")),
        _ => RustoraError::internal(format!("{op} failed with HTTP {}", status.as_u16())),
    }
}
