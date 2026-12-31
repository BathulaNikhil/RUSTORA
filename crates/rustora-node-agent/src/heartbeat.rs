//! Bounded register/heartbeat reconnect loop (`G2D-PRE-09`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustora_core::{
    NodeHeartbeatInput, NodeRegistrationInput, NodeResources, NodeSystemInfo, Result, RetryPolicy,
};

use crate::client::NodeControlPlaneClient;
use crate::config::AgentConfig;

/// How often waits re-check the daemon shutdown flag.
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Runs registration then periodic heartbeats until shutdown.
pub async fn run_liveness_loop(
    client: NodeControlPlaneClient,
    config: AgentConfig,
    node_uid: uuid::Uuid,
    shutting_down: Arc<AtomicBool>,
) -> Result<()> {
    let retry = config.retry_policy.clone();
    register_with_retry(&client, &config, node_uid, &retry, &shutting_down).await?;
    let interval = config.heartbeat_interval();
    while !shutting_down.load(Ordering::Acquire) {
        if sleep_or_shutdown(interval, &shutting_down).await {
            break;
        }
        let heartbeat = heartbeat_payload(node_uid);
        let result = tokio::select! {
            () = wait_for_shutdown(&shutting_down) => break,
            result = client.heartbeat(&heartbeat) => result,
        };
        match result {
            Ok(response) => {
                tracing::info!(
                    phase = response.phase.as_str(),
                    next_heartbeat_secs = response.next_heartbeat_secs,
                    "worker heartbeat accepted"
                );
            }
            Err(err)
                if matches!(
                    err.code(),
                    rustora_core::ErrorCode::Unauthenticated
                        | rustora_core::ErrorCode::PermissionDenied
                ) =>
            {
                tracing::error!(error = %err, "worker heartbeat authentication failed; stopping liveness loop");
                return Err(err);
            }
            Err(err) if err.code() == rustora_core::ErrorCode::NotFound => {
                tracing::warn!("node missing on heartbeat; re-registering");
                register_with_retry(&client, &config, node_uid, &retry, &shutting_down).await?;
            }
            Err(err)
                if err.code() == rustora_core::ErrorCode::Conflict
                    && err.message().to_ascii_lowercase().contains("revoked") =>
            {
                tracing::error!(error = %err, "node is revoked; stopping liveness loop");
                return Err(err);
            }
            Err(err) => {
                tracing::warn!(error = %err, "transient heartbeat failure; will retry");
            }
        }
    }
    Ok(())
}

/// Registers with bounded backoff. `max_attempts` bounds one backoff burst; when a burst is
/// exhausted by transient failures the worker waits one heartbeat interval and starts another,
/// so a control-plane outage longer than the burst does not end node liveness permanently.
/// Rejections that retrying cannot fix end the loop immediately.
async fn register_with_retry(
    client: &NodeControlPlaneClient,
    config: &AgentConfig,
    node_uid: uuid::Uuid,
    retry: &RetryPolicy,
    shutting_down: &AtomicBool,
) -> Result<()> {
    let mut attempt = 0;
    loop {
        if shutting_down.load(Ordering::Acquire) {
            return Ok(());
        }
        let registration = registration_payload(config, node_uid);
        let result = tokio::select! {
            () = wait_for_shutdown(shutting_down) => return Ok(()),
            result = client.register(&registration) => result,
        };
        match result {
            Ok((status, node)) => {
                tracing::info!(
                    status,
                    phase = node.status.as_ref().map_or("none", |s| s.phase.as_str()),
                    "worker registration accepted"
                );
                return Ok(());
            }
            Err(err)
                if matches!(
                    err.code(),
                    rustora_core::ErrorCode::Unauthenticated
                        | rustora_core::ErrorCode::PermissionDenied
                        | rustora_core::ErrorCode::Conflict
                        | rustora_core::ErrorCode::InvalidArgument
                ) =>
            {
                return Err(err);
            }
            Err(err) => {
                attempt += 1;
                let delay = if attempt >= retry.max_attempts {
                    tracing::warn!(
                        attempts = attempt,
                        error = %err,
                        "registration retries exhausted; waiting one heartbeat interval"
                    );
                    attempt = 0;
                    config.heartbeat_interval()
                } else {
                    tracing::warn!(attempt, error = %err, "registration failed; retrying");
                    backoff(retry, attempt)
                };
                if sleep_or_shutdown(delay, shutting_down).await {
                    return Ok(());
                }
            }
        }
    }
}

/// Resolves once daemon shutdown has been requested.
async fn wait_for_shutdown(shutting_down: &AtomicBool) {
    while !shutting_down.load(Ordering::Acquire) {
        tokio::time::sleep(SHUTDOWN_POLL_INTERVAL).await;
    }
}

/// Sleeps for `delay`, returning `true` early if shutdown is requested.
async fn sleep_or_shutdown(delay: Duration, shutting_down: &AtomicBool) -> bool {
    tokio::select! {
        () = wait_for_shutdown(shutting_down) => true,
        () = tokio::time::sleep(delay) => false,
    }
}

fn backoff(retry: &RetryPolicy, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1);
    let millis = retry
        .initial_backoff_ms
        .saturating_mul(u64::from(retry.multiplier).saturating_pow(shift))
        .min(retry.max_backoff_ms);
    Duration::from_millis(millis)
}

fn placeholder_resources() -> NodeResources {
    NodeResources {
        cpu_millicores: 1,
        memory_bytes: 1,
        ephemeral_storage_bytes: 1,
        max_pods: 1,
    }
}

fn placeholder_system_info() -> NodeSystemInfo {
    NodeSystemInfo {
        os: std::env::consts::OS.to_owned(),
        architecture: std::env::consts::ARCH.to_owned(),
        kernel_version: "unreported".to_owned(),
        cgroup_version: "unreported".to_owned(),
        runtime_name: "unreported".to_owned(),
        runtime_version: "unreported".to_owned(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

fn registration_payload(config: &AgentConfig, node_uid: uuid::Uuid) -> NodeRegistrationInput {
    NodeRegistrationInput {
        node_uid,
        labels: config.labels.clone(),
        annotations: BTreeMap::default(),
        system_info: placeholder_system_info(),
        capacity: placeholder_resources(),
        allocatable: placeholder_resources(),
        conditions: Vec::new(),
    }
}

fn heartbeat_payload(node_uid: uuid::Uuid) -> NodeHeartbeatInput {
    NodeHeartbeatInput {
        node_uid,
        capacity: placeholder_resources(),
        allocatable: placeholder_resources(),
        conditions: Vec::new(),
        running_containers: 0,
    }
}
