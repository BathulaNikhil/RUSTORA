//! Gate 2E tests against a real containerd.
//!
//! They need the isolated daemon of `deploy/phase2-linux-test/start-isolated-containerd.sh`,
//! root, and `RUSTORA_TEST_CRI_SOCKET`. The production setting `RUSTORA_CRI_SOCKET` is ignored,
//! so it can never select the runtime that these tests change.

#![cfg(unix)]

use std::env;
use std::error::Error;
use std::hash::{BuildHasher, RandomState};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;

use rustora_adapters::{
    ContainerId, ContainerRuntimeAdapter, ContainerdRuntimeAdapter, DegradedReason, ImageId,
    ImageRemovalAuthorization, ImageSpec, PodSandboxSpec, PullVerification, RuntimeConfig,
    RuntimeError, RuntimeState, SandboxId, SandboxIdentity, SandboxNetwork, SandboxState,
    VersionSupport,
};

/// The only socket that the harness creates and that these tests accept.
const TEST_SOCKET: &str = "/run/rustora-g2e/containerd.sock";

fn test_socket() -> Result<PathBuf, Box<dyn Error>> {
    match env::var("RUSTORA_TEST_CRI_SOCKET") {
        Ok(socket) if socket == TEST_SOCKET => Ok(PathBuf::from(socket)),
        Ok(other) => Err(format!(
            "RUSTORA_TEST_CRI_SOCKET is {other}, but only {TEST_SOCKET} is allowed"
        )
        .into()),
        Err(_) => Err(format!("RUSTORA_TEST_CRI_SOCKET={TEST_SOCKET} is required").into()),
    }
}

fn connect_adapter() -> Result<ContainerdRuntimeAdapter, Box<dyn Error>> {
    Ok(ContainerdRuntimeAdapter::connect(RuntimeConfig {
        socket_path: test_socket()?,
        pull_timeout: Duration::from_mins(3),
        max_concurrent_operations: 4,
        ..RuntimeConfig::for_node("gate2e-test")
    })?)
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_discovery_reports_version_and_degraded_network()
-> Result<(), Box<dyn Error>> {
    let socket = std::fs::symlink_metadata(test_socket()?)?;
    println!("socket uid={} mode={:o}", socket.uid(), socket.mode());
    assert_eq!((socket.uid(), socket.mode() & 0o7777), (0, 0o660));

    let adapter = connect_adapter()?;
    let probe = adapter.probe().await?;
    println!("probe={probe:#?}");
    // The harness has no network plugin. Everything else works.
    assert_eq!(
        probe.state,
        RuntimeState::Degraded {
            reasons: vec![DegradedReason::NetworkNotReady]
        }
    );
    assert!(probe.runtime_ready && !probe.network_ready);
    assert!(probe.calls.iter().all(|call| call.error.is_none()));
    assert_eq!(probe.calls.len(), 2);

    let version = probe.version.ok_or("the probe has no version")?;
    assert_eq!(version.runtime_name, "containerd");
    assert_eq!(version.runtime_api_version, "v1");
    assert_ne!(version.runtime_version, "");
    assert_eq!(version.support, VersionSupport::WithinBaseline);

    let capabilities = adapter.capabilities().await?;
    println!("capabilities={capabilities:#?}");
    assert_eq!(capabilities.version, version);
    adapter.shutdown().await?;
    Ok(())
}

/// An ID that no object has.
fn random_id() -> String {
    [0_u8, 1, 2, 3]
        .map(|part| format!("{:016x}", RandomState::new().hash_one(part)))
        .concat()
}

/// Waits for the lines of the daemon's own log that name this object. The adapter does not pass
/// on the runtime's text for a missing object, so this is the only place to see it.
async fn daemon_log_about(id: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let version = env::var("RUSTORA_G2E_VERSION")?;
    let path = format!("/var/lib/rustora-g2e-containerd/v{version}/containerd.log");
    for _ in 0..20 {
        let log = std::fs::read(&path)?;
        let lines: Vec<_> = String::from_utf8_lossy(&log)
            .lines()
            .filter(|line| line.contains(id) && line.contains("level=error"))
            .map(str::to_owned)
            .collect();
        if !lines.is_empty() {
            return Ok(lines);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("{path} has no error about {id}").into())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_lists_are_empty_and_unknown_id_is_not_found() -> Result<(), Box<dyn Error>>
{
    let adapter = connect_adapter()?;
    println!(
        "runtime_version={}",
        adapter.version().await?.runtime_version
    );
    let sandbox = SandboxId::new(random_id())?;
    let container = ContainerId::new(random_id())?;

    let sandboxes = adapter.list_pod_sandboxes().await?;
    let containers = adapter.list_containers(None).await?;
    let in_sandbox = adapter.list_containers(Some(&sandbox)).await?;
    println!("sandboxes={sandboxes:?} containers={containers:?} in_unknown_sandbox={in_sandbox:?}");
    assert!(sandboxes.is_empty() && containers.is_empty() && in_sandbox.is_empty());

    let no_sandbox = adapter.pod_sandbox_status(&sandbox).await;
    let no_container = adapter.container_status(&container).await;
    println!("sandbox_status={no_sandbox:?}\ncontainer_status={no_container:?}");
    for (id, error) in [
        (sandbox.to_string(), no_sandbox.err()),
        (container.to_string(), no_container.err()),
    ] {
        assert_eq!(error, Some(RuntimeError::NotFound { object: id.clone() }));
        let lines = daemon_log_about(&id).await?;
        println!("daemon_log={lines:#?}");
        assert!(lines.iter().all(|line| line.contains("code = NotFound")));
    }
    adapter.shutdown().await?;
    Ok(())
}

/// Dedicated Gate 2E image. Do not use or delete the CRI sandbox image.
const TEST_IMAGE: &str = "docker.io/library/busybox:1.36.1";

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_version_status_and_image_lifecycle() -> Result<(), Box<dyn Error>> {
    let adapter = connect_adapter()?;
    let version = adapter.version().await?;
    println!(
        "cri_version runtime_name={} runtime_version={} runtime_api_version={}",
        version.runtime_name, version.runtime_version, version.runtime_api_version
    );
    assert_eq!(version.runtime_name, "containerd");
    assert_ne!(version.runtime_version, "");
    let status = adapter.runtime_status().await?;
    println!(
        "cri_status runtime_ready={} network_ready={} handlers={:?}",
        status.runtime_ready, status.network_ready, status.handlers
    );
    assert!(status.runtime_ready, "runtime must report RuntimeReady");
    assert!(adapter.probe().await?.runtime_ready);
    let caps = adapter.capabilities().await?;
    assert_eq!(caps.version.runtime_name, "containerd");

    let listed_before = adapter.list_images().await?;
    println!("images_before={}", listed_before.len());
    let pulled = adapter.pull_image(&ImageSpec::new(TEST_IMAGE)).await?;
    println!("pulled={pulled:?}");
    let duplicate = adapter.pull_image(&ImageSpec::new(TEST_IMAGE)).await?;
    assert_eq!(duplicate.id, pulled.id);
    let inspected = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await?;
    println!(
        "inspected id={} tags={:?} digests={:?} size={} pinned={}",
        inspected.id,
        inspected.repo_tags,
        inspected.repo_digests,
        inspected.size_bytes,
        inspected.pinned
    );
    assert_eq!(inspected.id, pulled.id.as_str());
    let listed_after = adapter.list_images().await?;
    assert!(listed_after.iter().any(|image| image.id == inspected.id));

    remove_test_image(&adapter, &pulled.id).await?;
    let missing = adapter
        .inspect_image(&ImageSpec::new(TEST_IMAGE))
        .await
        .err()
        .ok_or("expected image removal")?;
    assert!(matches!(missing, RuntimeError::ImageNotFound { .. }));
    adapter.shutdown().await?;
    Ok(())
}

/// Removes the test image and accepts that its other names go too.
async fn remove_test_image(
    adapter: &ContainerdRuntimeAdapter,
    id: &ImageId,
) -> Result<(), Box<dyn Error>> {
    let authorization =
        ImageRemovalAuthorization::new(id.clone(), "gate2e-test", "cleanup of the test image")?
            .accepting_other_references();
    adapter
        .remove_image(&ImageSpec::new(TEST_IMAGE), authorization)
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_concurrent_pulls_and_shutdown_in_flight() -> Result<(), Box<dyn Error>> {
    let adapter = connect_adapter()?;
    let image = ImageSpec::new(TEST_IMAGE);
    let (first, second) = tokio::join!(adapter.pull_image(&image), adapter.pull_image(&image));
    let first = first?;
    assert_eq!(second?.id, first.id);

    let in_flight = adapter.pull_image(&image);
    adapter.shutdown().await?;
    let after = in_flight.await;
    println!("in_flight_after_shutdown={after:?}");
    // Recreate a live adapter solely to clean the dedicated test image.
    let cleaner = connect_adapter()?;
    remove_test_image(&cleaner, &first.id).await?;
    cleaner.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_pull_by_tag_inspect_list_remove() -> Result<(), Box<dyn Error>> {
    let adapter = connect_adapter()?;
    let pulled = adapter.pull_image(&ImageSpec::new(TEST_IMAGE)).await?;
    println!("pulled={pulled:?}");
    assert_eq!(pulled.verification, PullVerification::TagOnly);
    assert_eq!(pulled.reference, TEST_IMAGE);
    let inspected = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await?;
    println!("inspected={inspected:?}");
    assert_eq!(inspected.id, pulled.id.as_str());
    assert!(
        adapter
            .list_images()
            .await?
            .iter()
            .any(|image| image.id == inspected.id)
    );

    // Without accepting the other names, the digest reference is lost, so it is refused.
    let strict =
        ImageRemovalAuthorization::new(pulled.id.clone(), "gate2e-test", "strict removal")?;
    let refused = adapter
        .remove_image(&ImageSpec::new(TEST_IMAGE), strict)
        .await;
    println!("strict_removal={refused:?}");
    assert!(matches!(
        refused,
        Err(RuntimeError::ImageRemovalRefused { .. })
    ));
    assert_eq!(
        adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await?.id,
        inspected.id
    );

    remove_test_image(&adapter, &pulled.id).await?;
    // Removing it again is a success, because it is absent.
    remove_test_image(&adapter, &pulled.id).await?;
    assert!(matches!(
        adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await,
        Err(RuntimeError::ImageNotFound { .. })
    ));
    adapter.shutdown().await?;
    Ok(())
}

/// The digest of the test image, learned from a tag pull that is then removed.
async fn test_image_digest(
    adapter: &ContainerdRuntimeAdapter,
) -> Result<(String, ImageId), Box<dyn Error>> {
    let pulled = adapter.pull_image(&ImageSpec::new(TEST_IMAGE)).await?;
    let inspected = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await?;
    let digest = inspected
        .repo_digests
        .iter()
        .find_map(|entry| entry.rsplit_once('@').map(|(_, digest)| digest.to_owned()))
        .ok_or("the pulled image has no repository digest")?;
    remove_test_image(adapter, &pulled.id).await?;
    Ok((digest, pulled.id))
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_pull_by_digest() -> Result<(), Box<dyn Error>> {
    let adapter = connect_adapter()?;
    let (digest, _) = test_image_digest(&adapter).await?;
    println!("digest={digest}");
    let reference = format!("docker.io/library/busybox@{digest}");
    let pulled = adapter.pull_image(&ImageSpec::new(&reference)).await?;
    println!("pulled={pulled:?}");
    assert_eq!(pulled.verification, PullVerification::Digest);
    let inspected = adapter.inspect_image(&ImageSpec::new(&reference)).await?;
    assert_eq!(inspected.id, pulled.id.as_str());
    assert!(
        inspected
            .repo_digests
            .iter()
            .any(|entry| entry.ends_with(&format!("@{digest}")))
    );
    let authorization = ImageRemovalAuthorization::new(
        pulled.id.clone(),
        "gate2e-test",
        "cleanup of the digest pull",
    )?
    .accepting_other_references();
    adapter
        .remove_image(&ImageSpec::new(&reference), authorization)
        .await?;
    adapter.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_wrong_digest_fails() -> Result<(), Box<dyn Error>> {
    let adapter = connect_adapter()?;
    let wrong = format!("sha256:{}", "0".repeat(64));
    let reference = format!("docker.io/library/busybox@{wrong}");
    let result = adapter.pull_image(&ImageSpec::new(&reference)).await;
    println!("wrong_digest={result:?}");
    // Captured on both versions: containerd answers `NotFound` for a digest that is not there.
    assert_eq!(
        result,
        Err(RuntimeError::ImageNotFound {
            image: reference.clone()
        })
    );
    // Nothing may be left under that reference.
    let left = adapter.inspect_image(&ImageSpec::new(&reference)).await;
    println!("after_wrong_digest={left:?}");
    assert!(matches!(left, Err(RuntimeError::ImageNotFound { .. })));
    adapter.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_cancel_pull_in_flight() -> Result<(), Box<dyn Error>> {
    let adapter = connect_adapter()?;
    // A cached image could make the pull finish at once. Remove it first.
    if let Ok(existing) = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await {
        remove_test_image(&adapter, &ImageId::new(existing.id)?).await?;
    }
    // Prove that the image is not there, so a finished pull cannot be mistaken for a cancel.
    let before = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await;
    assert!(matches!(before, Err(RuntimeError::ImageNotFound { .. })));

    let image = ImageSpec::new(TEST_IMAGE);
    let pull = adapter.pull_image(&image);
    tokio::pin!(pull);
    // A pull that is already finished was not in flight. Wait a little, but not for the end.
    let early = tokio::time::timeout(Duration::from_millis(20), &mut pull).await;
    println!("finished_within_20ms={}", early.is_ok());
    if early.is_ok() {
        return Err("the pull finished before it could be cancelled".into());
    }
    adapter.shutdown().await?;
    let after = pull.await;
    println!("cancelled_pull={after:?}");
    assert_eq!(after, Err(RuntimeError::Cancelled));

    let cleaner = connect_adapter()?;
    if let Ok(inspected) = cleaner.inspect_image(&ImageSpec::new(TEST_IMAGE)).await {
        let id = ImageId::new(inspected.id)?;
        remove_test_image(&cleaner, &id).await?;
    }
    cleaner.shutdown().await?;
    Ok(())
}

/// Records the real text of failed pulls. The adapter classifies pulls by this text.
#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_pull_error_texts() -> Result<(), Box<dyn Error>> {
    let adapter = connect_adapter()?;
    println!(
        "runtime_version={}",
        adapter.version().await?.runtime_version
    );
    for reference in [
        "docker.io/library/rustora-g2e-missing-repository:1",
        "docker.io/library/busybox:rustora-g2e-no-such-tag",
        "rustora-g2e-unknown-host.invalid/app:1",
    ] {
        let result = adapter.pull_image(&ImageSpec::new(reference)).await;
        println!("pull {reference} -> {result:?}");
        // A missing tag is `NotFound`. The other two are pull failures.
        let expected = if reference.contains("no-such-tag") {
            "image_not_found"
        } else {
            "image_pull_failed"
        };
        assert_eq!(
            result.as_ref().err().map(RuntimeError::category),
            Some(expected),
            "{reference}"
        );
        let left = adapter.inspect_image(&ImageSpec::new(reference)).await;
        assert!(
            matches!(left, Err(RuntimeError::ImageNotFound { .. })),
            "{reference}: {left:?}"
        );
    }
    adapter.shutdown().await?;
    Ok(())
}

const PAUSE_IMAGE: &str = "registry.k8s.io/pause:3.10";

fn sandbox_adapter() -> Result<ContainerdRuntimeAdapter, Box<dyn Error>> {
    Ok(ContainerdRuntimeAdapter::connect(RuntimeConfig {
        socket_path: test_socket()?,
        pull_timeout: Duration::from_mins(3),
        log_root: PathBuf::from("/tmp/rustora-g2e-wp4-logs"),
        max_concurrent_operations: 4,
        ..RuntimeConfig::for_node("gate2e-test")
    })?)
}

fn host_spec(attempt: u32) -> PodSandboxSpec {
    let mut spec = PodSandboxSpec::new(
        SandboxIdentity {
            namespace: "gate2e".to_owned(),
            name: "host-net".to_owned(),
            uid: "7c9e6679-7425-40de-944b-e07fc1f90ae7".to_owned(),
            attempt,
        },
        1,
        "host-net",
    );
    spec.network = SandboxNetwork::HostNetwork;
    spec
}

async fn ensure_pause(adapter: &ContainerdRuntimeAdapter) -> Result<(), Box<dyn Error>> {
    if adapter
        .inspect_image(&ImageSpec::new(PAUSE_IMAGE))
        .await
        .is_err()
    {
        let pulled = adapter.pull_image(&ImageSpec::new(PAUSE_IMAGE)).await?;
        println!("pulled pause id={}", pulled.id);
    }
    Ok(())
}

async fn remove_leftovers(adapter: &ContainerdRuntimeAdapter) -> Result<(), Box<dyn Error>> {
    for sandbox in adapter.list_pod_sandboxes().await? {
        adapter.stop_pod_sandbox(&sandbox.id).await?;
        adapter.remove_pod_sandbox(&sandbox.id).await?;
    }
    Ok(())
}

fn ctr_labels(id: &str) -> Result<String, Box<dyn Error>> {
    for version in ["1.7.24", "2.0.15"] {
        let ctr = format!("/var/lib/rustora-g2e-containerd/v{version}/bin/ctr");
        if !std::path::Path::new(&ctr).exists() {
            continue;
        }
        let output = std::process::Command::new(&ctr)
            .args([
                "--address",
                TEST_SOCKET,
                "-n",
                "k8s.io",
                "containers",
                "info",
                id,
            ])
            .output()?;
        if output.status.success() {
            return Ok(String::from_utf8(output.stdout)?);
        }
    }
    Err("ctr could not read the sandbox labels".into())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_host_network_sandbox_lifecycle() -> Result<(), Box<dyn Error>> {
    let adapter = sandbox_adapter()?;
    remove_leftovers(&adapter).await?;
    ensure_pause(&adapter).await?;
    let spec = host_spec(1);
    let id = adapter.run_pod_sandbox(&spec).await?;
    println!("sandbox id={id}");
    let status = adapter.pod_sandbox_status(&id).await?;
    println!("status={status:?}");
    assert_eq!(status.identity, spec.identity);
    assert_eq!(status.state, Some(SandboxState::Ready));
    let listed = adapter.list_pod_sandboxes().await?;
    assert!(listed.iter().any(|item| item.id == id));

    let info = ctr_labels(id.as_str())?;
    // `ctr` prints the labels as JSON. Each pair must be exactly this.
    let expected = [
        ("io.rustora.managed", "true"),
        ("io.rustora.node", "gate2e-test"),
        ("io.rustora.namespace", "gate2e"),
        ("io.rustora.workload.name", "host-net"),
        (
            "io.rustora.workload.uid",
            "7c9e6679-7425-40de-944b-e07fc1f90ae7",
        ),
        ("io.rustora.workload.generation", "1"),
    ];
    for (key, value) in expected {
        let pair = format!("\"{key}\": \"{value}\"");
        println!("label {pair}");
        assert!(info.contains(&pair), "missing {pair}");
    }
    assert!(!info.contains("io.rustora.container.name"));
    assert!(!info.contains("io.rustora.generation"));

    let log_dir = PathBuf::from("/tmp/rustora-g2e-wp4-logs")
        .join(&spec.identity.uid)
        .join(spec.identity.attempt.to_string());
    let mode = std::fs::symlink_metadata(&log_dir)?.mode() & 0o777;
    println!("log_dir={} mode={mode:o}", log_dir.display());
    assert_eq!(mode, 0o750);

    adapter.stop_pod_sandbox(&id).await?;
    let stopped = adapter.pod_sandbox_status(&id).await?;
    println!("stopped={stopped:?}");
    assert_eq!(stopped.state, Some(SandboxState::NotReady));
    adapter.remove_pod_sandbox(&id).await?;
    adapter.remove_pod_sandbox(&id).await?;
    assert!(matches!(
        adapter.pod_sandbox_status(&id).await,
        Err(RuntimeError::NotFound { .. })
    ));
    remove_leftovers(&adapter).await?;
    let _ = std::fs::remove_dir_all("/tmp/rustora-g2e-wp4-logs");
    adapter.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_pod_network_fails_without_cni() -> Result<(), Box<dyn Error>> {
    let adapter = sandbox_adapter()?;
    remove_leftovers(&adapter).await?;
    let spec = PodSandboxSpec::new(
        SandboxIdentity {
            namespace: "gate2e".to_owned(),
            name: "pod-net".to_owned(),
            uid: "7c9e6679-7425-40de-944b-e07fc1f90ae7".to_owned(),
            attempt: 2,
        },
        1,
        "pod-net",
    );
    let error = adapter
        .run_pod_sandbox(&spec)
        .await
        .err()
        .ok_or("pod network sandbox was created")?;
    println!("pod network error={error:?}");
    assert!(matches!(error, RuntimeError::NetworkNotReady { .. }));
    assert_eq!(adapter.list_pod_sandboxes().await?, Vec::new());
    adapter.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated containerd of the Gate 2E harness"]
async fn real_containerd_duplicate_sandbox_is_already_exists() -> Result<(), Box<dyn Error>> {
    let adapter = sandbox_adapter()?;
    remove_leftovers(&adapter).await?;
    ensure_pause(&adapter).await?;
    let spec = host_spec(3);
    let id = adapter.run_pod_sandbox(&spec).await?;
    println!("sandbox id={id}");
    let error = adapter
        .run_pod_sandbox(&spec)
        .await
        .err()
        .ok_or("duplicate create succeeded")?;
    println!("duplicate={error:?}");
    assert_eq!(
        error,
        RuntimeError::AlreadyExists {
            object: "pod sandbox".to_owned(),
            existing_id: Some(id.to_string()),
        }
    );
    adapter.stop_pod_sandbox(&id).await?;
    adapter.remove_pod_sandbox(&id).await?;
    remove_leftovers(&adapter).await?;
    let _ = std::fs::remove_dir_all("/tmp/rustora-g2e-wp4-logs");
    adapter.shutdown().await?;
    Ok(())
}

/// WP5 container lifecycle against the real containerd of the harness.
///
/// Every test cleans up what the WP5 node created, also when the test fails.
mod container {
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::fmt::Write as _;
    use std::future::Future;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};

    use futures_util::FutureExt;
    use rustora_adapters::{
        AddedCapability, ContainerId, ContainerRuntimeAdapter, ContainerSpec, ContainerState,
        ContainerStatus, ContainerdRuntimeAdapter, ImageId, ImageRemovalAuthorization,
        ImageRemovalRefusal, ImageSpec, PodSandboxSpec, ResourceLimits, RootFilesystem, RunAsUser,
        RuntimeConfig, RuntimeError, RuntimeOperation, RuntimeResult, SandboxId, SandboxIdentity,
        SandboxNetwork, SecretString,
    };

    use super::{TEST_IMAGE, TEST_SOCKET, ensure_pause, random_id, remove_test_image, test_socket};

    type TestResult = Result<(), Box<dyn Error>>;
    type Fallible<T> = Result<T, Box<dyn Error>>;

    const NODE: &str = "gate2e-wp5";
    const OTHER_NODE: &str = "gate2e-wp5-other";
    const LOG_ROOT: &str = "/tmp/rustora-g2e-wp5-logs";
    const SOCKET_DIR: &str = "/var/tmp/rustora-g2e-wp5-socket";
    const UID: &str = "3d594650-3436-4b1b-9a4e-2f7b1c0d9e55";
    const OTHER_UID: &str = "8a8f3f4e-1c2b-4d3e-9f50-6a7b8c9d0e1f";
    const SECRET: &str = "wp5-secret-value";

    fn config(node: &str) -> Fallible<RuntimeConfig> {
        Ok(RuntimeConfig {
            socket_path: test_socket()?,
            pull_timeout: Duration::from_mins(3),
            log_root: PathBuf::from(LOG_ROOT),
            max_concurrent_operations: 4,
            ..RuntimeConfig::for_node(node)
        })
    }

    fn harness_dir() -> Fallible<PathBuf> {
        let version = std::env::var("RUSTORA_G2E_VERSION")?;
        if !matches!(version.as_str(), "1.7.24" | "2.0.15") {
            return Err(format!("unknown harness version {version}").into());
        }
        Ok(PathBuf::from(format!(
            "/var/lib/rustora-g2e-containerd/v{version}"
        )))
    }

    /// Runs the harness's own `ctr` in the CRI namespace.
    fn ctr(args: &[&str]) -> Fallible<String> {
        let output = Command::new(harness_dir()?.join("bin/ctr"))
            .args(["--address", TEST_SOCKET, "--timeout", "20s", "-n", "k8s.io"])
            .args(args)
            .output()?;
        if !output.status.success() {
            return Err(
                format!("ctr {args:?}: {}", String::from_utf8_lossy(&output.stderr)).into(),
            );
        }
        Ok(String::from_utf8(output.stdout)?)
    }

    /// Everything that the daemon holds: CRI sandboxes and containers, and running tasks.
    fn leftovers() -> Fallible<(Vec<String>, Vec<String>)> {
        let containers = ctr(&["containers", "ls", "-q"])?
            .lines()
            .map(str::to_owned)
            .collect();
        let tasks = ctr(&["tasks", "ls"])?
            .lines()
            .skip(1)
            .map(str::to_owned)
            .collect();
        Ok((containers, tasks))
    }

    fn sandbox_spec(name: &str, uid: &str) -> PodSandboxSpec {
        let mut spec = PodSandboxSpec::new(
            SandboxIdentity {
                namespace: "gate2e-wp5".to_owned(),
                name: name.to_owned(),
                uid: uid.to_owned(),
                attempt: 1,
            },
            5,
            name,
        );
        spec.network = SandboxNetwork::HostNetwork;
        spec
    }

    /// Stops and removes everything of this adapter's node in the order of `G2E-DEC-17`.
    async fn clean(adapter: &ContainerdRuntimeAdapter) -> TestResult {
        let sandboxes = adapter.list_pod_sandboxes().await?;
        let containers = adapter.list_containers(None).await?;
        for container in &containers {
            adapter
                .stop_container(&container.id, Duration::ZERO)
                .await?;
        }
        for sandbox in &sandboxes {
            adapter.stop_pod_sandbox(&sandbox.id).await?;
        }
        for container in &containers {
            adapter.remove_container(&container.id).await?;
        }
        for sandbox in &sandboxes {
            adapter.remove_pod_sandbox(&sandbox.id).await?;
        }
        Ok(())
    }

    fn require_empty(when: &str) -> TestResult {
        let (containers, tasks) = leftovers()?;
        println!("{when}: ctr containers={containers:?} tasks={tasks:?}");
        if containers.is_empty() && tasks.is_empty() {
            Ok(())
        } else {
            Err(format!("{when}: leftovers {containers:?} {tasks:?}").into())
        }
    }

    struct Env {
        adapter: ContainerdRuntimeAdapter,
        image: ImageId,
        spec: PodSandboxSpec,
        sandbox: SandboxId,
    }

    impl Env {
        async fn open(name: &str) -> Fallible<Self> {
            let adapter = ContainerdRuntimeAdapter::connect(config(NODE)?)?;
            let probe = adapter.probe().await?;
            let version = probe.version.ok_or("no version")?;
            println!(
                "wp5 {name}: runtime={} {} ready={}",
                version.runtime_name, version.runtime_version, probe.runtime_ready
            );
            assert!(probe.runtime_ready);
            ensure_pause(&adapter).await?;
            let image = match adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await {
                Ok(found) => ImageId::new(found.id)?,
                Err(RuntimeError::ImageNotFound { .. }) => {
                    adapter.pull_image(&ImageSpec::new(TEST_IMAGE)).await?.id
                }
                Err(error) => return Err(error.into()),
            };
            let spec = sandbox_spec(name, UID);
            let sandbox = adapter.run_pod_sandbox(&spec).await?;
            Ok(Self {
                adapter,
                image,
                spec,
                sandbox,
            })
        }

        fn shell(&self, name: &str, script: &str) -> ContainerSpec {
            let mut spec = ContainerSpec::new(name, 0, self.image.clone());
            spec.command = vec!["/bin/sh".to_owned()];
            spec.args = vec!["-c".to_owned(), script.to_owned(), "wp5-marker".to_owned()];
            spec
        }

        fn sleeper(&self, name: &str) -> ContainerSpec {
            let mut spec = ContainerSpec::new(name, 0, self.image.clone());
            spec.command = vec!["/bin/sleep".to_owned()];
            spec.args = vec!["600".to_owned()];
            spec
        }

        async fn create(&self, spec: &ContainerSpec) -> RuntimeResult<ContainerId> {
            self.adapter
                .create_container(&self.sandbox, &self.spec, spec)
                .await
        }

        async fn run(&self, spec: &ContainerSpec) -> Fallible<ContainerId> {
            let id = self.create(spec).await?;
            self.adapter.start_container(&id).await?;
            Ok(id)
        }

        /// A running container that ignores SIGTERM.
        async fn stubborn(&self, name: &str) -> Fallible<ContainerId> {
            let spec = self.shell(name, "trap '' TERM; echo ready; while :; do sleep 1; done");
            let id = self.run(&spec).await?;
            self.output(&spec, "ready").await?;
            Ok(id)
        }

        async fn status(&self, id: &ContainerId) -> RuntimeResult<ContainerStatus> {
            self.adapter.container_status(id).await
        }

        async fn exited(&self, id: &ContainerId) -> Fallible<ContainerStatus> {
            for _ in 0..300 {
                let status = self.status(id).await?;
                if status.state == ContainerState::Exited {
                    return Ok(status);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(format!("{id} did not exit").into())
        }

        fn log_file(&self, spec: &ContainerSpec) -> PathBuf {
            let identity = &self.spec.identity;
            Path::new(LOG_ROOT)
                .join(&identity.uid)
                .join(identity.attempt.to_string())
                .join(format!("{}_{}.log", spec.name, spec.attempt))
        }

        /// The payload of the CRI log lines, once it contains `until`.
        async fn output(&self, spec: &ContainerSpec, until: &str) -> Fallible<Vec<String>> {
            let path = self.log_file(spec);
            for _ in 0..200 {
                let raw = std::fs::read_to_string(&path).unwrap_or_default();
                let lines = cri_payload(&raw);
                if lines.iter().any(|line| line.contains(until)) {
                    return Ok(lines);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(format!("{} never showed {until}", path.display()).into())
        }
    }

    fn cri_payload(raw: &str) -> Vec<String> {
        let mut lines = Vec::new();
        let mut partial = String::new();
        for line in raw.lines() {
            let mut parts = line.splitn(4, ' ');
            let (Some(_time), Some(_stream), Some(tag)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            partial.push_str(parts.next().unwrap_or_default());
            if !tag.starts_with('P') {
                lines.push(std::mem::take(&mut partial));
            }
        }
        lines
    }

    /// Runs `body` and always removes what it left behind.
    async fn isolated<F, Fut>(name: &str, body: F) -> TestResult
    where
        F: FnOnce(Arc<Env>) -> Fut,
        Fut: Future<Output = TestResult>,
    {
        let cleaner = ContainerdRuntimeAdapter::connect(config(NODE)?)?;
        clean(&cleaner).await?;
        require_empty("before")?;
        if Path::new(LOG_ROOT).exists() {
            std::fs::remove_dir_all(LOG_ROOT)?;
        }
        let env = Arc::new(Env::open(name).await?);
        let outcome = std::panic::AssertUnwindSafe(body(Arc::clone(&env)))
            .catch_unwind()
            .await;
        env.adapter.shutdown().await?;
        let removal = clean(&cleaner).await;
        cleaner.shutdown().await?;
        match outcome {
            Ok(result) => result?,
            Err(panic) => std::panic::resume_unwind(panic),
        }
        removal?;
        require_empty("after")?;
        std::fs::remove_dir_all(LOG_ROOT)?;
        Ok(())
    }

    fn category<T>(result: &RuntimeResult<T>) -> &'static str {
        result
            .as_ref()
            .map_or_else(RuntimeError::category, |_| "ok")
    }

    fn assert_labels(env: &Env, id: &ContainerId) -> TestResult {
        let info: serde_json::Value =
            serde_json::from_str(&ctr(&["containers", "info", id.as_str()])?)?;
        let labels = info["Labels"].as_object().ok_or("no labels")?;
        let ours: BTreeMap<_, _> = labels
            .iter()
            .filter(|(key, _)| key.starts_with("io.rustora."))
            .map(|(key, value)| (key.as_str(), value.as_str().unwrap_or_default()))
            .collect();
        println!("labels={ours:?}");
        assert_eq!(
            ours,
            BTreeMap::from([
                ("io.rustora.container.name", "app"),
                ("io.rustora.managed", "true"),
                ("io.rustora.namespace", "gate2e-wp5"),
                ("io.rustora.node", NODE),
                ("io.rustora.workload.generation", "5"),
                ("io.rustora.workload.name", "lifecycle"),
                ("io.rustora.workload.uid", UID),
            ])
        );
        assert_eq!(
            labels
                .get("io.cri-containerd.kind")
                .and_then(|v| v.as_str()),
            Some("container")
        );
        let annotations = &info["Spec"]["annotations"];
        assert_eq!(
            annotations["io.kubernetes.cri.sandbox-id"],
            env.sandbox.as_str()
        );
        Ok(())
    }

    async fn inspect_created(
        env: &Env,
        spec: &ContainerSpec,
        id: &ContainerId,
        before: SystemTime,
    ) -> Fallible<SystemTime> {
        let adapter = &env.adapter;
        let created = env.status(id).await?;
        println!("created={created:?}");
        assert_eq!(&created.id, id);
        assert_eq!(created.state, ContainerState::Created);
        assert_eq!((created.name.as_str(), created.attempt), ("app", 0));
        assert_eq!(created.workload.uid, UID);
        assert_eq!(created.workload.namespace, "gate2e-wp5");
        assert_eq!(created.generation, 5);
        let created_at = created.created_at.ok_or("no creation time")?;
        assert!(created_at + Duration::from_secs(1) >= before);
        assert_eq!((created.started_at, created.finished_at), (None, None));
        assert_eq!(created.exit_code, None);
        // containerd 1.7 and 2.0 report the repository digest here.
        let image = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await?;
        assert!(
            image.repo_digests.contains(&created.image_ref),
            "{} is not one of {:?}",
            created.image_ref,
            image.repo_digests
        );
        assert_eq!(created.image_id, None);

        assert_labels(env, id)?;
        let listed = adapter.list_containers(Some(&env.sandbox)).await?;
        println!("listed={listed:?}");
        let [entry] = listed.as_slice() else {
            return Err("expected one container".into());
        };
        assert_eq!((&entry.id, &entry.sandbox_id), (id, &env.sandbox));
        // Lists name the image by its ID on these runtimes.
        assert_eq!(entry.image_ref, env.image.as_str());
        assert_eq!(entry.image_id.as_ref(), Some(&env.image));
        assert_eq!(adapter.list_containers(None).await?, listed);
        let elsewhere = SandboxId::new(random_id())?;
        assert_eq!(adapter.list_containers(Some(&elsewhere)).await?, Vec::new());

        let duplicate = env.create(spec).await;
        println!("duplicate create={duplicate:?}");
        match &duplicate {
            Err(RuntimeError::AlreadyExists { existing_id, .. }) => {
                assert_eq!(existing_id.as_deref(), Some(id.as_str()));
            }
            other => return Err(format!("duplicate create: {other:?}").into()),
        }

        Ok(created_at)
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_container_lifecycle() -> TestResult {
        isolated("lifecycle", async |env| {
            let adapter = &env.adapter;
            let mut spec = env.shell(
                "app",
                "trap 'exit 0' TERM; echo \"env=$WP5_VALUE dir=$(pwd) arg=$0\"; \
             while :; do sleep 1 & wait $!; done",
            );
            spec.env
                .insert("WP5_VALUE".to_owned(), SecretString::new(SECRET));
            spec.working_dir = Some("/etc".to_owned());
            spec.resources = ResourceLimits {
                cpu_millicores: Some(200),
                memory_bytes: Some(32 * 1024 * 1024),
            };
            let before = SystemTime::now();
            let id = env.create(&spec).await?;
            println!("container id={id} sandbox id={}", env.sandbox);

            let created_at = inspect_created(&env, &spec, &id, before).await?;

            adapter.start_container(&id).await?;
            let running = env.status(&id).await?;
            println!("running={running:?}");
            assert_eq!(running.state, ContainerState::Running);
            let started_at = running.started_at.ok_or("no start time")?;
            assert!(started_at >= created_at);
            assert_eq!(env.status(&id).await?.exit_code, None);
            let output = env.output(&spec, "env=").await?;
            assert!(
                output.contains(&format!("env={SECRET} dir=/etc arg=wp5-marker")),
                "{output:?}"
            );
            let mode = std::fs::symlink_metadata(env.log_file(&spec))?.mode();
            println!("log file mode={:o}", mode & 0o7777);

            assert_eq!(
                category(&adapter.start_container(&id).await),
                "failed_precondition"
            );
            let refused = adapter.remove_container(&id).await;
            println!("remove running={refused:?}");
            assert_eq!(category(&refused), "failed_precondition");
            assert_eq!(
                category(&adapter.stop_pod_sandbox(&env.sandbox).await),
                "failed_precondition"
            );

            let authorization =
                ImageRemovalAuthorization::new(env.image.clone(), NODE, "in-use check")?
                    .accepting_other_references();
            let in_use = adapter
                .remove_image(&ImageSpec::new(TEST_IMAGE), authorization)
                .await;
            println!("image in use={in_use:?}");
            assert!(matches!(
                in_use,
                Err(RuntimeError::ImageRemovalRefused {
                    reason: ImageRemovalRefusal::InUse { .. }
                })
            ));

            adapter.stop_container(&id, Duration::from_secs(10)).await?;
            let stopped = env.status(&id).await?;
            println!("stopped={stopped:?}");
            assert_eq!(stopped.state, ContainerState::Exited);
            assert!(stopped.finished_at.ok_or("no end time")? >= started_at);
            assert_eq!(stopped.exit_code, Some(0));
            adapter.stop_container(&id, Duration::from_secs(1)).await?;
            assert_eq!(env.status(&id).await?.state, ContainerState::Exited);
            assert_eq!(
                category(&adapter.start_container(&id).await),
                "failed_precondition"
            );

            adapter.stop_pod_sandbox(&env.sandbox).await?;
            let mut late = spec.clone();
            late.attempt = 1;
            assert_eq!(category(&env.create(&late).await), "failed_precondition");
            adapter.remove_container(&id).await?;
            assert_eq!(category(&env.status(&id).await), "not_found");
            adapter.remove_container(&id).await?;
            adapter.stop_container(&id, Duration::ZERO).await?;
            assert_eq!(category(&adapter.start_container(&id).await), "not_found");
            assert_eq!(adapter.list_containers(None).await?, Vec::new());
            adapter.remove_pod_sandbox(&env.sandbox).await?;
            require_empty("lifecycle done")
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_exit_codes_zero_and_seven() -> TestResult {
        isolated("exits", async |env| {
            for code in [0, 7] {
                let spec = env.shell(&format!("exit{code}"), &format!("exit {code}"));
                let id = env.run(&spec).await?;
                let status = env.exited(&id).await?;
                println!("exited={status:?}");
                assert_eq!(status.exit_code, Some(code));
                // containerd may record the end of a very short process before its start.
                let (started, finished) = (status.started_at, status.finished_at);
                assert!(started.is_some() && finished.is_some());
                assert!(started >= status.created_at && finished >= status.created_at);
                assert_eq!(
                    category(&env.adapter.start_container(&id).await),
                    "failed_precondition"
                );
            }
            // A new attempt in the same sandbox is another container.
            let mut again = env.shell("exit7", "exit 7");
            again.attempt = 1;
            let id = env.create(&again).await?;
            assert_eq!(env.status(&id).await?.state, ContainerState::Created);
            assert_eq!(
                env.adapter.list_containers(Some(&env.sandbox)).await?.len(),
                3
            );
            // Removing a container that never ran.
            env.adapter.remove_container(&id).await?;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_stop_grace_with_ignored_sigterm() -> TestResult {
        isolated("grace", async |env| {
            let id = env.stubborn("stubborn").await?;
            let too_long = env
                .adapter
                .stop_container(&id, Duration::from_secs(121))
                .await;
            assert_eq!(category(&too_long), "invalid_spec");
            let started = Instant::now();
            env.adapter
                .stop_container(&id, Duration::from_secs(3))
                .await?;
            let took = started.elapsed();
            let status = env.status(&id).await?;
            println!("stop with grace 3s took {took:?}: {status:?}");
            assert!(took >= Duration::from_secs(3) && took < Duration::from_secs(20));
            assert_eq!(status.state, ContainerState::Exited);
            assert_eq!(status.exit_code, Some(137));

            let id = env.run(&env.sleeper("instant")).await?;
            let started = Instant::now();
            env.adapter.stop_container(&id, Duration::ZERO).await?;
            println!("stop with grace 0 took {:?}", started.elapsed());
            assert_eq!(env.status(&id).await?.exit_code, Some(137));
            Ok(())
        })
        .await
    }

    fn cgroup_value(controller: &str, id: &ContainerId, file: &str) -> Fallible<String> {
        let path = format!("/sys/fs/cgroup/{controller}/k8s.io/{id}/{file}");
        let value = std::fs::read_to_string(&path)
            .map_err(|error| format!("{path}: {error}"))?
            .trim()
            .to_owned();
        println!("{path}={value}");
        Ok(value)
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_cgroup_limits_are_applied() -> TestResult {
        isolated("cgroups", async |env| {
            let mut spec = env.sleeper("limited");
            spec.resources = ResourceLimits {
                cpu_millicores: Some(250),
                memory_bytes: Some(64 * 1024 * 1024),
            };
            let id = env.run(&spec).await?;
            assert_eq!(cgroup_value("cpu", &id, "cpu.cfs_period_us")?, "100000");
            assert_eq!(cgroup_value("cpu", &id, "cpu.cfs_quota_us")?, "25000");
            assert_eq!(
                cgroup_value("memory", &id, "memory.limit_in_bytes")?,
                "67108864"
            );

            let mut small = env.sleeper("smallest");
            small.resources = ResourceLimits {
                cpu_millicores: Some(10),
                memory_bytes: Some(4 * 1024 * 1024),
            };
            // Sent exactly as asked. On this cgroup v1 host runc cannot start 4 MiB, so the
            // container stays created.
            let id = env.create(&small).await?;
            let info: serde_json::Value =
                serde_json::from_str(&ctr(&["containers", "info", id.as_str()])?)?;
            let resources = &info["Spec"]["linux"]["resources"];
            println!("smallest resources={resources}");
            assert_eq!(resources["cpu"]["quota"], 1000);
            assert_eq!(resources["memory"]["limit"], 4_194_304);
            env.adapter.remove_container(&id).await?;

            let mut slow = env.sleeper("slow");
            slow.resources = ResourceLimits {
                cpu_millicores: Some(10),
                memory_bytes: Some(16 * 1024 * 1024),
            };
            let id = env.run(&slow).await?;
            assert_eq!(cgroup_value("cpu", &id, "cpu.cfs_quota_us")?, "1000");
            assert_eq!(
                cgroup_value("memory", &id, "memory.limit_in_bytes")?,
                "16777216"
            );
            Ok(())
        })
        .await
    }

    const SECURITY_SCRIPT: &str = r#"
while read -r key value rest; do
  case "$key" in
    Pid:|Uid:|Gid:|Groups:|CapInh:|CapPrm:|CapEff:|CapBnd:|CapAmb:|NoNewPrivs:|Seccomp:)
      echo "$key $value" ;;
  esac
done < /proc/self/status
set -- $(tr '\0' ' ' < /proc/1/cmdline | cut -c1-12) x
echo "Pid1Arg0: $1"
tr '\0' '\n' < /proc/1/cmdline | tail -n 1 | sed 's/^/Pid1Marker: /'
echo "Procs: $(ls -d /proc/[0-9]* | wc -l)"
if [ -c /proc/kcore ]; then echo "Kcore: chardev"
elif [ -e /proc/kcore ]; then echo "Kcore: present"
else echo "Kcore: absent"; fi
echo "KcoreBytes: $(head -c 16 /proc/kcore 2>/dev/null | wc -c)"
awk '$2 == "/proc/kcore" { print "KcoreMount: " $1 }' /proc/mounts
sys=$(awk '$2 == "/proc/sys" { split($4, o, ","); print o[1] }' /proc/mounts)
echo "ProcSys: ${sys:-none}"
if (echo x > /proc/sys/kernel/hostname) 2>/dev/null; then echo "ProcSysWrite: ok"; else echo "ProcSysWrite: refused"; fi
if (echo x > /wp5-write) 2>/dev/null; then echo "RootWrite: ok"; else echo "RootWrite: refused"; fi
echo done
"#;

    async fn security_report(
        env: &Env,
        name: &str,
        change: impl FnOnce(&mut ContainerSpec),
    ) -> Fallible<BTreeMap<String, String>> {
        let mut spec = env.shell(name, SECURITY_SCRIPT);
        change(&mut spec);
        let id = env.run(&spec).await?;
        let status = env.exited(&id).await?;
        let lines = env.output(&spec, "done").await?;
        let mut shown = String::new();
        for line in &lines {
            writeln!(shown, "  {line}")?;
        }
        println!("security {name} exit={:?}\n{shown}", status.exit_code);
        assert_eq!(status.exit_code, Some(0));
        Ok(lines
            .iter()
            .filter_map(|line| line.split_once(": "))
            .map(|(key, value)| (key.to_owned(), value.trim().to_owned()))
            .collect())
    }

    fn field<'a>(report: &'a BTreeMap<String, String>, key: &str) -> &'a str {
        report.get(key).map_or("<missing>", String::as_str)
    }

    const NO_CAPS: &str = "0000000000000000";
    /// Bit 10, `CAP_NET_BIND_SERVICE`.
    const BIND_CAP: &str = "0000000000000400";

    /// The checks that every container must pass.
    fn assert_hardened(report: &BTreeMap<String, String>) {
        for (key, expected) in [
            ("Pid", "1"),
            ("CapInh", NO_CAPS),
            ("CapAmb", NO_CAPS),
            ("NoNewPrivs", "1"),
            ("Seccomp", "2"),
            ("Pid1Arg0", "/bin/sh"),
            ("Pid1Marker", "wp5-marker"),
            ("Kcore", "chardev"),
            ("KcoreBytes", "0"),
            ("ProcSys", "ro"),
            ("ProcSysWrite", "refused"),
        ] {
            assert_eq!(field(report, key), expected, "{key}");
        }
        let processes: u32 = field(report, "Procs").parse().unwrap_or(u32::MAX);
        assert!(processes < 10, "{processes} processes are visible");
    }

    fn assert_caps(report: &BTreeMap<String, String>, bound: &str, effective: &str) {
        assert_eq!(field(report, "CapBnd"), bound);
        assert_eq!(field(report, "CapEff"), effective);
        assert_eq!(field(report, "CapPrm"), effective);
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_security_defaults_inside_container() -> TestResult {
        isolated("security", async |env| {
            let report = security_report(&env, "defaults", |_| {}).await?;
            assert_hardened(&report);
            assert_caps(&report, NO_CAPS, NO_CAPS);
            assert_eq!(field(&report, "Uid"), "0");
            assert_eq!(field(&report, "RootWrite"), "refused");

            let user = RunAsUser {
                uid: 1234,
                gid: 1235,
            };
            let report = security_report(&env, "user", |spec| spec.user = Some(user)).await?;
            assert_hardened(&report);
            assert_caps(&report, NO_CAPS, NO_CAPS);
            assert_eq!(
                (field(&report, "Uid"), field(&report, "Gid")),
                ("1234", "1235")
            );
            assert_eq!(field(&report, "RootWrite"), "refused");
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_security_opt_outs() -> TestResult {
        isolated("opt-outs", async |env| {
            let report = security_report(&env, "writable", |spec| {
                spec.root_filesystem = RootFilesystem::Writable;
            })
            .await?;
            assert_hardened(&report);
            assert_caps(&report, NO_CAPS, NO_CAPS);
            assert_eq!(field(&report, "RootWrite"), "ok");

            let report = security_report(&env, "bind", |spec| {
                spec.added_capabilities
                    .insert(AddedCapability::NetBindService);
            })
            .await?;
            assert_hardened(&report);
            assert_caps(&report, BIND_CAP, BIND_CAP);
            assert_eq!(field(&report, "RootWrite"), "refused");

            let report = security_report(&env, "both", |spec| {
                spec.root_filesystem = RootFilesystem::Writable;
                spec.added_capabilities
                    .insert(AddedCapability::NetBindService);
            })
            .await?;
            assert_hardened(&report);
            assert_caps(&report, BIND_CAP, BIND_CAP);
            assert_eq!(field(&report, "RootWrite"), "ok");

            // Without ambient capabilities a user other than root keeps none in effect.
            let report = security_report(&env, "bind-user", |spec| {
                spec.user = Some(RunAsUser {
                    uid: 1234,
                    gid: 1234,
                });
                spec.added_capabilities
                    .insert(AddedCapability::NetBindService);
            })
            .await?;
            assert_hardened(&report);
            assert_caps(&report, BIND_CAP, NO_CAPS);
            Ok(())
        })
        .await
    }

    /// Removes a raw `ctr` container when the test ends.
    struct RawContainer(String);

    impl Drop for RawContainer {
        fn drop(&mut self) {
            let _ = ctr(&["containers", "rm", &self.0]);
        }
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_foreign_container_survives() -> TestResult {
        isolated("foreign", async |env| {
            let adapter = &env.adapter;
            let other = ContainerdRuntimeAdapter::connect(config(OTHER_NODE)?)?;
            let other_spec = sandbox_spec("stranger", OTHER_UID);
            let other_sandbox = other.run_pod_sandbox(&other_spec).await?;
            let outcome = std::panic::AssertUnwindSafe(async {
                let spec = env.sleeper("neighbor");
                let id = other
                    .create_container(&other_sandbox, &other_spec, &spec)
                    .await?;
                assert_eq!(category(&adapter.start_container(&id).await), "not_managed");
                other.start_container(&id).await?;
                for result in [
                    adapter.container_status(&id).await.map(drop),
                    adapter.start_container(&id).await,
                    adapter.stop_container(&id, Duration::ZERO).await,
                    adapter.remove_container(&id).await,
                    adapter
                        .create_container(&other_sandbox, &other_spec, &env.sleeper("intruder"))
                        .await
                        .map(drop),
                ] {
                    println!("foreign call={result:?}");
                    assert_eq!(category(&result), "not_managed");
                }
                assert_eq!(adapter.list_containers(None).await?, Vec::new());
                assert_eq!(
                    adapter.list_containers(Some(&other_sandbox)).await?,
                    Vec::new()
                );
                let survived = other.container_status(&id).await?;
                println!("foreign survived={:?}", survived.state);
                assert_eq!(survived.state, ContainerState::Running);
                TestResult::Ok(())
            })
            .catch_unwind()
            .await;
            let cleaned = clean(&other).await;
            other.shutdown().await?;
            match outcome {
                Ok(result) => result?,
                Err(panic) => std::panic::resume_unwind(panic),
            }
            cleaned?;

            // A container that CRI did not create. CRI does not know it.
            let raw = RawContainer(random_id());
            ctr(&["containers", "create", TEST_IMAGE, &raw.0])?;
            let id = ContainerId::new(raw.0.clone())?;
            println!(
                "ctr container status={:?}",
                category(&adapter.container_status(&id).await)
            );
            assert!(adapter.start_container(&id).await.is_err());
            adapter.stop_container(&id, Duration::ZERO).await?;
            adapter.remove_container(&id).await?;
            let (containers, _) = leftovers()?;
            assert!(containers.contains(&raw.0), "{containers:?}");
            println!("ctr container survived={}", raw.0);
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_container_refusals_and_partial_failure() -> TestResult {
        isolated("refusals", async |env| {
            let adapter = &env.adapter;
            let mut invalid = env.sleeper("Bad_Name");
            assert_eq!(category(&env.create(&invalid).await), "invalid_spec");
            invalid.name = "ok".to_owned();
            invalid.env.insert("A=B".to_owned(), SecretString::new("x"));
            assert_eq!(category(&env.create(&invalid).await), "invalid_spec");
            assert!(SandboxId::new(&env.sandbox.as_str()[..12]).is_err());

            let missing = SandboxId::new(random_id())?;
            let result = adapter
                .create_container(&missing, &env.spec, &env.sleeper("lost"))
                .await;
            println!("missing sandbox={result:?}");
            assert_eq!(category(&result), "not_found");

            let mut wrong = env.spec.clone();
            wrong.identity.attempt += 1;
            let result = adapter
                .create_container(&env.sandbox, &wrong, &env.sleeper("wrong"))
                .await;
            assert_eq!(category(&result), "failed_precondition");
            let mut network = env.spec.clone();
            network.network = SandboxNetwork::PodNetwork {
                hostname: "wrong".to_owned(),
            };
            let result = adapter
                .create_container(&env.sandbox, &network, &env.sleeper("wrong"))
                .await;
            assert_eq!(category(&result), "failed_precondition");

            assert!(ImageId::new(TEST_IMAGE).is_err());
            let mut ghost = env.sleeper("ghost");
            ghost.image = ImageId::new(format!("sha256:{}", random_id()))?;
            let result = env.create(&ghost).await;
            println!("missing image={result:?}");
            assert_eq!(category(&result), "image_not_found");
            assert_eq!(adapter.list_containers(None).await?, Vec::new());

            // Two creates of the same identity at once.
            let twin = env.sleeper("twin");
            let (a, b) = tokio::join!(env.create(&twin), env.create(&twin));
            println!("concurrent creates={a:?} {b:?}");
            assert_ne!(a.is_ok(), b.is_ok());
            assert_eq!(adapter.list_containers(None).await?.len(), 1);

            // Partial failure: created, but the program cannot run.
            let mut broken = env.sleeper("broken");
            broken.command = vec!["/does/not/exist".to_owned()];
            broken.env.insert("S".to_owned(), SecretString::new(SECRET));
            let id = env.create(&broken).await?;
            let failed = adapter.start_container(&id).await;
            println!("failed start={failed:?}");
            assert!(failed.is_err());
            assert!(!format!("{failed:?}").contains(SECRET));
            let status = env.status(&id).await?;
            println!("after failed start={status:?}");
            assert_ne!(status.state, ContainerState::Running);
            adapter.stop_container(&id, Duration::ZERO).await?;
            let state = env.status(&id).await?.state;
            println!("after stop of failed start={state:?}");
            adapter.remove_container(&id).await?;
            assert_eq!(category(&env.status(&id).await), "not_found");

            // A named runtime handler, where the runtime reports one.
            let handlers = adapter.runtime_status().await?.handlers;
            println!("handlers={handlers:?}");
            if handlers.iter().any(|name| name == "runc") {
                let mut named = sandbox_spec("handled", OTHER_UID);
                named.runtime_handler = Some("runc".to_owned());
                let sandbox = adapter.run_pod_sandbox(&named).await?;
                let id = adapter
                    .create_container(&sandbox, &named, &env.sleeper("handled"))
                    .await?;
                adapter.start_container(&id).await?;
                assert_eq!(env.status(&id).await?.state, ContainerState::Running);
            }
            Ok(())
        })
        .await
    }

    /// Holds the harness daemon still until dropped.
    struct Paused(String);

    impl Paused {
        fn daemon() -> Fallible<Self> {
            let record = std::fs::read_to_string("/run/rustora-g2e/containerd.pid")?;
            let pid = record.split_whitespace().next().ok_or("no pid")?;
            let exe = std::fs::read_link(format!("/proc/{pid}/exe"))?;
            if exe != harness_dir()?.join("bin/containerd") {
                return Err(format!("{pid} is {}", exe.display()).into());
            }
            signal("STOP", pid)?;
            Ok(Self(pid.to_owned()))
        }
    }

    impl Drop for Paused {
        fn drop(&mut self) {
            let _ = signal("CONT", &self.0);
        }
    }

    fn signal(name: &str, pid: &str) -> TestResult {
        let status = Command::new("/bin/kill").args(["-s", name, pid]).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("kill -s {name} failed").into())
        }
    }

    /// A socket of root on which nothing listens.
    struct DeadSocket(PathBuf);

    impl DeadSocket {
        fn create() -> Fallible<Self> {
            std::fs::create_dir(SOCKET_DIR)?;
            std::fs::set_permissions(SOCKET_DIR, std::fs::Permissions::from_mode(0o700))?;
            let path = Path::new(SOCKET_DIR).join("dead.sock");
            drop(std::os::unix::net::UnixListener::bind(&path)?);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self(path))
        }
    }

    impl Drop for DeadSocket {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(SOCKET_DIR);
        }
    }

    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_container_outage_timeout_and_cancellation() -> TestResult {
        isolated("outage", async |env| {
            let adapter = &env.adapter;

            let dead = DeadSocket::create()?;
            let unreachable = ContainerdRuntimeAdapter::connect(RuntimeConfig {
                socket_path: dead.0.clone(),
                ..config(NODE)?
            })?;
            let any = ContainerId::new(random_id())?;
            for result in [
                unreachable
                    .create_container(&env.sandbox, &env.spec, &env.sleeper("none"))
                    .await
                    .map(drop),
                unreachable.start_container(&any).await,
                unreachable.stop_container(&any, Duration::ZERO).await,
                unreachable.remove_container(&any).await,
                unreachable.container_status(&any).await.map(drop),
                unreachable.list_containers(None).await.map(drop),
            ] {
                println!("unreachable={result:?}");
                assert_eq!(category(&result), "runtime_unavailable");
            }
            drop(dead);

            let id = env.stubborn("stubborn").await?;

            let second = Duration::from_secs(1);
            let hasty = ContainerdRuntimeAdapter::connect(RuntimeConfig {
                connect_timeout: second,
                operation_timeout: second,
                queue_timeout: second,
                ..config(NODE)?
            })?;
            hasty.container_status(&id).await?;
            let paused = Paused::daemon()?;
            let started = Instant::now();
            let result = hasty.remove_container(&id).await;
            let create = hasty
                .create_container(&env.sandbox, &env.spec, &env.sleeper("late"))
                .await;
            println!(
                "paused before send={result:?} {create:?} in {:?}",
                started.elapsed()
            );
            assert_eq!(result, Err(RuntimeError::DeadlineExceeded));
            assert_eq!(create, Err(RuntimeError::DeadlineExceeded));
            drop(paused);

            // The stop is in flight when the daemon stops answering.
            let stop = hasty.stop_container(&id, Duration::from_secs(4));
            let pause = async {
                tokio::time::sleep(Duration::from_millis(800)).await;
                Paused::daemon()
            };
            let (result, paused) = tokio::join!(stop, pause);
            drop(paused?);
            println!("paused during stop={result:?}");
            assert_eq!(
                result,
                Err(RuntimeError::OutcomeUnknown {
                    operation: RuntimeOperation::StopContainer,
                    subject: id.to_string(),
                })
            );
            hasty.shutdown().await?;
            println!(
                "after the interrupted stop={:?}",
                env.status(&id).await?.state
            );

            let id = env.stubborn("dropped").await?;
            let dropped = tokio::time::timeout(
                Duration::from_millis(800),
                adapter.stop_container(&id, Duration::from_secs(20)),
            )
            .await;
            println!("dropped stop finished={}", dropped.is_ok());
            assert!(dropped.is_err());
            println!("after the dropped stop={:?}", env.status(&id).await?.state);
            let id = env.stubborn("closing").await?;

            let closing = ContainerdRuntimeAdapter::connect(config(NODE)?)?;
            let stop = closing.stop_container(&id, Duration::from_secs(20));
            let close = async {
                tokio::time::sleep(Duration::from_millis(800)).await;
                closing.shutdown().await
            };
            let (result, closed) = tokio::join!(stop, close);
            closed?;
            println!("shutdown during stop={result:?}");
            assert_eq!(category(&result), "outcome_unknown");
            assert_eq!(
                closing.remove_container(&id).await,
                Err(RuntimeError::Cancelled)
            );
            println!("after the shutdown={:?}", env.status(&id).await?.state);
            Ok(())
        })
        .await
    }

    /// Runs after the other WP5 tests of a full run.
    #[tokio::test]
    #[ignore = "requires the isolated containerd of the Gate 2E harness"]
    async fn real_containerd_zz_container_cleanup() -> TestResult {
        let adapter = ContainerdRuntimeAdapter::connect(config(NODE)?)?;
        for node in [NODE, OTHER_NODE] {
            let owner = ContainerdRuntimeAdapter::connect(config(node)?)?;
            clean(&owner).await?;
            owner.shutdown().await?;
        }
        require_empty("wp5 final")?;
        if let Ok(found) = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await {
            remove_test_image(&adapter, &ImageId::new(found.id)?).await?;
        }
        let left = adapter.inspect_image(&ImageSpec::new(TEST_IMAGE)).await;
        assert_eq!(category(&left), "image_not_found");
        for dir in [LOG_ROOT, SOCKET_DIR] {
            if Path::new(dir).exists() {
                std::fs::remove_dir_all(dir)?;
            }
        }
        println!("wp5 cleanup complete");
        adapter.shutdown().await?;
        Ok(())
    }

    /// WP6 inspection. The name sorts before `real_containerd_zz_container_cleanup`.
    mod aa_inspection {
        use rustora_adapters::{
            ContainerFilter, ReportedNetwork, SandboxFilter, SandboxState, WorkloadIdentity,
        };

        use super::*;

        fn workload(spec: &PodSandboxSpec) -> WorkloadIdentity {
            WorkloadIdentity {
                namespace: spec.identity.namespace.clone(),
                name: spec.identity.name.clone(),
                uid: spec.identity.uid.clone(),
            }
        }

        async fn details_in(env: &Env, id: &ContainerId, state: ContainerState) -> TestResult {
            let details = env.adapter.container_details(id).await?;
            println!("wp6 details={details:?}");
            assert_eq!(details.status, env.status(id).await?);
            assert_eq!(details.status.state, state);
            assert_eq!(details.sandbox.id, env.sandbox);
            assert_eq!(details.image_id.as_ref(), Some(&env.image));
            let text = format!("{details:?}");
            assert!(!text.contains(SECRET) && !text.contains(LOG_ROOT), "{text}");
            let filter = ContainerFilter {
                id: Some(id.clone()),
                sandbox: Some(env.sandbox.clone()),
                state: Some(state),
                namespace: Some("gate2e-wp5".to_owned()),
                workload: Some(workload(&env.spec)),
                name: Some(details.status.name.clone()),
            };
            let listed = env.adapter.list_containers_where(&filter).await?;
            assert_eq!(listed.len(), 1, "{listed:?}");
            assert_eq!(listed.first().map(|entry| &entry.id), Some(id));
            for other in [
                ContainerState::Created,
                ContainerState::Running,
                ContainerState::Exited,
            ] {
                if other != state {
                    let filter = ContainerFilter {
                        state: Some(other),
                        ..filter.clone()
                    };
                    assert_eq!(env.adapter.list_containers_where(&filter).await?, []);
                }
            }
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires the isolated containerd of the Gate 2E harness"]
        async fn real_containerd_inspection_lifecycle() -> TestResult {
            isolated("inspection", async |env| {
                let adapter = &env.adapter;
                let details = adapter.sandbox_details(&env.sandbox).await?;
                println!("wp6 sandbox={details:?}");
                assert_eq!(
                    details.status,
                    adapter.pod_sandbox_status(&env.sandbox).await?
                );
                assert_eq!(details.status.identity, env.spec.identity);
                assert_eq!(details.status.state, Some(SandboxState::Ready));
                assert!(details.status.created_at.is_some());
                assert_eq!(details.network, Some(ReportedNetwork::Host));
                assert_eq!(details.runtime_handler, None);
                let filter = SandboxFilter {
                    id: Some(env.sandbox.clone()),
                    state: Some(SandboxState::Ready),
                    namespace: Some("gate2e-wp5".to_owned()),
                    workload: Some(workload(&env.spec)),
                };
                assert_eq!(
                    adapter.list_sandboxes_where(&filter).await?,
                    std::slice::from_ref(&details.status)
                );
                assert_eq!(
                    adapter.list_pod_sandboxes().await?,
                    std::slice::from_ref(&details.status)
                );

                let mut spec = env.shell(
                    "app",
                    "trap 'exit 3' TERM; echo ready; while :; do sleep 1 & wait $!; done",
                );
                spec.env
                    .insert("WP6_VALUE".to_owned(), SecretString::new(SECRET));
                let id = env.create(&spec).await?;
                details_in(&env, &id, ContainerState::Created).await?;
                adapter.start_container(&id).await?;
                env.output(&spec, "ready").await?;
                details_in(&env, &id, ContainerState::Running).await?;
                adapter.stop_container(&id, Duration::from_secs(10)).await?;
                details_in(&env, &id, ContainerState::Exited).await?;
                let stopped = adapter.container_details(&id).await?.status;
                assert_eq!(stopped.exit_code, Some(3));
                assert!(stopped.finished_at.is_some() && stopped.started_at.is_some());

                adapter.stop_pod_sandbox(&env.sandbox).await?;
                let stopped = SandboxFilter {
                    state: Some(SandboxState::NotReady),
                    ..filter.clone()
                };
                assert_eq!(adapter.list_sandboxes_where(&stopped).await?.len(), 1);
                assert_eq!(adapter.list_sandboxes_where(&filter).await?, []);
                adapter.remove_container(&id).await?;
                assert_eq!(category(&adapter.container_details(&id).await), "not_found");
                adapter.remove_pod_sandbox(&env.sandbox).await?;
                assert_eq!(
                    category(&adapter.sandbox_details(&env.sandbox).await),
                    "not_found"
                );
                assert_eq!(
                    adapter
                        .list_sandboxes_where(&SandboxFilter::default())
                        .await?,
                    []
                );
                require_empty("wp6 lifecycle done")
            })
            .await
        }

        #[tokio::test]
        #[ignore = "requires the isolated containerd of the Gate 2E harness"]
        async fn real_containerd_inspection_ownership_and_handlers() -> TestResult {
            isolated("owners", async |env| {
                let adapter = &env.adapter;
                let other = ContainerdRuntimeAdapter::connect(config(OTHER_NODE)?)?;
                let outcome = std::panic::AssertUnwindSafe(async {
                    let spec = sandbox_spec("stranger", OTHER_UID);
                    let sandbox = other.run_pod_sandbox(&spec).await?;
                    let id = other
                        .create_container(&sandbox, &spec, &env.sleeper("neighbor"))
                        .await?;
                    let by_sandbox = ContainerFilter {
                        sandbox: Some(sandbox.clone()),
                        ..ContainerFilter::default()
                    };
                    for result in [
                        adapter.sandbox_details(&sandbox).await.map(drop),
                        adapter.container_details(&id).await.map(drop),
                        adapter.list_containers_where(&by_sandbox).await.map(drop),
                    ] {
                        println!("wp6 foreign={result:?}");
                        assert_eq!(category(&result), "not_managed");
                        assert!(!format!("{result:?}").contains("stranger"));
                    }
                    let by_id = ContainerFilter {
                        id: Some(id.clone()),
                        ..ContainerFilter::default()
                    };
                    assert_eq!(adapter.list_containers_where(&by_id).await?, []);
                    let by_sandbox_id = SandboxFilter {
                        id: Some(sandbox.clone()),
                        ..SandboxFilter::default()
                    };
                    assert_eq!(adapter.list_sandboxes_where(&by_sandbox_id).await?, []);
                    assert_eq!(other.container_details(&id).await?.sandbox.id, sandbox);
                    TestResult::Ok(())
                })
                .catch_unwind()
                .await;
                let cleaned = clean(&other).await;
                other.shutdown().await?;
                match outcome {
                    Ok(result) => result?,
                    Err(panic) => std::panic::resume_unwind(panic),
                }
                cleaned?;

                let missing = ContainerFilter {
                    sandbox: Some(SandboxId::new(random_id())?),
                    ..ContainerFilter::default()
                };
                let result = adapter.list_containers_where(&missing).await;
                println!("wp6 missing sandbox filter={result:?}");
                assert_eq!(category(&result), "not_found");
                let bad = SandboxFilter {
                    namespace: Some("Not Valid".to_owned()),
                    ..SandboxFilter::default()
                };
                assert_eq!(
                    category(&adapter.list_sandboxes_where(&bad).await),
                    "invalid_spec"
                );

                if adapter
                    .runtime_status()
                    .await?
                    .handlers
                    .iter()
                    .any(|name| name == "runc")
                {
                    let mut named = sandbox_spec("handled", OTHER_UID);
                    named.runtime_handler = Some("runc".to_owned());
                    let sandbox = adapter.run_pod_sandbox(&named).await?;
                    let id = adapter
                        .create_container(&sandbox, &named, &env.sleeper("handled"))
                        .await?;
                    let details = adapter.container_details(&id).await?;
                    println!("wp6 handler={:?}", details.runtime_handler);
                    assert_eq!(details.runtime_handler.as_deref(), Some("runc"));
                    let order: Vec<_> = adapter
                        .list_sandboxes_where(&SandboxFilter::default())
                        .await?
                        .into_iter()
                        .map(|entry| entry.id)
                        .collect();
                    assert_eq!(order, [env.sandbox.clone(), sandbox]);
                }
                Ok(())
            })
            .await
        }
    }
}
