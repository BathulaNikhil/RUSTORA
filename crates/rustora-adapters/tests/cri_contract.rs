//! The adapter as other crates see it, without a runtime.

use std::path::PathBuf;

use rustora_adapters::{
    ContainerRuntimeAdapter, ContainerdRuntimeAdapter, ImageSpec, RuntimeConfig, RuntimeError,
};

fn adapter() -> Result<ContainerdRuntimeAdapter, RuntimeError> {
    ContainerdRuntimeAdapter::connect(RuntimeConfig {
        socket_path: PathBuf::from("/nonexistent/rustora-test/cri.sock"),
        ..RuntimeConfig::for_node("worker-01")
    })
}

#[tokio::test]
async fn invalid_image_reference_is_rejected_before_rpc() -> Result<(), Box<dyn std::error::Error>>
{
    let err = adapter()?
        .pull_image(&ImageSpec::new("user:pass@registry.example/app:v1"))
        .await
        .err()
        .ok_or("expected invalid reference")?;
    assert!(matches!(err, RuntimeError::InvalidImageReference { .. }));
    Ok(())
}

#[test]
fn invalid_configuration_is_typed() {
    let result = ContainerdRuntimeAdapter::connect(RuntimeConfig {
        socket_path: PathBuf::from("cri.sock"),
        ..RuntimeConfig::for_node("worker-01")
    });
    assert!(matches!(
        result,
        Err(RuntimeError::InvalidConfiguration { .. })
    ));
}

#[tokio::test]
async fn shutdown_cancels_later_operations() -> Result<(), Box<dyn std::error::Error>> {
    let adapter = adapter()?;
    adapter.shutdown().await?;
    assert_eq!(adapter.version().await, Err(RuntimeError::Cancelled));
    let container = rustora_adapters::ContainerId::new("c".repeat(64))?;
    assert_eq!(
        adapter.start_container(&container).await,
        Err(RuntimeError::Cancelled)
    );
    assert_eq!(
        adapter.remove_container(&container).await,
        Err(RuntimeError::Cancelled)
    );
    Ok(())
}

fn sandbox_spec() -> rustora_adapters::PodSandboxSpec {
    rustora_adapters::PodSandboxSpec::new(
        rustora_adapters::SandboxIdentity {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
            attempt: 0,
        },
        1,
        "web-0",
    )
}

fn container_spec(name: &str) -> Result<rustora_adapters::ContainerSpec, RuntimeError> {
    let image = rustora_adapters::ImageId::new(format!("sha256:{}", "0".repeat(64)))?;
    Ok(rustora_adapters::ContainerSpec::new(name, 0, image))
}

#[tokio::test]
async fn invalid_container_changes_are_rejected_before_rpc()
-> Result<(), Box<dyn std::error::Error>> {
    let adapter = adapter()?;
    let sandbox = rustora_adapters::SandboxId::new("a".repeat(64))?;
    let container = rustora_adapters::ContainerId::new("c".repeat(64))?;
    let created = adapter
        .create_container(&sandbox, &sandbox_spec(), &container_spec("../web")?)
        .await
        .map(drop);
    let stopped = adapter
        .stop_container(&container, std::time::Duration::from_hours(1))
        .await;
    for result in [created, stopped] {
        assert!(
            matches!(result, Err(RuntimeError::InvalidSpec { .. })),
            "{result:?}"
        );
    }
    Ok(())
}

#[cfg(not(unix))]
type PlatformCall = (&'static str, Result<(), RuntimeError>);

#[cfg(not(unix))]
async fn platform_image_calls(
    adapter: &ContainerdRuntimeAdapter,
    image: &ImageSpec,
) -> Result<Vec<PlatformCall>, Box<dyn std::error::Error>> {
    use rustora_adapters::{ImageId, ImageRemovalAuthorization};

    Ok(vec![
        ("version", adapter.version().await.map(drop)),
        ("runtime_status", adapter.runtime_status().await.map(drop)),
        ("capabilities", adapter.capabilities().await.map(drop)),
        ("list_images", adapter.list_images().await.map(drop)),
        (
            "inspect_image",
            adapter.inspect_image(image).await.map(drop),
        ),
        ("pull_image", adapter.pull_image(image).await.map(drop)),
        (
            "remove_image",
            adapter
                .remove_image(
                    image,
                    ImageRemovalAuthorization::new(
                        ImageId::new(format!("sha256:{}", "0".repeat(64)))?,
                        "test",
                        "platform check",
                    )?,
                )
                .await,
        ),
        ("image_fs_info", adapter.image_fs_info().await.map(drop)),
    ])
}

#[cfg(not(unix))]
async fn platform_runtime_calls(
    adapter: &ContainerdRuntimeAdapter,
    sandbox: &rustora_adapters::SandboxId,
    container: &rustora_adapters::ContainerId,
) -> Result<Vec<PlatformCall>, Box<dyn std::error::Error>> {
    use rustora_adapters::{ContainerFilter, PodSandboxSpec, SandboxFilter, SandboxIdentity};

    Ok(vec![
        (
            "pod_sandbox_status",
            adapter.pod_sandbox_status(sandbox).await.map(drop),
        ),
        (
            "list_pod_sandboxes",
            adapter.list_pod_sandboxes().await.map(drop),
        ),
        (
            "container_status",
            adapter.container_status(container).await.map(drop),
        ),
        (
            "list_containers",
            adapter.list_containers(Some(sandbox)).await.map(drop),
        ),
        (
            "sandbox_details",
            adapter.sandbox_details(sandbox).await.map(drop),
        ),
        (
            "container_details",
            adapter.container_details(container).await.map(drop),
        ),
        (
            "list_sandboxes_where",
            adapter
                .list_sandboxes_where(&SandboxFilter::default())
                .await
                .map(drop),
        ),
        (
            "list_containers_where",
            adapter
                .list_containers_where(&ContainerFilter::default())
                .await
                .map(drop),
        ),
        (
            "run_pod_sandbox",
            adapter
                .run_pod_sandbox(&PodSandboxSpec::new(
                    SandboxIdentity {
                        namespace: "default".to_owned(),
                        name: "web".to_owned(),
                        uid: "0f8fad5b-d9cb-469f-a165-70867728950e".to_owned(),
                        attempt: 0,
                    },
                    1,
                    "web-0",
                ))
                .await
                .map(drop),
        ),
        ("stop_pod_sandbox", adapter.stop_pod_sandbox(sandbox).await),
        (
            "remove_pod_sandbox",
            adapter.remove_pod_sandbox(sandbox).await,
        ),
        (
            "create_container",
            adapter
                .create_container(sandbox, &sandbox_spec(), &container_spec("web")?)
                .await
                .map(drop),
        ),
        ("start_container", adapter.start_container(container).await),
        (
            "stop_container",
            adapter
                .stop_container(container, std::time::Duration::ZERO)
                .await,
        ),
        (
            "remove_container",
            adapter.remove_container(container).await,
        ),
    ])
}

/// Every later package adds its new methods here.
#[cfg(not(unix))]
#[tokio::test]
async fn every_method_returns_unsupported_platform() -> Result<(), Box<dyn std::error::Error>> {
    use rustora_adapters::{ContainerId, RuntimeState, SandboxId};

    let adapter = adapter()?;
    let image = ImageSpec::new("busybox:1.36");
    let sandbox = SandboxId::new("a".repeat(64))?;
    let container = ContainerId::new("c".repeat(64))?;
    let mut results = platform_image_calls(&adapter, &image).await?;
    results.extend(platform_runtime_calls(&adapter, &sandbox, &container).await?);
    for (method, result) in results {
        assert_eq!(result, Err(RuntimeError::UnsupportedPlatform), "{method}");
    }
    // A probe reports the problem instead of failing.
    let probe = adapter.probe().await?;
    let category = "unsupported_platform";
    assert_eq!(probe.state, RuntimeState::Unsupported { category });
    assert!(!probe.runtime_ready && !probe.network_ready);
    assert_eq!((probe.version, probe.status), (None, None));
    Ok(())
}
