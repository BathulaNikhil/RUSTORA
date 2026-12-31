//! Pull confirmation and removal checks, through the client.

use std::time::Duration;

use tonic::Status;

use super::{Fault, Fixture, IMAGE, RuntimeError, RuntimeOperation, TestResult, online};
use crate::cri::proto;
use crate::error::ImageRemovalRefusal;
use crate::runtime::{ImageRemovalAuthorization, ImageSpec, PullVerification};
use crate::spec::ImageId;

const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn id(text: &str) -> Result<ImageId, Box<dyn std::error::Error>> {
    Ok(ImageId::new(text)?)
}

fn image_id(digit: char) -> String {
    format!("sha256:{}", digit.to_string().repeat(64))
}

/// An image with one tag and one repository digest.
fn stored(id: &str, tag: &str, digest_name: &str) -> proto::Image {
    proto::Image {
        id: id.to_owned(),
        repo_tags: vec![tag.to_owned()],
        repo_digests: vec![digest_name.to_owned()],
        size: 42,
        ..proto::Image::default()
    }
}

/// The lookup by the sent reference finds the image, but its repository digest names another
/// repository. Only the digest check can refuse this pull.
trait TapDigestAlias {
    fn tap_digest_alias(self) -> Self;
}

impl TapDigestAlias for proto::Image {
    fn tap_digest_alias(mut self) -> Self {
        self.repo_tags = vec![format!("registry.example/app@{DIGEST}")];
        self
    }
}

fn removal(expected: &str) -> Result<ImageRemovalAuthorization, Box<dyn std::error::Error>> {
    Ok(ImageRemovalAuthorization::new(
        id(expected)?,
        "tester",
        "contract test",
    )?)
}

fn category<T>(result: &Result<T, RuntimeError>) -> &'static str {
    result
        .as_ref()
        .map_or_else(RuntimeError::category, |_| "ok")
}

#[tokio::test(start_paused = true)]
async fn digest_field_is_sent_and_verified() -> TestResult {
    let fixture = online(|_| {})?;
    let image = ImageSpec {
        digest: Some(DIGEST.to_owned()),
        ..ImageSpec::new("busybox:1.36")
    };
    // The mock stores the digest that was sent, under the repository of the image.
    let sent = format!("docker.io/library/busybox@{DIGEST}");
    fixture.mock.script_pull(
        &image_id('a'),
        Some(proto::Image {
            repo_digests: vec![sent.clone()],
            ..stored(&image_id('a'), "unused", "unused")
        }),
    );
    let pulled = fixture.client.pull_image(&image).await?;
    assert_eq!(fixture.mock.pull_references(), std::slice::from_ref(&sent));
    assert_eq!(pulled.id, id(&image_id('a'))?);
    assert_eq!(pulled.reference, sent);
    assert_eq!(pulled.tag.as_deref(), Some("1.36"));
    assert_eq!(pulled.verification, PullVerification::Digest);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn tag_and_digest_reference_sends_digest() -> TestResult {
    let fixture = online(|_| {})?;
    let reference = format!("registry.example/app:v1@{DIGEST}");
    fixture.mock.script_pull(
        &image_id('b'),
        Some(proto::Image {
            repo_tags: Vec::new(),
            ..stored(
                &image_id('b'),
                "unused",
                &format!("registry.example/app@{DIGEST}"),
            )
        }),
    );
    let pulled = fixture
        .client
        .pull_image(&ImageSpec::new(reference))
        .await?;
    assert_eq!(
        fixture.mock.pull_references(),
        [format!("registry.example/app@{DIGEST}")]
    );
    assert_eq!(pulled.verification, PullVerification::Digest);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn conflicting_digests_are_rejected() -> TestResult {
    let fixture = online(|_| {})?;
    let image = ImageSpec {
        digest: Some(OTHER.to_owned()),
        ..ImageSpec::new(format!("busybox@{DIGEST}"))
    };
    let result = fixture.client.pull_image(&image).await;
    assert_eq!(category(&result), "invalid_image_reference");
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn wrong_repo_digest_fails_the_pull() -> TestResult {
    let fixture = online(|_| {})?;
    // The digest is present, but for another repository.
    fixture.mock.script_pull(
        &image_id('c'),
        Some(
            stored(
                &image_id('c'),
                "unused",
                &format!("registry.example/other@{DIGEST}"),
            )
            .tap_digest_alias(),
        ),
    );
    let image = ImageSpec {
        digest: Some(DIGEST.to_owned()),
        ..ImageSpec::new("registry.example/app:v1")
    };
    let result = fixture.client.pull_image(&image).await;
    assert_eq!(category(&result), "image_pull_failed", "{result:?}");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn pull_success_without_image_fails() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.mock.script_pull(&image_id('d'), None);
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "image_pull_failed", "{result:?}");

    // An answer without a valid ID is not a success either.
    let fixture = online(|_| {})?;
    fixture.mock.script_pull("", None);
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "image_pull_failed", "{result:?}");
    assert_eq!(fixture.mock.calls(RuntimeOperation::ImageStatus), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn reference_and_id_must_agree() -> TestResult {
    let fixture = online(|_| {})?;
    // The pull returns one ID, but the reference names another image.
    fixture.mock.put_image(stored(
        &image_id('e'),
        "docker.io/library/busybox:1.36",
        "unused",
    ));
    fixture.mock.script_pull(
        &image_id('f'),
        Some(stored(&image_id('f'), "unused", "unused")),
    );
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "image_pull_failed", "{result:?}");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn each_confirmation_lookup_is_required() -> TestResult {
    let found = stored(&image_id('a'), "docker.io/library/busybox:1.36", "unused");

    // The ID is there, but the reference finds nothing.
    let fixture = online(|_| {})?;
    fixture
        .mock
        .script_pull(&image_id('a'), Some(found.clone()));
    fixture.mock.script_status(None);
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "image_pull_failed", "{result:?}");

    // The reference finds the image, but the ID finds nothing.
    let fixture = online(|_| {})?;
    fixture
        .mock
        .script_pull(&image_id('a'), Some(found.clone()));
    fixture.mock.script_status(Some(found.clone()));
    fixture.mock.script_status(None);
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "image_pull_failed", "{result:?}");

    // The ID lookup answers with another image.
    let fixture = online(|_| {})?;
    fixture
        .mock
        .script_pull(&image_id('a'), Some(found.clone()));
    fixture.mock.script_status(Some(found));
    fixture
        .mock
        .script_status(Some(stored(&image_id('b'), "unused", "unused")));
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "image_pull_failed", "{result:?}");

    // A successful pull asks by the sent reference and then by the returned ID.
    let fixture = online(|_| {})?;
    let pulled = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await?;
    assert_eq!(
        fixture.mock.status_references(),
        [
            "docker.io/library/busybox:1.36".to_owned(),
            pulled.id.to_string()
        ]
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn tag_pull_is_reported_as_unverified() -> TestResult {
    let fixture = online(|_| {})?;
    let pulled = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await?;
    assert_eq!(pulled.verification, PullVerification::TagOnly);
    assert_eq!(pulled.reference, "docker.io/library/busybox:1.36");
    Ok(())
}

/// Prepares one image that a removal may touch.
fn removable() -> Result<Fixture, Box<dyn std::error::Error>> {
    let fixture = online(|_| {})?;
    fixture.mock.put_image(stored(
        &image_id('a'),
        "docker.io/library/busybox:1.36",
        &format!("docker.io/library/busybox@{DIGEST}"),
    ));
    Ok(fixture)
}

#[tokio::test(start_paused = true)]
async fn removal_refuses_another_id() -> TestResult {
    let fixture = removable()?;
    let result = fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), removal(&image_id('b'))?)
        .await;
    assert!(
        matches!(
            result,
            Err(RuntimeError::ImageRemovalRefused {
                reason: ImageRemovalRefusal::IdMismatch { .. }
            })
        ),
        "{result:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn removal_refuses_a_pinned_image() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.mock.put_image(proto::Image {
        pinned: true,
        repo_digests: Vec::new(),
        ..stored(&image_id('a'), "docker.io/library/busybox:1.36", "unused")
    });
    let result = fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), removal(&image_id('a'))?)
        .await;
    assert_eq!(
        result,
        Err(RuntimeError::ImageRemovalRefused {
            reason: ImageRemovalRefusal::Pinned
        })
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn removal_refuses_other_references() -> TestResult {
    let fixture = removable()?;
    let result = fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), removal(&image_id('a'))?)
        .await;
    assert!(
        matches!(
            result,
            Err(RuntimeError::ImageRemovalRefused {
                reason: ImageRemovalRefusal::OtherReferences { .. }
            })
        ),
        "{result:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);

    // The caller may accept losing the other names.
    let authorization = removal(&image_id('a'))?.accepting_other_references();
    fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), authorization)
        .await?;
    assert!(!fixture.mock.has_image("docker.io/library/busybox:1.36"));
    Ok(())
}

fn container(image: &str) -> proto::Container {
    proto::Container {
        id: "c".repeat(64),
        image_id: image.to_owned(),
        ..proto::Container::default()
    }
}

#[tokio::test(start_paused = true)]
async fn removal_refuses_an_image_in_use() -> TestResult {
    let fixture = removable()?;
    fixture
        .mock
        .add_container(&"c".repeat(64), container(&image_id('a')));
    let authorization = removal(&image_id('a'))?.accepting_other_references();
    let result = fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), authorization)
        .await;
    assert!(
        matches!(
            result,
            Err(RuntimeError::ImageRemovalRefused {
                reason: ImageRemovalRefusal::InUse { .. }
            })
        ),
        "{result:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn removal_refuses_when_a_container_image_is_unknown() -> TestResult {
    let fixture = removable()?;
    fixture
        .mock
        .add_container(&"c".repeat(64), container("busybox:1.36"));
    let authorization = removal(&image_id('a'))?.accepting_other_references();
    let result = fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), authorization)
        .await;
    assert!(
        matches!(
            result,
            Err(RuntimeError::ImageRemovalRefused {
                reason: ImageRemovalRefusal::UseUnknown { .. }
            })
        ),
        "{result:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn removal_refuses_when_the_container_list_fails() -> TestResult {
    let fixture = removable()?;
    fixture.mock.script(
        RuntimeOperation::ListContainers,
        vec![Fault::unavailable(); 8],
    );
    let authorization = removal(&image_id('a'))?.accepting_other_references();
    let result = fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), authorization)
        .await;
    assert!(
        matches!(
            result,
            Err(RuntimeError::ImageRemovalRefused {
                reason: ImageRemovalRefusal::UseUnknown { .. }
            })
        ),
        "{result:?}"
    );
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn removing_an_absent_image_succeeds() -> TestResult {
    let fixture = online(|_| {})?;
    fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), removal(&image_id('a'))?)
        .await?;
    assert_eq!(fixture.mock.calls(RuntimeOperation::RemoveImage), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn removal_needs_an_actor_and_a_reason() -> TestResult {
    for (actor, reason) in [("", "why"), ("who", ""), ("who", "line\nbreak")] {
        assert!(
            ImageRemovalAuthorization::new(id(&image_id('a'))?, actor, reason).is_err(),
            "{actor:?} {reason:?}"
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn removal_is_audited_with_actor_and_reason() -> TestResult {
    let logs = crate::cri::testing::LogCapture::default();
    let _guard = tracing::subscriber::set_default(logs.clone());
    let fixture = online(|_| {})?;
    fixture.mock.put_image(proto::Image {
        repo_digests: Vec::new(),
        ..stored(&image_id('a'), "docker.io/library/busybox:1.36", "unused")
    });
    fixture
        .client
        .remove_image(&ImageSpec::new(IMAGE), removal(&image_id('a'))?)
        .await?;
    let events: Vec<_> = logs
        .take()
        .into_iter()
        .filter(|event| event.target == "rustora::cri::audit")
        .collect();
    let [_, end] = events.as_slice() else {
        return Err(format!("{events:?}").into());
    };
    assert_eq!(end.field("operation"), Some("remove_image"));
    assert_eq!(end.field("actor"), Some("tester"));
    assert_eq!(end.field("reason"), Some("contract test"));
    assert_eq!(end.field("outcome"), Some("succeeded"));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn pull_retries_only_when_runtime_or_registry_is_unavailable() -> TestResult {
    let fixture = online(|_| {})?;
    fixture.mock.script(
        RuntimeOperation::PullImage,
        [Fault::Fail(Status::unknown(
            "dial tcp: connect: connection refused",
        ))],
    );
    fixture.client.pull_image(&ImageSpec::new(IMAGE)).await?;
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 2);

    let fixture = online(|_| {})?;
    fixture.mock.script(
        RuntimeOperation::PullImage,
        [Fault::Fail(Status::unauthenticated("denied"))],
    );
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "authentication_failed");
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn pull_deadline_is_not_retried() -> TestResult {
    let fixture = online(|config| config.pull_timeout = Duration::from_secs(2))?;
    fixture
        .mock
        .script(RuntimeOperation::PullImage, [Fault::HANG]);
    let result = fixture.client.pull_image(&ImageSpec::new(IMAGE)).await;
    assert_eq!(category(&result), "deadline_exceeded", "{result:?}");
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn concurrent_pulls_are_not_merged() -> TestResult {
    let fixture = online(|_| {})?;
    let image = ImageSpec::new(IMAGE);
    let (first, second) = tokio::join!(
        fixture.client.pull_image(&image),
        fixture.client.pull_image(&image)
    );
    first?;
    second?;
    assert_eq!(fixture.mock.calls(RuntimeOperation::PullImage), 2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn confirm_image_finds_only_that_id() -> TestResult {
    let fixture = online(|_| {})?;
    fixture
        .mock
        .put_image(stored(&image_id('a'), "unused", "unused"));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let found = fixture
        .client
        .confirm_image(&id(&image_id('a'))?, deadline)
        .await?;
    assert_eq!(found.id, image_id('a'));
    let missing = fixture
        .client
        .confirm_image(&id(&image_id('b'))?, deadline)
        .await;
    assert_eq!(category(&missing), "image_not_found");
    Ok(())
}
