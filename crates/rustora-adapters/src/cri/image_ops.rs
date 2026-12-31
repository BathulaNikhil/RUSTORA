//! Image pull, inspection and removal (`G2E-DEC-18`, `G2E-DEC-19`).
//!
//! A pull is a success only after the runtime confirms the image, by the reference that was
//! sent and by the ID that the pull returned, and only if both answers name the same image.
//! With a digest, that digest must be one of the image's repository digests.
//!
//! A removal first proves what it removes: the expected ID, a fresh read, no pin, no
//! container that uses the image or whose image is unknown, and no other names unless the
//! caller accepted losing them. A check that cannot be made refuses the removal.

use tokio::time::Instant;

use super::audit::{AuditRecord, NewObject};
use super::client::CriClient;
use super::credentials::bind_auth;
use super::image::{ImageReference, parse_image_spec};
use super::inspect::AnyContainer;
use super::operation::RuntimeOperation;
use super::proto;
use super::sanitize::{Redactor, sanitize_runtime_detail};
use crate::error::{ImageRemovalRefusal, RuntimeError, RuntimeResult};
use crate::runtime::{
    ImageInfo, ImageRemovalAuthorization, ImageSpec, PullVerification, PulledImage,
};
use crate::spec::ImageId;

/// Longest text of the runtime that an error repeats.
const MAX_NAMES: usize = 8;

impl CriClient {
    pub(crate) async fn list_images(&self) -> RuntimeResult<Vec<ImageInfo>> {
        let reply = self
            .executor
            .run(
                RuntimeOperation::ListImages,
                "container runtime",
                self.operation_deadline(),
                |mut attempt| async move {
                    let request = attempt.request(proto::ListImagesRequest { filter: None })?;
                    attempt.clients.image.list_images(request).await
                },
            )
            .await?;
        Ok(reply.images.into_iter().map(image_info).collect())
    }

    pub(crate) async fn inspect_image(&self, image: &ImageSpec) -> RuntimeResult<ImageInfo> {
        let reference = parse_image_spec(image)?;
        // The same spelling that a pull sends, so both find the same image.
        self.image_by(&reference.pull_reference(), self.operation_deadline())
            .await?
            .ok_or_else(|| RuntimeError::ImageNotFound {
                image: reference.canonical().to_owned(),
            })
    }

    /// Pulls the image and confirms it (`G2E-DEC-18`). The whole pull, including the
    /// confirmation and every retry, has one deadline.
    pub(crate) async fn pull_image(&self, image: &ImageSpec) -> RuntimeResult<PulledImage> {
        let reference = parse_image_spec(image)?;
        let (auth, redactor) = match &image.auth {
            Some(auth) => {
                let bound = bind_auth(&reference.normalized(), auth)?;
                (Some(bound.message), bound.redactor)
            }
            None => (None, Redactor::default()),
        };
        let deadline = Instant::now() + self.pull_timeout();
        let pull = self.pull_and_confirm(&reference, image, auth, &redactor, deadline);
        AuditRecord::pull_image(&reference.normalized())
            .run(pull, |pulled| NewObject::Image(pulled.id.clone()))
            .await
    }

    async fn pull_and_confirm(
        &self,
        reference: &ImageReference,
        image: &ImageSpec,
        auth: Option<proto::AuthConfig>,
        redactor: &Redactor,
        deadline: Instant,
    ) -> RuntimeResult<PulledImage> {
        let sent = reference.pull_reference();
        let user_specified = image.image_reference.trim().to_owned();
        let auth = &auth;
        let reply = self
            .executor
            .run_with_secrets(
                RuntimeOperation::PullImage,
                &sent,
                deadline,
                redactor,
                |mut attempt| {
                    let (sent, user_specified) = (sent.clone(), user_specified.clone());
                    async move {
                        let request = attempt.request(proto::PullImageRequest {
                            image: Some(image_spec(&sent, &user_specified)),
                            auth: auth.clone(),
                            sandbox_config: None,
                        })?;
                        attempt.clients.image.pull_image(request).await
                    }
                },
            )
            .await?;
        let returned = ImageId::new(reply.image_ref.trim())
            .map_err(|_| pull_failed("the runtime returned no valid image ID for the pull"))?;

        let by_reference = self
            .image_by(&sent, deadline)
            .await?
            .ok_or_else(|| pull_failed("the runtime does not find the image by its reference"))?;
        let by_id = self
            .image_by(returned.as_str(), deadline)
            .await?
            .ok_or_else(|| pull_failed("the runtime does not find the image by its ID"))?;
        if by_reference.id != returned.as_str() || by_id.id != returned.as_str() {
            return Err(pull_failed(
                "the reference and the returned ID name different images",
            ));
        }
        let verification = match reference.digest() {
            Some(digest) => {
                if !has_repo_digest(&by_id, reference.repository(), digest) {
                    return Err(pull_failed(
                        "the image does not have the requested digest in its repository",
                    ));
                }
                PullVerification::Digest
            }
            None => PullVerification::TagOnly,
        };
        Ok(PulledImage {
            id: returned,
            reference: sent,
            tag: reference.tag().map(str::to_owned),
            verification,
        })
    }

    /// Removes the image if every check of `G2E-DEC-19` passes. An absent image is a success.
    pub(crate) async fn remove_image(
        &self,
        image: &ImageSpec,
        authorization: ImageRemovalAuthorization,
    ) -> RuntimeResult<()> {
        let reference = parse_image_spec(image)?;
        let deadline = self.operation_deadline();
        let removal = self.remove_checked(&reference, &authorization, deadline);
        AuditRecord::remove_image(
            &reference.normalized(),
            &authorization.expected_id,
            &authorization.actor,
            &authorization.reason,
        )
        .run(removal, |()| NewObject::None)
        .await
    }

    async fn remove_checked(
        &self,
        reference: &ImageReference,
        authorization: &ImageRemovalAuthorization,
        deadline: Instant,
    ) -> RuntimeResult<()> {
        let Some(image) = self.image_by(&reference.pull_reference(), deadline).await? else {
            return Ok(());
        };
        let expected = &authorization.expected_id;
        if image.id != expected.as_str() {
            return Err(refused(ImageRemovalRefusal::IdMismatch {
                expected: expected.to_string(),
                actual: sanitize_runtime_detail(&image.id),
            }));
        }
        if image.pinned {
            return Err(refused(ImageRemovalRefusal::Pinned));
        }
        // The names are read before the containers, so a container that appears later is the
        // only race that is left. It is named in the lock.
        let others = other_references(&image, reference);
        if !others.is_empty() && !authorization.accept_other_references {
            return Err(refused(ImageRemovalRefusal::OtherReferences {
                references: others,
            }));
        }
        let containers = self
            .any_containers_by(None, deadline)
            .await
            .map_err(|error| {
                refused(ImageRemovalRefusal::UseUnknown {
                    detail: error.category().to_owned(),
                })
            })?;
        if let Some(reason) = used_by(&containers, expected) {
            return Err(refused(reason));
        }

        let id = expected.to_string();
        self.executor
            .run(
                RuntimeOperation::RemoveImage,
                &id,
                deadline,
                |mut attempt| {
                    let id = id.clone();
                    async move {
                        let request = attempt.request(proto::RemoveImageRequest {
                            image: Some(image_spec(&id, "")),
                        })?;
                        attempt.clients.image.remove_image(request).await
                    }
                },
            )
            .await?;
        Ok(())
    }

    /// Checks that the runtime has the image `id`, and returns it. Called before a container
    /// is created.
    pub(super) async fn confirm_image(
        &self,
        id: &ImageId,
        deadline: Instant,
    ) -> RuntimeResult<ImageInfo> {
        let image = self.image_by(id.as_str(), deadline).await?.ok_or_else(|| {
            RuntimeError::ImageNotFound {
                image: id.to_string(),
            }
        })?;
        if image.id != id.as_str() {
            return Err(RuntimeError::Internal {
                detail: "the runtime answered with another image".to_owned(),
            });
        }
        Ok(image)
    }

    /// `ImageStatus` for a reference or an ID. `None` when the runtime has no such image.
    async fn image_by(
        &self,
        reference: &str,
        deadline: Instant,
    ) -> RuntimeResult<Option<ImageInfo>> {
        let reply = self
            .executor
            .run(
                RuntimeOperation::ImageStatus,
                reference,
                deadline,
                |mut attempt| async move {
                    let request = attempt.request(proto::ImageStatusRequest {
                        image: Some(image_spec(reference, reference)),
                        verbose: false,
                    })?;
                    attempt.clients.image.image_status(request).await
                },
            )
            .await;
        match reply {
            Ok(reply) => Ok(reply.image.map(image_info)),
            // Some runtimes answer `NotFound` instead of an empty reply.
            Err(RuntimeError::ImageNotFound { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// True when `image` has `digest` as a repository digest of `repository`.
fn has_repo_digest(image: &ImageInfo, repository: &str, digest: &str) -> bool {
    image.repo_digests.iter().any(|entry| {
        entry
            .rsplit_once('@')
            .is_some_and(|(name, found)| found == digest && same_repository(name, repository))
    })
}

/// Compares repository names after both are written the way containerd writes them.
fn same_repository(name: &str, repository: &str) -> bool {
    super::image::repository_name(name) == repository
}

/// The names of the image other than the one the caller asked to remove.
fn other_references(image: &ImageInfo, reference: &ImageReference) -> Vec<String> {
    let requested = reference.pull_reference();
    let tags = image
        .repo_tags
        .iter()
        .filter(|tag| **tag != requested && !names_same_tag(tag, reference));
    let digests = image
        .repo_digests
        .iter()
        .filter(|digest| **digest != requested);
    tags.chain(digests)
        .take(MAX_NAMES)
        .map(|name| sanitize_runtime_detail(name))
        .collect()
}

/// True when `tag` is the tag that the caller named, in any spelling of the repository.
fn names_same_tag(tag: &str, reference: &ImageReference) -> bool {
    let Some(wanted) = reference.tag() else {
        return false;
    };
    // The tag follows the last colon, unless that colon belongs to a registry port.
    let colon = tag
        .rfind(':')
        .filter(|colon| tag.rfind('/').is_none_or(|slash| *colon > slash));
    colon.is_some_and(|colon| {
        tag.get(colon + 1..) == Some(wanted)
            && tag
                .get(..colon)
                .is_some_and(|name| super::image::repository_name(name) == reference.repository())
    })
}

/// Why a container prevents the removal, if one does.
fn used_by(containers: &[AnyContainer], image: &ImageId) -> Option<ImageRemovalRefusal> {
    for container in containers {
        if container.image_ids.is_empty() {
            return Some(ImageRemovalRefusal::UseUnknown {
                detail: "a container does not say which image it uses".to_owned(),
            });
        }
        if container.image_ids.contains(image) {
            let name = container
                .id
                .as_ref()
                .map_or_else(|| "with an unreadable ID".to_owned(), ToString::to_string);
            return Some(ImageRemovalRefusal::InUse { container: name });
        }
    }
    None
}

fn image_info(image: proto::Image) -> ImageInfo {
    ImageInfo {
        id: image.id,
        repo_tags: image.repo_tags,
        repo_digests: image.repo_digests,
        size_bytes: image.size,
        pinned: image.pinned,
    }
}

pub(super) fn image_spec(image: &str, user_specified_image: &str) -> proto::ImageSpec {
    proto::ImageSpec {
        image: image.to_owned(),
        annotations: std::collections::HashMap::new(),
        user_specified_image: user_specified_image.to_owned(),
        runtime_handler: String::new(),
    }
}

fn pull_failed(detail: &str) -> RuntimeError {
    RuntimeError::ImagePullFailed {
        detail: detail.to_owned(),
    }
}

fn refused(reason: ImageRemovalRefusal) -> RuntimeError {
    RuntimeError::ImageRemovalRefused { reason }
}
