//! Image reference normalization and validation.

use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::ImageSpec;

const MAX_IMAGE_REF_LEN: usize = 512;

/// The registry of a name without a host.
pub(crate) const DOCKER_REGISTRY: &str = "docker.io";
/// An old name for the same registry.
const LEGACY_DOCKER_REGISTRY: &str = "index.docker.io";
/// The repository prefix that Docker Hub adds to a name with one part.
const DOCKER_LIBRARY: &str = "library";

/// Validated image reference used for CRI image RPCs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedImageRef {
    pub canonical: String,
}

impl NormalizedImageRef {
    /// The registry that the runtime will contact, by the rule that containerd uses: the first
    /// part is a host only if it cannot be a repository name.
    pub(crate) fn registry(&self) -> &str {
        registry_of(&self.canonical)
    }
}

/// The registry of a reference, by the rule of [`NormalizedImageRef::registry`].
fn registry_of(reference: &str) -> &str {
    match reference.split_once('/') {
        Some((host, _)) if is_registry(host) => host,
        _ => DOCKER_REGISTRY,
    }
}

/// True when the first part of a name is a registry and not a repository.
fn is_registry(host: &str) -> bool {
    host != LEGACY_DOCKER_REGISTRY
        && (host.contains(['.', ':'])
            || host == "localhost"
            || host.contains(|ch: char| ch.is_ascii_uppercase()))
}

/// A validated reference, split into its parts (`G2E-DEC-18`).
///
/// The repository is the name that containerd gives the image: the registry, then the path,
/// with `docker.io/library/` added where Docker Hub adds it. So `busybox` and
/// `index.docker.io/library/busybox` have the same repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageReference {
    canonical: String,
    repository: String,
    tag: Option<String>,
    digest: Option<String>,
}

impl ImageReference {
    /// The reference as the caller wrote it, trimmed.
    pub(crate) fn canonical(&self) -> &str {
        &self.canonical
    }

    pub(crate) fn repository(&self) -> &str {
        &self.repository
    }

    pub(crate) fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    pub(crate) fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// What a pull sends. With a digest the tag is left out, because the digest decides.
    pub(crate) fn pull_reference(&self) -> String {
        match (&self.digest, &self.tag) {
            (Some(digest), _) => format!("{}@{digest}", self.repository),
            (None, Some(tag)) => format!("{}:{tag}", self.repository),
            (None, None) => format!("{}:latest", self.repository),
        }
    }

    /// The same reference in the form that credentials are bound to.
    pub(crate) fn normalized(&self) -> NormalizedImageRef {
        NormalizedImageRef {
            canonical: self.canonical.clone(),
        }
    }
}

/// Validates an [`ImageSpec`] and splits it (`G2E-DEC-18`).
///
/// `ImageSpec.digest` is combined into the reference. If the reference has a digest too, the
/// two must be equal.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidImageReference`] when the reference or digest is malformed,
/// or when the two digests differ.
pub(crate) fn parse_image_spec(image: &ImageSpec) -> RuntimeResult<ImageReference> {
    let canonical = normalize_image_reference(&image.image_reference)?;
    let field = match &image.digest {
        Some(digest) => {
            validate_digest(digest)?;
            if let Some((_, existing)) = canonical.split_once('@')
                && existing != digest
            {
                return Err(invalid("image digest does not match the reference digest"));
            }
            Some(digest.clone())
        }
        None => None,
    };
    if let Some(auth) = &image.auth
        && (auth
            .username
            .as_ref()
            .is_some_and(|value| value.chars().any(char::is_control))
            || auth.server_address.as_ref().is_some_and(|value| {
                value
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace())
            }))
    {
        return Err(invalid(
            "registry authentication fields contain invalid characters",
        ));
    }
    let mut reference = split_reference(canonical);
    // The digest field counts like a digest in the reference.
    if reference.digest.is_none() {
        reference.digest = field;
    }
    Ok(reference)
}

/// Splits a reference that [`normalize_image_reference`] accepted.
fn split_reference(canonical: String) -> ImageReference {
    let (name_and_tag, digest) = match canonical.split_once('@') {
        Some((name, digest)) => (name, Some(digest.to_owned())),
        None => (canonical.as_str(), None),
    };
    let (name, tag) = match split_tag(name_and_tag) {
        Some((name, tag)) => (name, Some(tag.to_owned())),
        None => (name_and_tag, None),
    };
    ImageReference {
        repository: repository_of(name),
        canonical,
        tag,
        digest,
    }
}

/// The name that containerd gives the repository `name`, which has no tag and no digest.
pub(crate) fn repository_name(name: &str) -> String {
    repository_of(name)
}

/// The name that containerd gives the repository of `name`.
fn repository_of(name: &str) -> String {
    let name = name
        .strip_prefix(LEGACY_DOCKER_REGISTRY)
        .and_then(|rest| rest.strip_prefix('/'))
        .map_or(name, |rest| rest);
    match name.split_once('/') {
        Some((host, _)) if is_registry(host) || host == DOCKER_REGISTRY => {
            if let Some(rest) = name.strip_prefix("docker.io/")
                && !rest.contains('/')
            {
                format!("docker.io/{DOCKER_LIBRARY}/{rest}")
            } else {
                name.to_owned()
            }
        }
        Some(_) => format!("{DOCKER_REGISTRY}/{name}"),
        None => format!("{DOCKER_REGISTRY}/{DOCKER_LIBRARY}/{name}"),
    }
}

/// Validates and normalizes an [`ImageSpec`] before any CRI image call.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidImageReference`] when the reference or digest is malformed.
pub fn validate_image_spec(image: &ImageSpec) -> RuntimeResult<NormalizedImageRef> {
    let canonical = normalize_image_reference(&image.image_reference)?;
    if let Some(digest) = &image.digest {
        validate_digest(digest)?;
        if let Some((_, existing)) = canonical.split_once('@')
            && existing != digest
        {
            return Err(RuntimeError::InvalidImageReference {
                detail: "image digest does not match the reference digest".to_owned(),
            });
        }
    }
    if let Some(auth) = &image.auth
        && (auth
            .username
            .as_ref()
            .is_some_and(|value| value.chars().any(char::is_control))
            || auth.server_address.as_ref().is_some_and(|value| {
                value
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace())
            }))
    {
        return Err(RuntimeError::InvalidImageReference {
            detail: "registry authentication fields contain invalid characters".to_owned(),
        });
    }
    Ok(NormalizedImageRef { canonical })
}

/// Normalizes a raw image reference.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidImageReference`] for empty, unsafe, or malformed values.
pub fn normalize_image_reference(raw: &str) -> RuntimeResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image reference must not be empty".to_owned(),
        });
    }
    if trimmed.len() > MAX_IMAGE_REF_LEN {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image reference exceeds 512 bytes".to_owned(),
        });
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image reference must not contain whitespace or control characters".to_owned(),
        });
    }
    if trimmed.contains("://") || trimmed.contains('@') && !trimmed.contains("@sha256:") {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image reference must not contain URL schemes or embedded credentials"
                .to_owned(),
        });
    }
    if trimmed.contains("..") || trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image reference contains an illegal path component".to_owned(),
        });
    }

    let (name_and_tag, digest) = match trimmed.split_once('@') {
        Some((name, digest)) => {
            validate_digest(digest)?;
            (name, Some(digest))
        }
        None => (trimmed, None),
    };

    if name_and_tag.is_empty() {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image name must not be empty".to_owned(),
        });
    }

    let name = if let Some((name, tag)) = split_tag(name_and_tag) {
        if name.is_empty() || tag.is_empty() || tag.contains('/') {
            return Err(RuntimeError::InvalidImageReference {
                detail: "image tag is malformed".to_owned(),
            });
        }
        if !is_valid_name(name) || !is_valid_tag(tag) {
            return Err(RuntimeError::InvalidImageReference {
                detail: "image name or tag contains illegal characters".to_owned(),
            });
        }
        name
    } else if is_valid_name(name_and_tag) {
        name_and_tag
    } else {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image name contains illegal characters".to_owned(),
        });
    };
    // A colon is a port, so only the registry can have one, followed by digits (`G2E-DEC-18`).
    let mut parts = name.split('/');
    let first = parts.next().unwrap_or_default();
    let port_is_bad = first.split_once(':').is_some_and(|(_, port)| {
        port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit())
    });
    if port_is_bad || parts.any(|part| part.contains(':')) {
        return Err(invalid(
            "a colon is valid only as the port of the registry, written in digits",
        ));
    }

    Ok(match digest {
        Some(digest) => format!("{name_and_tag}@{digest}"),
        None => name_and_tag.to_owned(),
    })
}

fn split_tag(name_and_tag: &str) -> Option<(&str, &str)> {
    let slash = name_and_tag.rfind('/');
    let colon = name_and_tag.rfind(':')?;
    if slash.is_some_and(|idx| colon < idx) {
        return None;
    }
    Some((&name_and_tag[..colon], &name_and_tag[colon + 1..]))
}

fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('/').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':'))
        })
}

fn is_valid_tag(tag: &str) -> bool {
    let mut chars = tag.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphanumeric() || first == '_' => {}
        _ => return false,
    }
    tag.len() <= 128 && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn validate_digest(digest: &str) -> RuntimeResult<()> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(RuntimeError::InvalidImageReference {
            detail: "image digest must use the sha256:<hex> form".to_owned(),
        });
    };
    // Lowercase only, so that one digest has one spelling (`G2E-DEC-18`).
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(
            "image digest must be 64 lowercase SHA-256 hex characters",
        ));
    }
    Ok(())
}

fn invalid(detail: &str) -> RuntimeError {
    RuntimeError::InvalidImageReference {
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_common_image_references() {
        for value in [
            "busybox",
            "busybox:1.36",
            "docker.io/library/busybox:1.36",
            "localhost:5000/test/app:v1",
            "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(normalize_image_reference(value).is_ok(), "{value}");
        }
    }

    #[test]
    fn registry_table() -> RuntimeResult<()> {
        for (reference, registry) in [
            ("registry.example/app:v1", "registry.example"),
            ("registry.example:5000/team/app", "registry.example:5000"),
            ("localhost/app", "localhost"),
            ("localhost:5000/app", "localhost:5000"),
            ("Registry/app", "Registry"),
            ("docker.io/library/app", "docker.io"),
            ("index.docker.io/library/app", "docker.io"),
            ("busybox", "docker.io"),
            ("busybox:1.36", "docker.io"),
            ("team/app:1.36", "docker.io"),
            // Without a slash there is no host, whatever the name looks like.
            ("registry.example", "docker.io"),
            ("localhost:5000", "docker.io"),
        ] {
            let canonical = normalize_image_reference(reference)?;
            let normalized = NormalizedImageRef { canonical };
            assert_eq!(normalized.registry(), registry, "{reference}");
        }
        Ok(())
    }

    #[test]
    fn rejects_unsafe_or_malformed_references() {
        for value in [
            "",
            "   ",
            "https://example.invalid/app",
            "user:pass@registry.example/app:v1",
            "app name",
            "../etc/passwd",
            "app@sha256:abcd",
        ] {
            assert!(normalize_image_reference(value).is_err(), "{value}");
        }
    }

    fn parsed(reference: &str, digest: Option<&str>) -> RuntimeResult<ImageReference> {
        parse_image_spec(&ImageSpec {
            digest: digest.map(str::to_owned),
            ..ImageSpec::new(reference)
        })
    }

    #[test]
    fn reference_parsing_table() -> RuntimeResult<()> {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let table = [
            ("busybox", "docker.io/library/busybox:latest", None),
            (
                "busybox:1.36",
                "docker.io/library/busybox:1.36",
                Some("1.36"),
            ),
            ("team/app", "docker.io/team/app:latest", None),
            (
                "docker.io/busybox:1",
                "docker.io/library/busybox:1",
                Some("1"),
            ),
            (
                "index.docker.io/library/busybox",
                "docker.io/library/busybox:latest",
                None,
            ),
            (
                "localhost:5000/team/app:v1",
                "localhost:5000/team/app:v1",
                Some("v1"),
            ),
            ("Registry/app", "Registry/app:latest", None),
        ];
        for (reference, pull, tag) in table {
            let image = parsed(reference, None)?;
            assert_eq!(image.pull_reference(), pull, "{reference}");
            assert_eq!(image.tag(), tag, "{reference}");
            assert_eq!(image.digest(), None, "{reference}");
        }
        // With a digest, the tag is not sent.
        let image = parsed(&format!("busybox:1.36@{digest}"), None)?;
        assert_eq!(
            image.pull_reference(),
            format!("docker.io/library/busybox@{digest}")
        );
        assert_eq!(
            (image.tag(), image.digest()),
            (Some("1.36"), Some(&*digest))
        );
        // The digest field is combined into the reference.
        let image = parsed("busybox:1.36", Some(&digest))?;
        assert_eq!(
            image.pull_reference(),
            format!("docker.io/library/busybox@{digest}")
        );
        assert_eq!(image.canonical(), "busybox:1.36");
        assert!(parsed(&format!("busybox@{digest}"), Some(&digest)).is_ok());
        Ok(())
    }

    #[test]
    fn conflicting_digests_are_rejected() {
        let one = format!("sha256:{}", "a".repeat(64));
        let other = format!("sha256:{}", "b".repeat(64));
        assert!(parsed(&format!("busybox@{one}"), Some(&other)).is_err());
        for bad in [
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "g".repeat(64)),
            "a".repeat(64),
            format!("sha512:{}", "a".repeat(64)),
        ] {
            assert!(parsed("busybox", Some(&bad)).is_err(), "{bad}");
            assert!(normalize_image_reference(&format!("busybox@{bad}")).is_err());
        }
    }

    #[test]
    fn a_colon_is_only_a_registry_port() {
        for good in [
            "localhost:5000/app",
            "registry.example:5000/team/app:v1",
            "busybox:1.36",
            // A first part with a port is a registry, as containerd reads it.
            "team:1/app",
        ] {
            assert!(normalize_image_reference(good).is_ok(), "{good}");
        }
        for bad in [
            "registry.example/team:1/app",
            "a:b/c:d",
            "localhost:/app",
            "localhost:http/app",
            "localhost:123456/app",
        ] {
            assert!(normalize_image_reference(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_mismatched_digest_fields() {
        let spec = ImageSpec {
            image_reference:
                "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            digest: Some(
                "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    .to_owned(),
            ),
            auth: None,
        };
        assert!(validate_image_spec(&spec).is_err());
    }
}
