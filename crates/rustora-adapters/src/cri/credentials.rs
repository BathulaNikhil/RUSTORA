//! Ties registry credentials to one registry (`G2E-DEC-18`) and to the removal of these
//! credentials from errors (`G2E-DEC-20`).

use super::image::{DOCKER_REGISTRY, NormalizedImageRef};
use super::proto;
use super::sanitize::Redactor;
use crate::error::{RuntimeError, RuntimeResult};
use crate::runtime::RegistryAuth;
use crate::secret::SecretString;

/// The host that containerd contacts for `docker.io`.
const DOCKER_REGISTRY_HOST: &str = "registry-1.docker.io";

/// Credentials for one pull. The two parts come only together, so a call that sends
/// credentials also has what removes them from its errors.
#[derive(Debug)]
pub(super) struct BoundAuth {
    pub(super) message: proto::AuthConfig,
    pub(super) redactor: Redactor,
}

/// Prepares `auth` for pulling `image`.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidSpec`] when `auth` holds no secret, or is not explicitly for
/// the registry of `image`. The error does not repeat any value.
pub(super) fn bind_auth(
    image: &NormalizedImageRef,
    auth: &RegistryAuth,
) -> RuntimeResult<BoundAuth> {
    let RegistryAuth {
        username,
        password,
        auth,
        server_address,
        identity_token,
        registry_token,
    } = auth;
    let registry = image.registry();
    match server_address.as_deref() {
        None | Some("") => return Err(invalid("registry credentials need a server address")),
        Some(address) if address != registry => {
            return Err(invalid(
                "registry credentials are for another registry than the image",
            ));
        }
        Some(_) => {}
    }
    let username = username.as_deref().unwrap_or_default();
    let [password, auth, identity_token, registry_token] =
        [password, auth, identity_token, registry_token]
            .map(|secret| secret.as_ref().map_or("", SecretString::expose_secret));
    let secrets = [password, auth, identity_token, registry_token];
    if secrets.iter().all(|secret| secret.is_empty()) {
        return Err(invalid("registry credentials contain no secret"));
    }

    let mut redactor = Redactor::default();
    for secret in secrets {
        redactor.hide(secret.as_bytes());
    }
    if !password.is_empty() {
        redactor.hide_base64_of(format!("{username}:{password}").as_bytes());
    }
    // `auth` is the base64 form of `user:password`. containerd decodes it, and repeats the
    // decoded text in an error if it has no colon.
    if let Some(decoded) = decode_base64(auth) {
        redactor.hide(&decoded);
        if let Some(colon) = decoded.iter().position(|byte| *byte == b':') {
            let password = decoded.get(colon + 1..).unwrap_or_default();
            redactor.hide(password);
            // containerd removes zero bytes from the end.
            let zeros = password.iter().rev().take_while(|byte| **byte == 0).count();
            redactor.hide(password.get(..password.len() - zeros).unwrap_or_default());
        }
    }

    Ok(BoundAuth {
        message: proto::AuthConfig {
            username: username.to_owned(),
            password: password.to_owned(),
            auth: auth.to_owned(),
            server_address: server_url(registry),
            identity_token: identity_token.to_owned(),
            registry_token: registry_token.to_owned(),
        },
        redactor,
    })
}

/// The form of the address that containerd understands. It parses a URL and uses the
/// credentials only for exactly that host. It ignores the credentials, without an error, when
/// the address is a bare name such as `docker.io`.
fn server_url(registry: &str) -> String {
    let host = if registry == DOCKER_REGISTRY {
        DOCKER_REGISTRY_HOST
    } else {
        registry
    };
    format!("https://{host}")
}

fn invalid(detail: &str) -> RuntimeError {
    RuntimeError::InvalidSpec {
        detail: detail.to_owned(),
    }
}

/// Reads standard and URL-safe base64, with or without padding.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut bits = 0_u32;
    let mut pending = 0;
    for ch in text.trim().trim_end_matches('=').bytes() {
        let value = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        pending += 6;
        if pending >= 8 {
            pending -= 8;
            let [.., byte] = (bits >> pending).to_be_bytes();
            out.push(byte);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cri::image::normalize_image_reference;

    fn image(reference: &str) -> RuntimeResult<NormalizedImageRef> {
        Ok(NormalizedImageRef {
            canonical: normalize_image_reference(reference)?,
        })
    }

    fn login(password: &str, server: Option<&str>) -> RegistryAuth {
        RegistryAuth {
            username: Some("alice".to_owned()),
            password: Some(SecretString::new(password)),
            server_address: server.map(str::to_owned),
            ..RegistryAuth::default()
        }
    }

    #[test]
    fn credentials_need_matching_registry() -> RuntimeResult<()> {
        for (reference, server) in [
            ("registry.example/app:v1", "registry.example"),
            ("registry.example:5000/app", "registry.example:5000"),
            ("localhost/app", "localhost"),
        ] {
            let bound = bind_auth(&image(reference)?, &login("hunter2XYZ", Some(server)))?;
            assert_eq!(bound.message.server_address, format!("https://{server}"));
            assert_eq!(bound.message.password, "hunter2XYZ");
        }
        for (reference, server) in [
            ("registry.example/app", None),
            ("registry.example/app", Some("")),
            ("registry.example/app", Some("evil.example")),
            (
                "registry.example/app",
                Some("registry.example.evil.example"),
            ),
            ("registry.example/app", Some("registry.example:5000")),
            ("registry.example:5000/app", Some("registry.example")),
            ("registry.example/app", Some("Registry.Example")),
            ("registry.example/app", Some("https://registry.example")),
            ("registry.example/app", Some("registry.example/app")),
            ("registry.example/app", Some("docker.io")),
            ("registry.example/app", Some("hunter2XYZ@registry.example")),
        ] {
            let result = bind_auth(&image(reference)?, &login("hunter2XYZ", server));
            let text = format!("{result:?}");
            assert!(
                matches!(result, Err(RuntimeError::InvalidSpec { .. })),
                "{reference} {server:?}: {text}"
            );
            assert!(!text.contains("hunter2XYZ"), "{text}");
        }
        Ok(())
    }

    #[test]
    fn unqualified_image_uses_docker_io() -> RuntimeResult<()> {
        for reference in ["busybox", "team/app:1", "docker.io/library/busybox"] {
            let image = image(reference)?;
            let bound = bind_auth(&image, &login("hunter2XYZ", Some("docker.io")))?;
            assert_eq!(
                bound.message.server_address, "https://registry-1.docker.io",
                "{reference}"
            );
            for server in ["registry.example", "registry-1.docker.io", "team"] {
                let result = bind_auth(&image, &login("hunter2XYZ", Some(server)));
                assert!(result.is_err(), "{reference} {server}");
            }
        }
        Ok(())
    }

    #[test]
    fn credentials_without_a_secret_are_refused() -> RuntimeResult<()> {
        let image = image("busybox")?;
        let mut auth = login("", Some("docker.io"));
        assert!(bind_auth(&image, &auth).is_err());
        auth.password = None;
        assert!(bind_auth(&image, &auth).is_err());
        auth.identity_token = Some(SecretString::new("hunter2XYZ"));
        assert!(bind_auth(&image, &auth).is_ok());
        Ok(())
    }

    #[test]
    fn every_field_is_sent_and_debug_hides_the_secrets() -> RuntimeResult<()> {
        let secret = |text: &str| Some(SecretString::new(text));
        let bound = bind_auth(
            &image("registry.example/app")?,
            &RegistryAuth {
                username: Some("alice".to_owned()),
                password: secret("password-hunter2"),
                auth: secret("auth-hunter2"),
                server_address: Some("registry.example".to_owned()),
                identity_token: secret("identity-hunter2"),
                registry_token: secret("registry-hunter2"),
            },
        )?;
        let text = format!("{bound:?}");
        assert!(text.contains("alice"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");

        let proto::AuthConfig {
            username,
            password,
            auth,
            server_address,
            identity_token,
            registry_token,
        } = bound.message;
        assert_eq!(username, "alice");
        assert_eq!(password, "password-hunter2");
        assert_eq!(auth, "auth-hunter2");
        assert_eq!(server_address, "https://registry.example");
        assert_eq!(identity_token, "identity-hunter2");
        assert_eq!(registry_token, "registry-hunter2");
        Ok(())
    }

    /// The encoded texts were made with other tools, not with the code under test.
    #[test]
    fn exact_credentials_are_redacted_from_errors() -> RuntimeResult<()> {
        // Characters that every encoding changes.
        let password = "p%s+S/w \"q\\z&é";
        let image = image("busybox")?;
        let redactor = bind_auth(&image, &login(password, Some("docker.io")))?.redactor;
        for echoed in [
            password,
            // base64 of `alice:<password>`, standard, URL-safe and without padding.
            "YWxpY2U6cCVzK1MvdyAicVx6JsOp",
            // base64 of the password alone, and after one and two other bytes.
            "cCVzK1MvdyAicVx6JsOp",
            "OnAlcytTL3cgInFceibDqQ==",
            "YTpwJXMrUy93ICJxXHomw6k=",
            "YWJwJXMrUy93ICJxXHomw6k=",
            // URL escapes: once, in lower case, as a form, and twice.
            "p%25s%2BS%2Fw%20%22q%5Cz%26%C3%A9",
            "p%25s%2bS%2fw%20%22q%5cz%26%c3%a9",
            "p%25s%2BS%2Fw+%22q%5Cz%26%C3%A9",
            "p%2525s%252BS%252Fw%2520%2522q%255Cz%2526%25C3%25A9",
            // JSON as Go writes it, and JSON inside JSON.
            r#"p%s+S/w \"q\\z\u0026é"#,
            r#"p%s+S\/w \\\"q\\\\z&é"#,
            // The quoted form of Go for bytes.
            r#"p%s+S/w \"q\\z&\xc3\xa9"#,
        ] {
            let clean = redactor.clean(&format!("registry said ({echoed}) and stopped"));
            assert_eq!(clean, "registry said (<redacted>) and stopped", "{echoed}");
        }
        assert_eq!(redactor.clean("not found: alice"), "not found: alice");
        Ok(())
    }

    #[test]
    fn decoded_auth_is_redacted_too() -> RuntimeResult<()> {
        let image = image("busybox")?;
        for (auth, shown) in [
            // `alice:hunter2XYZ`, and the same with a zero byte at the end.
            ("YWxpY2U6aHVudGVyMlhZWg==", "hunter2XYZ"),
            ("YWxpY2U6aHVudGVyMlhZWgA=", "hunter2XYZ"),
            // `hunter2XYZ` without a user. containerd repeats it in its error.
            ("aHVudGVyMlhZWg==", "hunter2XYZ"),
            ("not base64!", "not base64!"),
        ] {
            let auth = RegistryAuth {
                auth: Some(SecretString::new(auth)),
                server_address: Some("docker.io".to_owned()),
                ..RegistryAuth::default()
            };
            let clean = bind_auth(&image, &auth)?
                .redactor
                .clean(&format!("invalid decoded auth: \"{shown}\""));
            assert!(!clean.contains(shown), "{clean}");
        }
        Ok(())
    }

    #[test]
    fn base64_decoder_table() {
        for (text, decoded) in [
            ("", Some(&b""[..])),
            ("YQ==", Some(b"a")),
            ("YQ", Some(b"a")),
            ("YWI=", Some(b"ab")),
            ("YWJj\n", Some(b"abc")),
            ("+/8=", Some(&[0xfb, 0xff])),
            ("-_8", Some(&[0xfb, 0xff])),
            ("a b", None),
            ("é", None),
        ] {
            assert_eq!(decode_base64(text).as_deref(), decoded, "{text}");
        }
    }
}
