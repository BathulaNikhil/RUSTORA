//! Text that must not reach logs, errors or files (`G2E-DEC-19`).

use std::fmt;

const REDACTED: &str = "<redacted>";

/// A credential or an environment value. Only [`expose_secret`](Self::expose_secret) returns
/// the text. `Debug` and `Display` do not show it, not even its length.
///
/// It cannot be serialized:
///
/// ```compile_fail,E0277
/// fn serialize<T: serde::Serialize>() {}
/// serialize::<rustora_adapters::SecretString>();
/// ```
///
/// or deserialized:
///
/// ```compile_fail,E0277
/// fn deserialize<T: serde::de::DeserializeOwned>() {}
/// deserialize::<rustora_adapters::SecretString>();
/// ```
///
/// The same functions accept ordinary text, so only the type can be the reason:
///
/// ```
/// fn serialize<T: serde::Serialize>() {}
/// fn deserialize<T: serde::de::DeserializeOwned>() {}
/// serialize::<String>();
/// deserialize::<String>();
/// let secret = rustora_adapters::SecretString::new("hunter2");
/// assert_eq!(format!("{secret} {secret:?}"), "<redacted> <redacted>");
/// ```
///
/// The memory is not wiped when the value is dropped, because the generated CRI requests hold
/// plain copies anyway.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Returns the secret. Use it only to build a request or to validate the value.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_and_display_are_redacted() {
        for text in ["", "hunter2", "a\nb"] {
            let secret = SecretString::new(text);
            assert_eq!(format!("{secret}"), REDACTED);
            assert_eq!(format!("{secret:?}"), REDACTED);
            assert_eq!(format!("{secret:#?}"), REDACTED);
            assert_eq!(format!("{secret:>40}"), REDACTED);
            assert_eq!(
                format!("{:?}", Some(&secret)),
                format!("Some({REDACTED})"),
                "nested"
            );
            assert_eq!(secret.expose_secret(), text);
        }
    }
}
