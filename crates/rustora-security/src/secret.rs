//! Secret redaction wrapper preventing credential leakage (`ADR-015`, `ADR-016`).

use std::fmt;

use serde::{Deserialize, Serialize, Serializer};

/// Wrapper around sensitive values (tokens, passwords, private keys).
///
/// `Debug`, `Display`, and `Serialize` always emit `[REDACTED]` so secrets cannot
/// accidentally leak into structured logs, error responses, or telemetry.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    pub const fn new(secret: T) -> Self {
        Self(secret)
    }

    /// Explicitly accesses the underlying secret value.
    ///
    /// Call sites invoking `expose_secret` are auditable in security reviews.
    pub const fn expose_secret(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> Serialize for Redacted<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_never_leaks_via_debug_display_or_json() -> Result<(), Box<dyn std::error::Error>> {
        let secret = Redacted::new("synthetic-test-token-value".to_owned());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(serde_json::to_string(&secret)?, "\"[REDACTED]\"");
        assert_eq!(secret.expose_secret(), "synthetic-test-token-value");
        Ok(())
    }
}
