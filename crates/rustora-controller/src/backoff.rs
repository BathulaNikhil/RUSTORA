//! Bounded exponential backoff for controller retries.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use rustora_core::RetryPolicy;

/// Computes a bounded exponential delay with deterministic jitter.
#[must_use]
pub fn backoff_delay(policy: &RetryPolicy, attempt: u32, key: &str) -> Duration {
    let shift = attempt.min(16);
    let grown = policy
        .initial_backoff_ms
        .saturating_mul(u64::from(policy.multiplier).saturating_pow(shift));
    let capped = grown.min(policy.max_backoff_ms).max(1);
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    attempt.hash(&mut hasher);
    let jitter = hasher.finish() % (capped / 4 + 1);
    Duration::from_millis(capped.saturating_add(jitter).min(policy.max_backoff_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded_and_increases() {
        let policy = RetryPolicy {
            max_attempts: 8,
            initial_backoff_ms: 20,
            max_backoff_ms: 80,
            multiplier: 2,
        };
        let first = backoff_delay(&policy, 0, "ns/a");
        let later = backoff_delay(&policy, 6, "ns/a");
        assert!(first.as_millis() >= 20);
        assert!(later.as_millis() <= 80);
        assert!(later >= first || later.as_millis() == 80);
    }
}
