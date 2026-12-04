//! Bounded exponential backoff retry policy shared across state and event subsystems.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{Result, RustoraError};

/// Bounded retry and exponential backoff configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Total attempts including the initial execution (must be >= 1).
    pub max_attempts: u32,
    /// Delay before the first retry in milliseconds.
    pub initial_backoff_ms: u64,
    /// Upper bound for backoff delay in milliseconds.
    pub max_backoff_ms: u64,
    /// Exponential growth multiplier (typically 2).
    pub multiplier: u32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            initial_backoff_ms: 50,
            max_backoff_ms: 2_000,
            multiplier: 2,
        }
    }
}

impl RetryPolicy {
    pub fn validate(&self, field_prefix: &str) -> Result<()> {
        if self.max_attempts == 0 || self.max_attempts > 100 {
            return Err(
                RustoraError::invalid_argument("invalid retry policy").with_detail(
                    format!("{field_prefix}.max_attempts"),
                    "must be between 1 and 100",
                ),
            );
        }
        if self.initial_backoff_ms == 0 {
            return Err(
                RustoraError::invalid_argument("invalid retry policy").with_detail(
                    format!("{field_prefix}.initial_backoff_ms"),
                    "must be greater than 0",
                ),
            );
        }
        if self.max_backoff_ms < self.initial_backoff_ms {
            return Err(
                RustoraError::invalid_argument("invalid retry policy").with_detail(
                    format!("{field_prefix}.max_backoff_ms"),
                    "must be greater than or equal to initial_backoff_ms",
                ),
            );
        }
        if self.multiplier == 0 {
            return Err(RustoraError::invalid_argument("invalid retry policy")
                .with_detail(format!("{field_prefix}.multiplier"), "must be at least 1"));
        }
        Ok(())
    }

    /// Computes bounded exponential backoff duration for a zero-indexed retry number
    /// (`retry_index = 0` is the wait before the second overall attempt).
    pub fn backoff_for_retry(&self, retry_index: u32) -> Duration {
        let factor = u64::from(self.multiplier).saturating_pow(retry_index.min(16));
        let delay_ms = self
            .initial_backoff_ms
            .saturating_mul(factor)
            .min(self.max_backoff_ms);
        Duration::from_millis(delay_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_retry_policy_validates_and_caps_backoff() {
        let policy = RetryPolicy::default();
        assert!(policy.validate("retry").is_ok());
        assert_eq!(policy.backoff_for_retry(0), Duration::from_millis(50));
        assert_eq!(policy.backoff_for_retry(1), Duration::from_millis(100));
        assert_eq!(policy.backoff_for_retry(2), Duration::from_millis(200));
        assert_eq!(policy.backoff_for_retry(10), Duration::from_millis(2_000));
    }

    #[test]
    fn invalid_retry_policies_are_rejected() {
        let zero_attempts = RetryPolicy {
            max_attempts: 0,
            ..RetryPolicy::default()
        };
        assert!(zero_attempts.validate("retry").is_err());

        let inverted_bounds = RetryPolicy {
            initial_backoff_ms: 500,
            max_backoff_ms: 100,
            ..RetryPolicy::default()
        };
        assert!(inverted_bounds.validate("retry").is_err());
    }
}
