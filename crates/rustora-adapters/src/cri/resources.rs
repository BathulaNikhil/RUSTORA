//! CPU and memory limits for one container (`G2E-DEC-14`).

use super::proto;
use crate::error::{RuntimeError, RuntimeResult};
use crate::spec::ResourceLimits;

/// CFS period of every CPU limit: 100 ms.
const CPU_PERIOD_MICROS: i64 = 100_000;

/// The CRI resources for these limits. `None` when the caller set no limit.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidSpec`] for a limit that CRI cannot express.
pub(super) fn linux_resources(
    limits: &ResourceLimits,
) -> RuntimeResult<Option<proto::LinuxContainerResources>> {
    limits.validate()?;
    if limits.cpu_millicores.is_none() && limits.memory_bytes.is_none() {
        return Ok(None);
    }
    let cpu_quota = match limits.cpu_millicores {
        Some(millicores) => i64::try_from(millicores)
            .ok()
            .and_then(|value| value.checked_mul(100))
            .ok_or_else(|| RuntimeError::InvalidSpec {
                detail: "resources.cpu_millicores is too large".to_owned(),
            })?,
        None => 0,
    };
    let memory = match limits.memory_bytes {
        Some(bytes) => i64::try_from(bytes).map_err(|_| RuntimeError::InvalidSpec {
            detail: "resources.memory_bytes is too large".to_owned(),
        })?,
        None => 0,
    };
    Ok(Some(proto::LinuxContainerResources {
        cpu_period: if limits.cpu_millicores.is_some() {
            CPU_PERIOD_MICROS
        } else {
            0
        },
        cpu_quota,
        cpu_shares: 0,
        memory_limit_in_bytes: memory,
        oom_score_adj: 0,
        cpuset_cpus: String::new(),
        cpuset_mems: String::new(),
        hugepage_limits: Vec::new(),
        unified: std::collections::HashMap::new(),
        memory_swap_limit_in_bytes: 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(cpu: Option<u64>, memory: Option<u64>) -> ResourceLimits {
        ResourceLimits {
            cpu_millicores: cpu,
            memory_bytes: memory,
        }
    }

    #[test]
    fn cpu_and_memory_limit_table() -> RuntimeResult<()> {
        assert_eq!(linux_resources(&limits(None, None))?, None);

        assert!(linux_resources(&limits(Some(9), None)).is_err());
        let ten =
            linux_resources(&limits(Some(10), None))?.ok_or_else(|| RuntimeError::Internal {
                detail: "cpu".to_owned(),
            })?;
        assert_eq!((ten.cpu_period, ten.cpu_quota), (100_000, 1_000));

        let max = linux_resources(&limits(Some(1_024_000), None))?.ok_or_else(|| {
            RuntimeError::Internal {
                detail: "cpu".to_owned(),
            }
        })?;
        assert_eq!(max.cpu_quota, 102_400_000);
        assert!(linux_resources(&limits(Some(1_024_001), None)).is_err());

        let below = 4 * 1024 * 1024 - 1;
        assert!(linux_resources(&limits(None, Some(below))).is_err());
        let memory = linux_resources(&limits(None, Some(4 * 1024 * 1024)))?.ok_or_else(|| {
            RuntimeError::Internal {
                detail: "memory".to_owned(),
            }
        })?;
        assert_eq!(memory.memory_limit_in_bytes, 4 * 1024 * 1024);
        assert_eq!(memory.cpu_period, 0);
        assert_eq!(memory.cpu_shares, 0);
        assert_eq!(memory.oom_score_adj, 0);
        Ok(())
    }
}
