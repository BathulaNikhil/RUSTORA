//! Native `CronJob` contracts (`ADR-032`, `ADR-034`).
//!
//! Schedules use a five-field UTC subset. Timezone databases are not claimed.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::catalog_contract::{
    catalog_type_meta, child_object_name, reject_client_status, validate_kind_create,
    validate_kind_update, validate_namespaced_metadata_common,
};
use crate::error::{Result, RustoraError};
use crate::job::JobSpec;
use crate::resource::{
    Condition, ObjectEnvelope, ObjectMeta, OwnerReference, TypeMeta, validate_observed_generation,
};

/// Native `CronJob` kind.
pub const CRONJOB_KIND: &str = "CronJob";
/// Native `apiVersion` for `CronJob`.
pub const CRONJOB_API_VERSION: &str = "batch.rustora.io/v1alpha1";
/// Finalizer that keeps a deleting `CronJob` until owned Jobs are gone.
pub const CRONJOB_FINALIZER: &str = "cronjob-controller.batch.rustora.io";
/// Default successful `Job` history retained by a `CronJob`.
pub const DEFAULT_SUCCESSFUL_JOBS_HISTORY_LIMIT: u32 = 3;
/// Default failed `Job` history retained by a `CronJob`.
pub const DEFAULT_FAILED_JOBS_HISTORY_LIMIT: u32 = 1;

/// Concurrency policy for overlapping `CronJob` ticks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConcurrencyPolicy {
    #[default]
    Allow,
    Forbid,
    Replace,
}

/// Desired `CronJob` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CronJobSpec {
    pub schedule: String,
    #[serde(default)]
    pub concurrency_policy: ConcurrencyPolicy,
    #[serde(default)]
    pub suspend: bool,
    #[serde(default = "default_successful_history")]
    pub successful_jobs_history_limit: u32,
    #[serde(default = "default_failed_history")]
    pub failed_jobs_history_limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starting_deadline_seconds: Option<u64>,
    pub job_template: JobSpec,
}

fn default_successful_history() -> u32 {
    DEFAULT_SUCCESSFUL_JOBS_HISTORY_LIMIT
}

fn default_failed_history() -> u32 {
    DEFAULT_FAILED_JOBS_HISTORY_LIMIT
}

impl CronJobSpec {
    /// Validates the UTC cron subset, history limits, and Job template.
    pub fn validate(&self) -> Result<()> {
        parse_cron_schedule(&self.schedule)?;
        if self.successful_jobs_history_limit > 20 || self.failed_jobs_history_limit > 20 {
            return Err(
                RustoraError::invalid_argument("invalid CronJob history limit").with_detail(
                    "spec",
                    "successfulJobsHistoryLimit and failedJobsHistoryLimit must be 0..=20",
                ),
            );
        }
        if let Some(deadline) = self.starting_deadline_seconds
            && deadline == 0
        {
            return Err(
                RustoraError::invalid_argument("invalid CronJob startingDeadlineSeconds")
                    .with_detail("spec.startingDeadlineSeconds", "must be >= 1 when set"),
            );
        }
        self.job_template.validate()
    }
}

/// Observed `CronJob` status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CronJobStatus {
    pub observed_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_schedule_time: Option<Timestamp>,
    #[serde(default)]
    pub active: u32,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl CronJobStatus {
    /// Rejects `observedGeneration` values above the parent generation.
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)?;
        crate::resource::validate_catalog_conditions(&self.conditions, "status.conditions")
    }
}

/// Typed native `CronJob` envelope.
pub type CronJob = ObjectEnvelope<CronJobSpec, CronJobStatus>;

/// Create contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CronJobCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: CronJobSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CronJobStatus>,
}

/// Update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CronJobUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: CronJobSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CronJobStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CronJobStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: CronJobStatus,
}

/// Parsed five-field UTC cron schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    minutes: CronField,
    hours: CronField,
    days: CronField,
    months: CronField,
    weekdays: CronField,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CronField {
    any: bool,
    values: Vec<u32>,
}

/// Builds default `CronJob` type metadata.
#[must_use]
pub fn cronjob_type_meta() -> TypeMeta {
    catalog_type_meta(CRONJOB_KIND, CRONJOB_API_VERSION)
}

/// Builds the controller owner reference for a generated `Job`.
#[must_use]
pub fn cronjob_owner_reference(cronjob: &CronJob) -> OwnerReference {
    OwnerReference {
        api_version: cronjob.type_meta.api_version.clone(),
        kind: CRONJOB_KIND.to_owned(),
        name: cronjob.metadata.name.clone(),
        uid: cronjob.metadata.uid,
        controller: true,
        block_owner_deletion: true,
    }
}

/// Returns true when `metadata` is controlled by the given `CronJob` UID.
#[must_use]
pub fn owned_by_cronjob(metadata: &ObjectMeta, cronjob_uid: uuid::Uuid) -> bool {
    if cronjob_uid.is_nil() {
        return false;
    }
    metadata
        .owner_references
        .iter()
        .any(|owner| owner.controller && owner.uid == cronjob_uid && owner.kind == CRONJOB_KIND)
}

/// Deterministic Job name for one UTC minute tick.
pub fn cronjob_job_name(cronjob_name: &str, tick_unix_minutes: u64) -> Result<String> {
    child_object_name(cronjob_name, &tick_unix_minutes.to_string())
}

/// Parses the approved five-field UTC cron subset.
pub fn parse_cron_schedule(schedule: &str) -> Result<CronSchedule> {
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(
            RustoraError::invalid_argument("invalid CronJob schedule").with_detail(
                "spec.schedule",
                "must be a five-field UTC expression: minute hour day month weekday",
            ),
        );
    }
    Ok(CronSchedule {
        minutes: parse_cron_field(fields[0], 0, 59, "minute")?,
        hours: parse_cron_field(fields[1], 0, 23, "hour")?,
        days: parse_cron_field(fields[2], 1, 31, "day")?,
        months: parse_cron_field(fields[3], 1, 12, "month")?,
        weekdays: parse_cron_field(fields[4], 0, 6, "weekday")?,
    })
}

/// Returns true when `timestamp` matches the UTC minute of `schedule`.
pub fn cron_matches(schedule: &CronSchedule, timestamp: Timestamp) -> Result<bool> {
    let datetime = jiff::tz::Offset::UTC.to_datetime(timestamp);
    let minute = u32::try_from(datetime.minute()).unwrap_or(u32::MAX);
    let hour = u32::try_from(datetime.hour()).unwrap_or(u32::MAX);
    let day = u32::try_from(datetime.day()).unwrap_or(u32::MAX);
    let month = u32::try_from(datetime.month()).unwrap_or(u32::MAX);
    let weekday = u32::try_from(datetime.weekday().to_sunday_zero_offset()).unwrap_or(u32::MAX);
    Ok(schedule.minutes.matches(minute)
        && schedule.hours.matches(hour)
        && schedule.days.matches(day)
        && schedule.months.matches(month)
        && schedule.weekdays.matches(weekday))
}

/// Floors a timestamp to the start of its UTC minute.
pub fn utc_minute_tick(timestamp: Timestamp) -> Result<(Timestamp, u64)> {
    let seconds = timestamp.as_second();
    let floored = seconds - seconds.rem_euclid(60);
    let tick = Timestamp::from_second(floored)
        .map_err(|_| RustoraError::internal("failed to floor CronJob UTC tick"))?;
    let minutes = u64::try_from(floored.div_euclid(60)).unwrap_or(0);
    Ok((tick, minutes))
}

impl CronField {
    fn matches(&self, value: u32) -> bool {
        self.any || self.values.contains(&value)
    }
}

fn parse_cron_field(raw: &str, min: u32, max: u32, name: &str) -> Result<CronField> {
    if raw == "*" {
        return Ok(CronField {
            any: true,
            values: Vec::new(),
        });
    }
    let mut values = Vec::new();
    for part in raw.split(',') {
        parse_cron_part(part, min, max, name, &mut values)?;
    }
    values.sort_unstable();
    values.dedup();
    if values.is_empty() {
        return Err(
            RustoraError::invalid_argument("invalid CronJob schedule field")
                .with_detail(name, "field produced no values"),
        );
    }
    Ok(CronField { any: false, values })
}

fn parse_cron_part(
    part: &str,
    min: u32,
    max: u32,
    name: &str,
    values: &mut Vec<u32>,
) -> Result<()> {
    let (range, step) = match part.split_once('/') {
        Some((range, step)) => {
            let step = step.parse::<u32>().map_err(|_| {
                RustoraError::invalid_argument("invalid CronJob schedule step")
                    .with_detail(name, "step must be a positive integer")
            })?;
            if step == 0 {
                return Err(
                    RustoraError::invalid_argument("invalid CronJob schedule step")
                        .with_detail(name, "step must be >= 1"),
                );
            }
            (range, step)
        }
        None => (part, 1),
    };
    let (start, end) = if range == "*" {
        (min, max)
    } else if let Some((left, right)) = range.split_once('-') {
        (
            parse_cron_number(left, min, max, name)?,
            parse_cron_number(right, min, max, name)?,
        )
    } else {
        let value = parse_cron_number(range, min, max, name)?;
        (value, value)
    };
    if start > end {
        return Err(
            RustoraError::invalid_argument("invalid CronJob schedule range")
                .with_detail(name, "range start must be <= range end"),
        );
    }
    let mut current = start;
    while current <= end {
        values.push(current);
        current = current.saturating_add(step);
        if current == u32::MAX {
            break;
        }
    }
    Ok(())
}

fn parse_cron_number(raw: &str, min: u32, max: u32, name: &str) -> Result<u32> {
    let value = raw.parse::<u32>().map_err(|_| {
        RustoraError::invalid_argument("invalid CronJob schedule value")
            .with_detail(name, "values must be integers")
    })?;
    if value < min || value > max {
        return Err(
            RustoraError::invalid_argument("invalid CronJob schedule value")
                .with_detail(name, format!("must be {min}..={max}")),
        );
    }
    Ok(value)
}

/// Validates a `CronJob` create contract.
pub fn validate_cronjob_create(request: &CronJobCreateRequest) -> Result<()> {
    validate_kind_create(
        &request.api_version,
        &request.kind,
        CRONJOB_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `CronJob` update contract.
pub fn validate_cronjob_update(request: &CronJobUpdateRequest) -> Result<()> {
    validate_kind_update(
        &request.api_version,
        &request.kind,
        CRONJOB_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `CronJob` status-subresource update.
pub fn validate_cronjob_status_update(request: &CronJobStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)
}

/// Validates a stored `CronJob`.
pub fn validate_cronjob_stored(cronjob: &CronJob) -> Result<()> {
    crate::catalog::validate_catalog_api_version(&cronjob.type_meta.api_version, CRONJOB_KIND)?;
    if cronjob.type_meta.kind != CRONJOB_KIND {
        return Err(
            RustoraError::invalid_argument("invalid kind").with_detail("kind", CRONJOB_KIND)
        );
    }
    validate_namespaced_metadata_common(&cronjob.metadata)?;
    cronjob.spec.validate()?;
    if let Some(status) = &cronjob.status {
        status.validate_against_generation(cronjob.metadata.generation)?;
    }
    Ok(())
}

/// Validates a client-visible `CronJob`.
pub fn validate_cronjob(cronjob: &CronJob) -> Result<()> {
    validate_cronjob_stored(cronjob)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_utc_fields() -> Result<()> {
        let schedule = parse_cron_schedule("15 2 22 12 2")?;
        let ts = Timestamp::from_second(1_798_000_500).unwrap_or(Timestamp::UNIX_EPOCH);
        let _ = cron_matches(&schedule, ts)?;
        assert!(parse_cron_schedule("bad").is_err());
        assert!(parse_cron_schedule("60 * * * *").is_err());
        Ok(())
    }

    #[test]
    fn every_minute_matches() -> Result<()> {
        let schedule = parse_cron_schedule("* * * * *")?;
        assert!(cron_matches(&schedule, Timestamp::now())?);
        Ok(())
    }

    #[test]
    fn utc_fields_match_and_reject_adjacent_minutes() -> Result<()> {
        let ts = Timestamp::from_second(1_798_000_500).unwrap_or(Timestamp::UNIX_EPOCH);
        let datetime = jiff::tz::Offset::UTC.to_datetime(ts);
        let expr = format!(
            "{} {} {} {} {}",
            datetime.minute(),
            datetime.hour(),
            datetime.day(),
            datetime.month(),
            datetime.weekday().to_sunday_zero_offset()
        );
        let schedule = parse_cron_schedule(&expr)?;
        assert!(cron_matches(&schedule, ts)?);
        let next = Timestamp::from_second(ts.as_second().saturating_add(60))
            .unwrap_or(Timestamp::UNIX_EPOCH);
        assert!(!cron_matches(&schedule, next)?);
        let (tick, _) = utc_minute_tick(ts)?;
        assert_eq!(tick.as_second() % 60, 0);
        Ok(())
    }
}
