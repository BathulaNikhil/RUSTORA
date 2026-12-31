//! Native `Job` contracts (`ADR-032`, `ADR-034`, `ADR-035`).
//!
//! Completion and failure counts come from durable child `Workload` status.
//! They are not CRI exit-code claims.

use serde::{Deserialize, Serialize};

use crate::catalog::validate_resource_version_input;
use crate::catalog_contract::{
    catalog_type_meta, child_object_name, reject_client_status, validate_kind_create,
    validate_kind_update, validate_namespaced_metadata_common,
};
use crate::error::{Result, RustoraError};
use crate::node::RestartPolicy;
use crate::replicaset::{LabelSelector, WorkloadTemplate, selector_matches};
use crate::resource::{
    Condition, ObjectEnvelope, ObjectMeta, OwnerReference, TypeMeta, validate_observed_generation,
};
use crate::workload::WorkloadPhase;

/// Native `Job` kind.
pub const JOB_KIND: &str = "Job";
/// Native API group for `Job`.
pub const JOB_GROUP: &str = "batch.rustora.io";
/// Native `apiVersion` for `Job`.
pub const JOB_API_VERSION: &str = "batch.rustora.io/v1alpha1";
/// Finalizer that keeps a deleting `Job` until owned Workloads are gone.
pub const JOB_FINALIZER: &str = "job-controller.batch.rustora.io";
/// Default successful completions.
pub const DEFAULT_JOB_COMPLETIONS: u32 = 1;
/// Default `Job` parallelism.
pub const DEFAULT_JOB_PARALLELISM: u32 = 1;
/// Default `Job` backoff limit.
pub const DEFAULT_JOB_BACKOFF_LIMIT: u32 = 6;
/// Maximum `Job` completions or parallelism.
pub const MAX_JOB_COMPLETIONS: u32 = 1000;
/// Maximum `Job` backoff limit.
pub const MAX_JOB_BACKOFF_LIMIT: u32 = 100;

/// Desired `Job` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JobSpec {
    #[serde(default = "default_completions")]
    pub completions: u32,
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
    #[serde(default = "default_backoff_limit")]
    pub backoff_limit: u32,
    pub selector: LabelSelector,
    pub template: WorkloadTemplate,
}

fn default_completions() -> u32 {
    DEFAULT_JOB_COMPLETIONS
}

fn default_parallelism() -> u32 {
    DEFAULT_JOB_PARALLELISM
}

fn default_backoff_limit() -> u32 {
    DEFAULT_JOB_BACKOFF_LIMIT
}

impl JobSpec {
    /// Validates completions, parallelism, backoff, selector, and run-to-completion restart policy.
    pub fn validate(&self) -> Result<()> {
        if self.completions == 0 || self.completions > MAX_JOB_COMPLETIONS {
            return Err(
                RustoraError::invalid_argument("invalid Job completions").with_detail(
                    "spec.completions",
                    format!("must be 1..={MAX_JOB_COMPLETIONS}"),
                ),
            );
        }
        if self.parallelism == 0 || self.parallelism > MAX_JOB_COMPLETIONS {
            return Err(
                RustoraError::invalid_argument("invalid Job parallelism").with_detail(
                    "spec.parallelism",
                    format!("must be 1..={MAX_JOB_COMPLETIONS}"),
                ),
            );
        }
        if self.backoff_limit > MAX_JOB_BACKOFF_LIMIT {
            return Err(
                RustoraError::invalid_argument("invalid Job backoffLimit").with_detail(
                    "spec.backoffLimit",
                    format!("must be 0..={MAX_JOB_BACKOFF_LIMIT}"),
                ),
            );
        }
        self.selector.validate()?;
        if !selector_matches(&self.selector, &self.template.metadata.labels) {
            return Err(
                RustoraError::invalid_argument("Job selector must match template labels")
                    .with_detail(
                        "spec.selector.matchLabels",
                        "template metadata.labels must include every selector label",
                    ),
            );
        }
        self.template.spec.validate()?;
        if self.template.spec.restart_policy == RestartPolicy::Always {
            return Err(
                RustoraError::invalid_argument("invalid Job restartPolicy").with_detail(
                    "spec.template.spec.restartPolicy",
                    "Job templates must use Never or OnFailure",
                ),
            );
        }
        Ok(())
    }
}

/// Observed `Job` status from durable child `Workload` objects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JobStatus {
    pub observed_generation: u64,
    pub active: u32,
    pub succeeded: u32,
    pub failed: u32,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl JobStatus {
    /// Rejects `observedGeneration` values above the parent generation.
    pub fn validate_against_generation(&self, generation: u64) -> Result<()> {
        validate_observed_generation(self.observed_generation, generation)?;
        crate::resource::validate_catalog_conditions(&self.conditions, "status.conditions")
    }
}

/// Typed native `Job` envelope.
pub type Job = ObjectEnvelope<JobSpec, JobStatus>;

/// Create contract. Clients cannot supply status or deletion metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JobCreateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: JobSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<JobStatus>,
}

/// Spec/metadata update contract. Status uses the status subresource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JobUpdateRequest {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: JobSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<JobStatus>,
}

/// Status-subresource update contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JobStatusUpdateRequest {
    pub metadata: ObjectMeta,
    pub status: JobStatus,
}

/// Builds default `Job` type metadata.
#[must_use]
pub fn job_type_meta() -> TypeMeta {
    catalog_type_meta(JOB_KIND, JOB_API_VERSION)
}

/// Deterministic child Workload name for one `Job` completion index.
pub fn job_child_name(job_name: &str, index: u32) -> Result<String> {
    child_object_name(job_name, &index.to_string())
}

/// Builds the controller owner reference for a generated `Job` child.
#[must_use]
pub fn job_owner_reference(job: &Job) -> OwnerReference {
    OwnerReference {
        api_version: job.type_meta.api_version.clone(),
        kind: JOB_KIND.to_owned(),
        name: job.metadata.name.clone(),
        uid: job.metadata.uid,
        controller: true,
        block_owner_deletion: true,
    }
}

/// Returns true when `metadata` is controlled by the given `Job` UID.
#[must_use]
pub fn owned_by_job(metadata: &ObjectMeta, job_uid: uuid::Uuid) -> bool {
    if job_uid.is_nil() {
        return false;
    }
    metadata
        .owner_references
        .iter()
        .any(|owner| owner.controller && owner.uid == job_uid && owner.kind == JOB_KIND)
}

/// Counts durable child success from injected or later runtime status.
#[must_use]
pub fn workload_succeeded(phase: WorkloadPhase) -> bool {
    phase == WorkloadPhase::Succeeded
}

/// Counts durable child failure from injected or later runtime status.
#[must_use]
pub fn workload_failed(phase: WorkloadPhase) -> bool {
    phase == WorkloadPhase::Failed
}

/// Validates a `Job` create contract.
pub fn validate_job_create(request: &JobCreateRequest) -> Result<()> {
    validate_kind_create(
        &request.api_version,
        &request.kind,
        JOB_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())
}

/// Validates a `Job` update contract.
pub fn validate_job_update(request: &JobUpdateRequest) -> Result<()> {
    validate_kind_update(
        &request.api_version,
        &request.kind,
        JOB_KIND,
        &request.metadata,
    )?;
    request.spec.validate()?;
    reject_client_status(request.status.as_ref())?;
    validate_resource_version_input(Some(request.metadata.resource_version.as_u64()))
}

/// Validates a `Job` status-subresource update.
pub fn validate_job_status_update(request: &JobStatusUpdateRequest) -> Result<()> {
    request.metadata.validate_write()?;
    request
        .status
        .validate_against_generation(request.metadata.generation)
}

/// Validates a stored `Job` envelope.
pub fn validate_job_stored(job: &Job) -> Result<()> {
    validate_catalog_job(job, true)
}

/// Validates a client-visible `Job` envelope.
pub fn validate_job(job: &Job) -> Result<()> {
    validate_catalog_job(job, false)
}

fn validate_catalog_job(job: &Job, stored: bool) -> Result<()> {
    crate::catalog::validate_catalog_api_version(&job.type_meta.api_version, JOB_KIND)?;
    if job.type_meta.kind != JOB_KIND {
        return Err(RustoraError::invalid_argument("invalid kind").with_detail("kind", JOB_KIND));
    }
    if stored {
        validate_namespaced_metadata_common(&job.metadata)?;
    } else {
        crate::catalog_contract::validate_namespaced_create_metadata(&job.metadata)?;
    }
    job.spec.validate()?;
    if let Some(status) = &job.status {
        status.validate_against_generation(job.metadata.generation)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::ContainerSpec;
    use crate::replicaset::WorkloadTemplateMeta;
    use crate::workload::WorkloadSpec;
    use std::collections::BTreeMap;

    fn sample_spec(restart: RestartPolicy) -> JobSpec {
        let mut labels = BTreeMap::new();
        labels.insert("job".to_owned(), "batch".to_owned());
        JobSpec {
            completions: 1,
            parallelism: 1,
            backoff_limit: 6,
            selector: LabelSelector {
                match_labels: labels.clone(),
            },
            template: WorkloadTemplate {
                metadata: WorkloadTemplateMeta {
                    labels,
                    annotations: BTreeMap::new(),
                },
                spec: WorkloadSpec {
                    containers: vec![ContainerSpec {
                        name: "job".to_owned(),
                        image: "docker.io/library/busybox:1.36".to_owned(),
                        command: Vec::new(),
                        args: Vec::new(),
                        env: BTreeMap::new(),
                        working_dir: None,
                        cpu_limit_millicores: None,
                        memory_limit_bytes: None,
                        config_map_key_refs: BTreeMap::new(),
                        liveness_probe: None,
                        readiness_probe: None,
                        startup_probe: None,
                    }],
                    restart_policy: restart,
                    node_name: None,
                },
            },
        }
    }

    #[test]
    fn job_rejects_always_restart_policy() {
        assert!(sample_spec(RestartPolicy::Always).validate().is_err());
        assert!(sample_spec(RestartPolicy::Never).validate().is_ok());
        assert!(sample_spec(RestartPolicy::OnFailure).validate().is_ok());
    }

    #[test]
    fn job_child_name_is_deterministic() -> Result<()> {
        assert_eq!(job_child_name("report", 2)?, "report-2");
        Ok(())
    }

    #[test]
    fn job_finalizer_uses_dns_subdomain_grammar() {
        assert!(crate::resource::validate_dns_subdomain(JOB_FINALIZER, "finalizer").is_ok());
    }
}
