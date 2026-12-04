//! Deployment-bound RSigma output; custody and scheduling stay with the host.
use super::{SqlCorrelationReceipt, SqlResultBinding, SqlTask, source_context};
use crate::contracts::codec::{decode, digest, encode};
use crate::limits::ARTIFACT_BYTES as MAX_BYTES;
use crate::{Error, Package, Violation};
use antalya_rs::{AuthorizationContext, Endpoint, RecoveryReceipt};
use rsigma_antalya_runner::{
    ApprovedSelect, PreparedSelect,
    deployment::{Deployment, DeploymentConfig},
    execution::VerifiedResult,
    output::{EvidenceKind, EvidenceRef, MatchRun},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
mod assessment;
pub use assessment::{
    SqlCorrelationAssessmentInput, SqlCorrelationObservation, assess_sql_correlation,
};

pub struct SqlEvidenceTask {
    task: SqlTask,
    deployment: Deployment,
}
/// Prepare one exact host-selected interval. Compiler identity must come from
/// the trusted launcher; neither the package nor a digest grants that authority.
pub fn prepare_sql_evidence(
    package: &Package,
    manifest: &Value,
    config: DeploymentConfig,
) -> Result<SqlEvidenceTask, Error> {
    let (source, window, context) = source_context(package, manifest, false)?;
    if config.tenant != context.tenant
        || config.release != package.pin()
        || !package
            .collection
            .correlations
            .iter()
            .any(|r| r.id.as_deref() == Some(config.rule_id.as_str()))
    {
        return Err(Error::Contract(Violation::Package));
    }
    let deployment = Deployment::compile(config, &package.rules_yaml)?;
    let schedule = deployment.schedule();
    let mut intervals = if window.is_nanoseconds() {
        schedule.backfill_nanos(window.from_ticks(), window.to_ticks(), window.to_ticks())?
    } else {
        schedule.backfill(window.from_ticks(), window.to_ticks(), window.to_ticks())?
    };
    let interval = intervals
        .next()
        .ok_or(Error::Contract(Violation::Source))??;
    if interval.window() != window || intervals.next().is_some() {
        return Err(Error::Contract(Violation::Source));
    }
    let query = deployment.prepare(&source, interval)?;
    Ok(SqlEvidenceTask {
        task: SqlTask { query, context },
        deployment,
    })
}
impl SqlEvidenceTask {
    /// Select worker budgets before authorizing this evidence-producing query.
    pub fn with_limits(mut self, limits: crate::TaskLimits) -> Self {
        self.task = self.task.with_limits(limits);
        self
    }
    pub fn limits(&self) -> crate::TaskLimits {
        self.task.limits()
    }
    pub fn query(&self) -> &PreparedSelect {
        self.task.query()
    }
    /// Retain this alongside the package, source and authorized attempt.
    pub fn deployment_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.deployment.encode()?)
    }
    pub fn authorize(
        self,
        endpoint: Endpoint,
        authorization: AuthorizationContext,
        logical_run: &str,
    ) -> Result<(ApprovedSelect, SqlEvidenceBinding), Error> {
        let (approved, binding) = self.task.authorize(endpoint, authorization, logical_run)?;
        let run = MatchRun::new(&self.deployment, &approved, logical_run, None)?;
        Ok((approved, SqlEvidenceBinding { binding, run }))
    }
}
pub struct SqlEvidenceBinding {
    binding: SqlResultBinding,
    run: MatchRun,
}
impl SqlEvidenceBinding {
    /// Original output intent, not a completion or acceptance receipt.
    pub fn descriptor(&self) -> Result<Value, Error> {
        Ok(decode(&encode(&(
            self.binding.descriptor(),
            self.run.descriptor(),
        ))?)?)
    }
    /// A complete bounded proposal with inline evidence. No publication occurs.
    pub fn decode(
        &self,
        result: &VerifiedResult,
        retained: &RecoveryReceipt,
    ) -> Result<SqlEvidenceResult, Error> {
        // Retain Detectr's stronger endpoint and original log_since binding.
        let receipt = self.binding.decode_correlations(result, retained)?;
        let run = self.descriptor()?;
        let mut used = encode(&receipt)?
            .len()
            .checked_add(encode(&run)?.len())
            .ok_or(Error::Contract(Violation::Limit))?;
        if used > MAX_BYTES {
            return Err(Error::Contract(Violation::Limit));
        }
        let mut cursor = self.run.decode(result, retained)?;
        let mut occurrences = Vec::new();
        while let Some(draft) = cursor.next_draft()? {
            let matched = receipt
                .matches
                .get(occurrences.len())
                .ok_or(Error::Contract(Violation::Evidence))?;
            let manifest = draft
                .contribution_manifest()
                .ok_or(Error::Contract(Violation::Evidence))?;
            let bytes = encode(&manifest)?;
            let contributions: Contributions = decode(&bytes)?;
            let metadata = manifest.digest()?;
            let locator = format!("inline-sha256:{}", digest(&bytes));
            let reference = EvidenceRef::new(
                draft.evidence_scope(),
                &locator,
                metadata.digest(),
                metadata.bytes(),
                EvidenceKind::Contributions {
                    events: metadata.events(),
                },
            )?;
            let envelope = decode(&encode(&draft.attach(reference)?)?)?;
            let occurrence = EvidenceOccurrence {
                matched_id: matched.id.clone(),
                envelope,
                contributions,
            };
            used = used
                .checked_add(encode(&occurrence)?.len())
                .ok_or(Error::Contract(Violation::Limit))?;
            if used > MAX_BYTES {
                return Err(Error::Contract(Violation::Limit));
            }
            occurrences.push(occurrence);
        }
        cursor.completion()?;
        if occurrences.len() != receipt.matches.len() {
            return Err(Error::Contract(Violation::Evidence));
        }
        let output = SqlEvidenceResult {
            format: if self.binding.context.nanoseconds {
                "detectr.sql-evidence/2"
            } else {
                "detectr.sql-evidence/1"
            },
            receipt,
            run,
            occurrences,
        };
        decode::<serde::de::IgnoredAny>(&encode(&output)?)?;
        Ok(output)
    }
}
/// Immutable verified output. Inline references acquire custody only when the
/// host accepts this entire bundle and retains its source/deployment dependencies.
#[derive(Serialize)]
pub struct SqlEvidenceResult {
    format: &'static str,
    receipt: SqlCorrelationReceipt,
    run: Value,
    occurrences: Vec<EvidenceOccurrence>,
}
#[derive(Serialize)]
struct EvidenceOccurrence {
    matched_id: String,
    envelope: Value,
    contributions: Contributions,
}
// Field order deliberately matches the upstream canonical manifest encoding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contributions {
    version: u8,
    scope: ContributionScope,
    events: Vec<Contribution>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContributionScope {
    tenant: String,
    source: String,
    logical_run: String,
    occurrence: [u8; 32],
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contribution {
    detection: String,
    event_id: String,
    timestamp: i64,
}
