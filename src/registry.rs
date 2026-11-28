//! Native consumption of approved, leased Sigma registry packages.
//!
//! The host admits normalized artifacts before constructing batches. Logical
//! `site.id` reads only Normalizr's ingestion-site extension, with no fallback
//! to a payload's `site` field. PostgreSQL/Git are never consulted per event.
use crate::contracts::codec::{digest, encode};
use crate::{
    Batch, Check, Error, Package, Receipt, StreamCheckpoint, StreamConfig, StreamResult,
    StreamTask, Violation,
};
pub use rsigma_data::registry::{Context, Scope};
use rsigma_data::registry::{PreparedPackage, package_digest};
use rsigma_eval::Engine;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Native processing settings retained by the host at approval and admission.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeConfig {
    #[serde(default)]
    pub checks: Vec<Check>,
    #[serde(default)]
    pub stream: Option<StreamConfig>,
}
/// Bind the fixed site accessor, native engine profile and all native settings.
/// Compiler and catalogue identities remain separate fields of `Context`.
pub fn processing_digest(config: &NativeConfig) -> Result<String, Error> {
    Ok(digest(&encode(&(
        "detectr.registry-native/1-snapshot/8",
        "site.id=ecspect.target.ingestion_site.id;no-fallback;exact",
        config,
    ))?))
}

struct ObservationEngine {
    id: String,
    revision: i64,
    engine: Engine,
}
/// An admitted immutable generation. Does not expose an unleased inner Package.
pub struct RegistryPackage {
    prepared: PreparedPackage,
    effective: Package,
    observations: Vec<ObservationEngine>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionObservation {
    pub exception_id: String,
    pub revision: i64,
    pub rule_id: String,
    pub event_id: String,
}
/// Candidate matches are measured before *all* operational exclusions. They do
/// not estimate which final correlation alerts would have been suppressed.
#[derive(Serialize, Deserialize)]
pub struct RegistryResult<T> {
    pub format: String,
    pub package_sha256: String,
    pub generation: i64,
    pub result: T,
    pub observations: Vec<ExceptionObservation>,
}
impl RegistryPackage {
    pub fn admit(
        bytes: &[u8],
        expected_sha256: &str,
        scope: &Scope,
        context: &Context,
        config: NativeConfig,
    ) -> Result<Self, Error> {
        if package_digest(bytes) != expected_sha256
            || context.processing != processing_digest(&config)?
        {
            return Err(Error::Contract(Violation::Package));
        }
        let prepared = PreparedPackage::decode(bytes, scope, context, now()?)?;
        if prepared.version() != 2 {
            return Err(Error::Contract(Violation::Version));
        }
        let effective = Package::from_registry(
            prepared.collection().clone(),
            prepared.package_id().into(),
            config,
        )?;
        let observations = prepared
            .observations()
            .iter()
            .map(|candidate| {
                let mut engine = Engine::new();
                engine.add_collection(&candidate.collection)?;
                Ok(ObservationEngine {
                    id: candidate.id.clone(),
                    revision: candidate.revision,
                    engine,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let result = Self {
            prepared,
            effective,
            observations,
        };
        result.check()?;
        Ok(result)
    }
    pub fn package_id(&self) -> &str {
        self.prepared.package_id()
    }
    pub fn generation(&self) -> i64 {
        self.prepared.generation()
    }
    pub fn valid_until(&self) -> i64 {
        self.prepared.valid_until()
    }
    /// Recheck before a host publishes or reuses retained work.
    pub fn validate_live(&self) -> Result<(), Error> {
        self.check()
    }
    pub fn assess(
        &self,
        batch: &Batch,
        observation: &crate::Observation,
        evidence: &[enrichr::Resolution],
    ) -> Result<crate::Assessment, Error> {
        self.check_batch(batch)?;
        let assessment = crate::assess(&self.effective, batch, observation, evidence)?;
        self.check()?;
        Ok(assessment)
    }
    fn check(&self) -> Result<(), Error> {
        self.prepared.check_valid_at(now()?)?;
        Ok(())
    }
    fn check_batch(&self, batch: &Batch) -> Result<(), Error> {
        self.check()?;
        if batch.tenant != self.prepared.scope().tenant {
            return Err(Error::Contract(Violation::Source));
        }
        Ok(())
    }
    fn observe(&self, batch: &Batch) -> Result<Vec<ExceptionObservation>, Error> {
        self.check_batch(batch)?;
        if self.observations.is_empty() {
            return Ok(Vec::new());
        }
        batch.validate_native_input()?;
        let mut matches = Vec::new();
        for event in &batch.events {
            let payload = serde_json::Value::Object(event.fields.clone());
            let view = crate::matching::RuleEvent::new(&payload, true);
            for candidate in &self.observations {
                for matched in candidate
                    .engine
                    .evaluate_with_logsource(&view, &event.logsource.as_sigma())
                {
                    if matches.len() >= batch.limits.max_matches() {
                        return Err(Error::Contract(Violation::Limit));
                    }
                    matches.push(ExceptionObservation {
                        exception_id: candidate.id.clone(),
                        revision: candidate.revision,
                        rule_id: matched
                            .header
                            .rule_id
                            .ok_or(Error::Contract(Violation::Rules))?,
                        event_id: event.id.clone(),
                    });
                }
            }
        }
        matches.sort_by(|a, b| {
            (&a.exception_id, a.revision, &a.rule_id, &a.event_id).cmp(&(
                &b.exception_id,
                b.revision,
                &b.rule_id,
                &b.event_id,
            ))
        });
        Ok(matches)
    }
    fn finish<T: Serialize>(
        &self,
        result: T,
        observations: Vec<ExceptionObservation>,
    ) -> Result<RegistryResult<T>, Error> {
        self.check()?;
        let result = RegistryResult {
            format: "detectr.registry-result/1".into(),
            package_sha256: self.package_id().into(),
            generation: self.generation(),
            result,
            observations,
        };
        crate::contracts::codec::decode::<serde::de::IgnoredAny>(&encode(&result)?)?;
        Ok(result)
    }
    pub fn evaluate(&self, batch: &Batch) -> Result<RegistryResult<Receipt>, Error> {
        let observations = self.observe(batch)?;
        self.finish(crate::evaluate(&self.effective, batch)?, observations)
    }
    pub fn run_stream(
        &self,
        task: &StreamTask,
        predecessor: Option<&StreamCheckpoint>,
    ) -> Result<RegistryResult<StreamResult>, Error> {
        let observations = self.observe(&task.batch)?;
        self.finish(
            crate::run_stream(&self.effective, task, predecessor)?,
            observations,
        )
    }
}
fn now() -> Result<i64, Error> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    i64::try_from(seconds).map_err(|_| Error::Contract(Violation::Source))
}
