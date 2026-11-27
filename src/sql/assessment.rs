use super::SqlResultBinding;
use crate::contracts::codec::{decode, digest, encode};
use crate::{
    Assessment, Error, Mode, Package, Violation,
    assessment::{AssessmentScope, assess_scoped},
    matching::valid_fields,
};
use antalya_rs::RecoveryReceipt;
use enrichr::{Resolution, valid_text};
use rsigma_antalya_runner::execution::VerifiedResult;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EventProjection {
    pub(super) format: String,
    pub(super) source_sha256: String,
    pub(super) tenant: String,
    pub(super) dataset: String,
    pub(super) events: Vec<RetainedEvent>,
    #[serde(default, skip_serializing_if = "crate::TaskLimits::is_default")]
    pub(super) limits: crate::TaskLimits,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetainedEvent {
    pub(super) id: String,
    pub(super) event_time_micros: i64,
    pub(super) fields: Map<String, Value>,
}

/// A host-accepted projection of a sealed SQL source. The host must establish
/// source provenance; matching metadata and digests do not prove it themselves.
pub struct RetainedSqlEvents {
    pub(super) projection: EventProjection,
    pub(super) pin: String,
}
impl RetainedSqlEvents {
    /// `accepted_sha256` must come from the host's accepted artifact references.
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let projection: EventProjection = decode(bytes)?;
        let pin = digest(bytes);
        if pin != accepted_sha256
            || !valid_pin(&projection.source_sha256)
            || !valid_text(&projection.tenant)
            || !valid_text(&projection.dataset)
        {
            return Err(Error::Contract(Violation::Source));
        }
        if projection.format != "detectr.sql-events/1" {
            return Err(Error::Contract(Violation::Version));
        }
        if projection.events.len() > projection.limits.max_events() {
            return Err(Error::Contract(Violation::Limit));
        }
        let mut ids = BTreeSet::new();
        for event in &projection.events {
            if !valid_text(&event.id) || !ids.insert(&event.id) || !valid_fields(&event.fields) {
                return Err(Error::Contract(Violation::Event));
            }
        }
        Ok(Self { projection, pin })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlObservation {
    pub id: String,
    pub package_sha256: String,
    pub source_sha256: String,
    pub source_id: String,
    pub tenant: String,
    pub dataset: String,
    pub rule_id: String,
    pub event_id: String,
    pub event_time_micros: i64,
    pub sql_receipt_sha256: String,
    pub retained_events_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessmentDocument {
    format: String,
    observation: SqlObservation,
    evaluated_at: u64,
    fields: Map<String, Value>,
}

/// Immutable assessment input, constructed from a verified result or restored
/// against an independently accepted artifact digest. Not a publication grant.
#[derive(Serialize)]
#[serde(transparent)]
pub struct SqlAssessmentInput {
    document: AssessmentDocument,
}
impl SqlAssessmentInput {
    /// Restore a prior accepted input, not an arbitrary caller's claimed hit.
    /// The accepted digest must be retained by the host independently of `bytes`.
    pub fn restore(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let document: AssessmentDocument = decode(bytes)?;
        if digest(bytes) != accepted_sha256 {
            return Err(Error::Contract(Violation::Evidence));
        }
        let input = Self { document };
        input.validate()?;
        Ok(input)
    }

    pub(crate) fn check_package(&self, package: &Package) -> Result<(), Error> {
        if package.mode() != Mode::Sql {
            return Err(Error::Contract(Violation::Mode));
        }
        let doc = &self.document;
        let observation = &doc.observation;
        if package.pin() != observation.package_sha256
            || !package
                .collection
                .rules
                .iter()
                .any(|rule| rule.id.as_deref() == Some(&observation.rule_id))
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        Ok(())
    }

    pub(crate) fn decision_scope(&self) -> Result<crate::decision::DecisionScope<'_>, Error> {
        let doc = &self.document;
        let obs = &doc.observation;
        Ok(crate::decision::DecisionScope {
            rule_id: &obs.rule_id,
            tenant: &obs.tenant,
            evaluated_at: doc.evaluated_at,
            events: vec![crate::decision::DecisionEvent {
                id: &obs.event_id,
                at: evidence_time(obs.event_time_micros, doc.evaluated_at)?,
                fields: &doc.fields,
            }],
        })
    }

    pub fn observation(&self) -> &SqlObservation {
        &self.document.observation
    }

    fn validate(&self) -> Result<(), Error> {
        let doc = &self.document;
        let obs = &doc.observation;
        if doc.format != "detectr.sql-assessment-input/1" {
            return Err(Error::Contract(Violation::Version));
        }
        if [
            &obs.id,
            &obs.package_sha256,
            &obs.source_sha256,
            &obs.source_id,
            &obs.sql_receipt_sha256,
            &obs.retained_events_sha256,
        ]
        .into_iter()
        .any(|pin| !valid_pin(pin))
            || [&obs.tenant, &obs.dataset, &obs.rule_id, &obs.event_id]
                .into_iter()
                .any(|text| !valid_text(text))
            || !valid_fields(&doc.fields)
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        evidence_time(obs.event_time_micros, doc.evaluated_at)?;
        Ok(())
    }
}

impl SqlResultBinding {
    /// Bind all verified hits to the host's accepted event projection. Missing
    /// or mismatched events refuse the whole set; no partial inputs escape.
    pub fn assessment_inputs(
        &self,
        result: &VerifiedResult,
        retained: &RecoveryReceipt,
        events: &RetainedSqlEvents,
        evaluated_at: u64,
    ) -> Result<Vec<SqlAssessmentInput>, Error> {
        let receipt = self.decode(result, retained)?;
        let projection = &events.projection;
        if projection.events.len() > self.descriptor().limits.max_events() {
            return Err(Error::Contract(Violation::Limit));
        }
        if projection.source_sha256 != receipt.source_sha256
            || projection.tenant != receipt.tenant
            || projection.dataset != receipt.dataset
        {
            return Err(Error::Contract(Violation::Source));
        }
        let receipt_pin = digest(&encode(&receipt)?);
        let mut inputs = Vec::with_capacity(receipt.matches.len());
        for hit in &receipt.matches {
            let event = projection
                .events
                .iter()
                .find(|event| event.id == hit.event_id)
                .ok_or(Error::Contract(Violation::Event))?;
            if event.event_time_micros != hit.event_time_micros {
                return Err(Error::Contract(Violation::Event));
            }
            evidence_time(hit.event_time_micros, evaluated_at)?;
            let input = SqlAssessmentInput {
                document: AssessmentDocument {
                    format: "detectr.sql-assessment-input/1".into(),
                    observation: SqlObservation {
                        id: hit.id.clone(),
                        package_sha256: receipt.package_sha256.clone(),
                        source_sha256: receipt.source_sha256.clone(),
                        source_id: receipt.source_id.clone(),
                        tenant: receipt.tenant.clone(),
                        dataset: receipt.dataset.clone(),
                        rule_id: receipt.rule_id.clone(),
                        event_id: hit.event_id.clone(),
                        event_time_micros: hit.event_time_micros,
                        sql_receipt_sha256: receipt_pin.clone(),
                        retained_events_sha256: events.pin.clone(),
                    },
                    evaluated_at,
                    fields: event.fields.clone(),
                },
            };
            // Lineage adds JSON values and nesting beyond the admitted event
            // projection. Apply the restore parser's limits before custody can
            // accept an input that could not later be resumed.
            decode::<serde::de::IgnoredAny>(&encode(&input)?)?;
            inputs.push(input);
        }
        encode(&inputs)?;
        Ok(inputs)
    }
}

/// Reuse the targeted evidence policy without invoking the streaming evaluator.
pub fn assess_sql(
    package: &Package,
    input: &SqlAssessmentInput,
    evidence: &[Resolution],
) -> Result<Assessment<SqlObservation>, Error> {
    input.check_package(package)?;
    let doc = &input.document;
    let observation = &doc.observation;
    assess_scoped(
        package,
        observation,
        AssessmentScope {
            tenant: &observation.tenant,
            rule_id: &observation.rule_id,
            fields: &doc.fields,
            event_at: evidence_time(observation.event_time_micros, doc.evaluated_at)?,
            evaluated_at: doc.evaluated_at,
        },
        evidence,
    )
}

pub(super) use crate::contracts::is_sha256 as valid_pin;

pub(super) fn evidence_time(event_micros: i64, evaluated_at: u64) -> Result<u64, Error> {
    crate::contracts::UnixMicros::new(event_micros)
        .seconds_at(crate::contracts::UnixSeconds::new(evaluated_at))
        .map(crate::contracts::UnixSeconds::get)
        .map_err(|_| Error::Contract(Violation::Event))
}
