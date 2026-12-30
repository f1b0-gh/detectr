//! Immutable stateless match admission; restoration requires independent custody.
use super::{Assessment, AssessmentScope, MultiScope, ScopedEvent, assess_scoped};
use crate::contracts::codec::{decode, digest, encode};
use crate::matching::{BATCH_NANOS, BATCH_SECONDS};
use crate::{Batch, Error, Event, Mode, Observation, Package, Violation};
use enrichr::{Resolution, valid_text};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    observation: Observation,
    input_sha256: String,
    tenant: String,
    evaluated_at: u64,
    event: Event,
}

/// A verified native occurrence, reusable across evidence continuations.
/// A custody digest is an integrity binding, not source authentication.
#[derive(Serialize)]
#[serde(transparent)]
pub struct MatchAssessmentInput {
    document: Document,
}

impl MatchAssessmentInput {
    pub fn prepare(
        package: &Package,
        batch: &Batch,
        observation: &Observation,
    ) -> Result<Self, Error> {
        if package.mode() != Mode::Streaming || package.stream.is_some() {
            return Err(Error::Contract(Violation::Mode));
        }
        batch.validate_native_input()?;
        let batch_bytes = encode(batch)?;
        if observation.package_sha256 != package.pin()
            || observation.batch_sha256 != digest(&batch_bytes)
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        let event = batch
            .events
            .iter()
            .find(|event| event.id == observation.event_id)
            .ok_or(Error::Contract(Violation::Evidence))?;
        if !crate::matching::match_ids(package, event)?.contains(&observation.rule_id) {
            return Err(Error::Contract(Violation::Evidence));
        }
        // Preserve the original tuple identity without charging its small
        // envelope against the independently bounded source batch's budget.
        let observation_bytes = encode(observation)?;
        let mut binding = Vec::with_capacity(batch_bytes.len() + observation_bytes.len() + 3);
        binding.push(b'[');
        binding.extend_from_slice(&batch_bytes);
        binding.push(b',');
        binding.extend_from_slice(&observation_bytes);
        binding.push(b']');
        let input = Self {
            document: Document {
                format: if batch.format == BATCH_NANOS {
                    "detectr.match-assessment-input/2"
                } else {
                    "detectr.match-assessment-input/1"
                }
                .into(),
                observation: observation.clone(),
                input_sha256: digest(&binding),
                tenant: batch.tenant.clone(),
                evaluated_at: batch.evaluated_at,
                event: event.clone(),
            },
        };
        // The complete retained document must remain restorable with codec limits.
        decode::<serde::de::IgnoredAny>(&encode(&input)?)?;
        Ok(input)
    }

    pub fn restore(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        if bytes.len() > crate::limits::ARTIFACT_BYTES {
            return Err(Error::Contract(Violation::Limit));
        }
        if digest(bytes) != accepted_sha256 {
            return Err(Error::Contract(Violation::Evidence));
        }
        let document: Document = decode(bytes)?;
        let format = match document.format.as_str() {
            "detectr.match-assessment-input/1" => BATCH_SECONDS,
            "detectr.match-assessment-input/2" => BATCH_NANOS,
            _ => return Err(Error::Contract(Violation::Version)),
        };
        let observation = &document.observation;
        if [
            &observation.package_sha256,
            &observation.batch_sha256,
            &document.input_sha256,
        ]
        .into_iter()
        .any(|pin| !crate::contracts::is_sha256(pin))
            || !valid_text(&observation.rule_id)
            || observation.event_id != document.event.id
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        Batch {
            format: format.into(),
            tenant: document.tenant.clone(),
            evaluated_at: document.evaluated_at,
            events: vec![document.event.clone()],
            limits: crate::TaskLimits::default(),
        }
        .validate_native_input()?;
        Ok(Self { document })
    }

    // Only the evidence and decision contracts use whole seconds. The
    // original event and cutoff have already been checked in the source unit.
    fn seconds(&self, at: u64) -> u64 {
        if self.document.format == "detectr.match-assessment-input/2" {
            at / 1_000_000_000
        } else {
            at
        }
    }

    pub fn observation(&self) -> &Observation {
        &self.document.observation
    }

    pub fn assess(&self, package: &Package, evidence: &[Resolution]) -> Result<Assessment, Error> {
        self.check_package(package)?;
        let doc = &self.document;
        assess_scoped(
            package,
            &doc.observation,
            AssessmentScope {
                rule_id: &doc.observation.rule_id,
                tenant: &doc.tenant,
                fields: &doc.event.fields,
                event_at: self.seconds(doc.event.at),
                evaluated_at: self.seconds(doc.evaluated_at),
            },
            evidence,
        )
    }

    pub(crate) fn check_package(&self, package: &Package) -> Result<(), Error> {
        if package.mode() != Mode::Streaming || package.stream.is_some() {
            return Err(Error::Contract(Violation::Mode));
        }
        if package.pin() != self.document.observation.package_sha256
            || !package
                .collection
                .rules
                .iter()
                .any(|rule| rule.id.as_deref() == Some(&self.document.observation.rule_id))
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        Ok(())
    }

    pub(crate) fn input_pin(&self) -> &str {
        &self.document.input_sha256
    }
    pub(crate) fn scope(&self) -> MultiScope<'_> {
        let doc = &self.document;
        MultiScope {
            rule_id: &doc.observation.rule_id,
            tenant: &doc.tenant,
            evaluated_at: self.seconds(doc.evaluated_at),
            events: vec![ScopedEvent {
                id: &doc.event.id,
                at: self.seconds(doc.event.at),
                fields: &doc.event.fields,
            }],
        }
    }
}
