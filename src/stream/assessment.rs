use super::{
    BATCH_NANOS, BATCH_SECONDS, MAX_TIME, NANOS_PER_SECOND, StreamMatch, StreamReceipt,
    stream_match_id, valid_pin,
};
use crate::contracts::codec::{decode, digest, encode};
use crate::limits::ARTIFACT_BYTES as MAX_BYTES;
use crate::{Batch, Error, Event, Package, Violation};
use enrichr::{Resolution, valid_text};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Receipt restored from independently accepted custody, not proof of execution
/// obtained merely by hashing an arbitrary caller's bytes.
pub struct RetainedStreamReceipt {
    receipt: StreamReceipt,
    pin: String,
}
impl RetainedStreamReceipt {
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let receipt: StreamReceipt = decode(bytes)?;
        let pin = digest(bytes);
        let (nanos, scoped) = match receipt.format.as_str() {
            "detectr.stream-receipt/1" => (false, false),
            "detectr.stream-receipt/2" => (true, false),
            "detectr.stream-receipt/5" => (false, true),
            "detectr.stream-receipt/6" => (true, true),
            _ => return Err(Error::Contract(Violation::Source)),
        };
        if pin != accepted_sha256
            || receipt.degraded.is_some() != scoped
            || receipt.degraded_rules.is_empty() == scoped
            || receipt.degraded_rules.len() > 8
            || receipt.degraded_rules.iter().any(|id| !valid_text(id))
            || receipt.degraded.is_some_and(|loss| {
                loss.evicted_groups == 0
                    || loss.first_eviction_offset >= receipt.to_offset
                    || receipt
                        .matches
                        .iter()
                        .all(|hit| receipt.degraded_rules.contains(&hit.rule_id))
            })
            || (nanos && receipt.evaluated_at > i64::MAX as u64)
            || [
                &receipt.package_sha256,
                &receipt.task_sha256,
                &receipt.checkpoint_sha256,
            ]
            .into_iter()
            .any(|p| !valid_pin(p))
            || receipt
                .predecessor_sha256
                .as_ref()
                .is_some_and(|p| !valid_pin(p))
            || (receipt.from_offset > 0 && receipt.predecessor_sha256.is_none())
            || !valid_text(&receipt.tenant)
            || !valid_text(&receipt.stream_id)
            || receipt.processed > receipt.limits.max_events()
            || receipt.matches.len() > receipt.limits.max_matches()
            || receipt.to_offset.checked_sub(receipt.from_offset) != Some(receipt.processed as u64)
            || receipt.watermark > MAX_TIME
            || receipt.watermark > receipt.evaluated_at
            || (receipt.processed == 0 && !receipt.matches.is_empty())
        {
            return Err(Error::Contract(Violation::Source));
        }
        let mut identities = BTreeSet::new();
        let mut emissions = BTreeSet::new();
        for hit in &receipt.matches {
            validate_match(hit, receipt.watermark, receipt.limits, nanos)?;
            if !identities.insert(&hit.id)
                || !emissions.insert((&hit.trigger_event_id, hit.emission))
            {
                return Err(Error::Contract(Violation::Source));
            }
        }
        Ok(Self { receipt, pin })
    }

    /// Only bind matches from rules with complete history. The receipt pin
    /// always covers every match, including those withheld from assessment.
    pub fn assessment_inputs(
        &self,
        package: &Package,
        retained: &RetainedStreamEvents,
    ) -> Result<Vec<StreamAssessmentInput>, Error> {
        let receipt = &self.receipt;
        let projection = &retained.projection;
        let nanos = matches!(
            receipt.format.as_str(),
            "detectr.stream-receipt/2" | "detectr.stream-receipt/6"
        );
        if (projection.format == "detectr.stream-events/2") != nanos
            || package.stream.is_none()
            || (!receipt.degraded_rules.is_empty()
                && (package
                    .stream
                    .as_ref()
                    .is_none_or(|config| config.on_capacity != super::CapacityPolicy::EvictOldest)
                    || !super::history::known_rules(
                        &package.collection,
                        receipt.degraded_rules.iter(),
                    )))
            || package.pin() != receipt.package_sha256
            || receipt.tenant != projection.tenant
            || receipt.stream_id != projection.stream_id
        {
            return Err(Error::Contract(Violation::Source));
        }
        let indexed: BTreeMap<_, _> = projection
            .events
            .iter()
            .map(|e| (e.id.as_str(), e))
            .collect();
        let mut inputs = Vec::new();
        let mut total = 2usize;
        for matched in &receipt.matches {
            if receipt.degraded_rules.contains(&matched.rule_id) {
                continue;
            }
            let keys = event_keys(matched)?;
            let mut events = Vec::with_capacity(keys.len());
            for (id, at) in keys {
                let event = indexed
                    .get(id)
                    .filter(|e| e.at == at)
                    .ok_or(Error::Contract(Violation::Event))?;
                events.push((*event).clone());
            }
            events.sort_by(|a, b| (a.at, &a.id).cmp(&(b.at, &b.id)));
            let input = StreamAssessmentInput {
                document: AssessmentDocument {
                    format: if nanos {
                        "detectr.stream-assessment-input/2"
                    } else {
                        "detectr.stream-assessment-input/1"
                    }
                    .into(),
                    observation: StreamObservation {
                        package_sha256: receipt.package_sha256.clone(),
                        task_sha256: receipt.task_sha256.clone(),
                        receipt_sha256: self.pin.clone(),
                        checkpoint_sha256: receipt.checkpoint_sha256.clone(),
                        retained_events_sha256: retained.pin.clone(),
                        tenant: receipt.tenant.clone(),
                        stream_id: receipt.stream_id.clone(),
                        event_time_nanos: nanos.then_some(matched.at),
                        matched: matched.clone(),
                    },
                    evaluated_at: receipt.evaluated_at,
                    events,
                    limits: receipt.limits,
                },
            };
            input.validate()?;
            input.check_package(package)?;
            let bytes = encode(&input)?;
            decode::<serde::de::IgnoredAny>(&bytes)?;
            total = total
                .checked_add(bytes.len() + usize::from(!inputs.is_empty()))
                .ok_or(Error::Contract(Violation::Limit))?;
            if total > MAX_BYTES {
                return Err(Error::Contract(Violation::Limit));
            }
            inputs.push(input);
        }
        decode::<serde::de::IgnoredAny>(&encode(&inputs)?)?;
        Ok(inputs)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventProjection {
    format: String,
    tenant: String,
    stream_id: String,
    events: Vec<Event>,
}
/// The host authenticates original task/source provenance for every projected
/// event, including older window members. Their IDs alone do not prove fields.
pub struct RetainedStreamEvents {
    projection: EventProjection,
    pin: String,
}
impl RetainedStreamEvents {
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let projection: EventProjection = decode(bytes)?;
        let pin = digest(bytes);
        if pin != accepted_sha256
            || !matches!(
                projection.format.as_str(),
                "detectr.stream-events/1" | "detectr.stream-events/2"
            )
            || !valid_text(&projection.stream_id)
        {
            return Err(Error::Contract(Violation::Source));
        }
        validate_events(
            &projection.tenant,
            &projection.events,
            MAX_TIME,
            projection.format == "detectr.stream-events/2",
        )?;
        Ok(Self { projection, pin })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamObservation {
    pub package_sha256: String,
    pub task_sha256: String,
    pub receipt_sha256: String,
    pub checkpoint_sha256: String,
    pub retained_events_sha256: String,
    pub tenant: String,
    pub stream_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_time_nanos: Option<u64>,
    pub matched: StreamMatch,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessmentDocument {
    format: String,
    observation: StreamObservation,
    evaluated_at: u64,
    events: Vec<Event>,
    #[serde(default, skip_serializing_if = "crate::TaskLimits::is_default")]
    limits: crate::TaskLimits,
}
/// Immutable continuation; restoring requires a digest from accepted custody.
#[derive(Serialize)]
#[serde(transparent)]
pub struct StreamAssessmentInput {
    document: AssessmentDocument,
}
impl StreamAssessmentInput {
    pub fn restore(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Contract(Violation::Limit));
        }
        if digest(bytes) != accepted_sha256 {
            return Err(Error::Contract(Violation::Evidence));
        }
        let input = Self {
            document: decode(bytes)?,
        };
        input.validate()?;
        Ok(input)
    }
    pub(crate) fn decision_scope(&self) -> crate::decision::DecisionScope<'_> {
        let doc = &self.document;
        let obs = &doc.observation;
        let ticks_per_second = if obs.event_time_nanos.is_some() {
            NANOS_PER_SECOND
        } else {
            1
        };
        crate::decision::DecisionScope {
            rule_id: &obs.matched.rule_id,
            tenant: &obs.tenant,
            evaluated_at: doc.evaluated_at / ticks_per_second,
            events: doc
                .events
                .iter()
                .map(|event| crate::decision::DecisionEvent {
                    id: &event.id,
                    at: event.at / ticks_per_second,
                    fields: &event.fields,
                })
                .collect(),
        }
    }

    pub fn observation(&self) -> &StreamObservation {
        &self.document.observation
    }
    fn validate(&self) -> Result<(), Error> {
        let doc = &self.document;
        let obs = &doc.observation;
        let nanos = doc.format == "detectr.stream-assessment-input/2";
        if (!nanos && doc.format != "detectr.stream-assessment-input/1")
            || obs.event_time_nanos != nanos.then_some(obs.matched.at)
            || (nanos && doc.evaluated_at > i64::MAX as u64)
            || !valid_text(&obs.stream_id)
            || [
                &obs.package_sha256,
                &obs.task_sha256,
                &obs.receipt_sha256,
                &obs.checkpoint_sha256,
                &obs.retained_events_sha256,
            ]
            .into_iter()
            .any(|p| !valid_pin(p))
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        validate_events(
            &obs.tenant,
            &doc.events,
            doc.evaluated_at.min(MAX_TIME),
            nanos,
        )?;
        validate_match(
            &obs.matched,
            doc.evaluated_at.min(MAX_TIME),
            doc.limits,
            nanos,
        )?;
        let keys = event_keys(&obs.matched)?;
        if keys.len() != doc.events.len()
            || doc
                .events
                .iter()
                .any(|e| !keys.contains(&(e.id.as_str(), e.at)))
        {
            return Err(Error::Contract(Violation::Event));
        }
        let trigger = doc
            .events
            .iter()
            .find(|e| e.id == obs.matched.trigger_event_id)
            .ok_or(Error::Contract(Violation::Event))?;
        let id = stream_match_id(
            nanos,
            (
                &obs.package_sha256,
                &obs.tenant,
                &obs.stream_id,
                trigger,
                obs.matched.emission,
                &obs.matched.rule_id,
                &obs.matched.correlation,
            ),
        )?;
        if id != obs.matched.id {
            return Err(Error::Contract(Violation::Evidence));
        }
        Ok(())
    }
    pub(crate) fn check_package(&self, package: &Package) -> Result<(), Error> {
        let obs = &self.document.observation;
        if package.stream.is_none() || package.pin() != obs.package_sha256 {
            return Err(Error::Contract(Violation::Mode));
        }
        if let Some(body) = &obs.matched.correlation {
            let rule = package
                .collection
                .correlations
                .iter()
                .find(|r| r.id.as_deref() == Some(&obs.matched.rule_id))
                .ok_or(Error::Contract(Violation::Rules))?;
            if rule.correlation_type != body.correlation_type
                || rule.timespan.seconds != body.timespan_seconds
                || rule.group_by.iter().map(String::as_str).collect::<Vec<_>>()
                    != body
                        .group
                        .iter()
                        .map(|(k, _)| k.as_str())
                        .collect::<Vec<_>>()
            {
                return Err(Error::Contract(Violation::Rules));
            }
        } else if !package
            .collection
            .rules
            .iter()
            .any(|r| r.id.as_deref() == Some(&obs.matched.rule_id))
        {
            return Err(Error::Contract(Violation::Rules));
        }
        Ok(())
    }
}

pub type MissingStreamSubject = crate::MissingSubject;
pub type StreamAssessment = crate::MultiAssessment<StreamObservation>;
/// Apply checks to every distinct participating event without advancing state.
pub fn assess_stream(
    package: &Package,
    input: &StreamAssessmentInput,
    evidence: &[Resolution],
) -> Result<StreamAssessment, Error> {
    input.check_package(package)?;
    crate::assessment::assess_many(
        package,
        input.observation(),
        input.decision_scope(),
        evidence,
    )
}

fn validate_events(
    tenant: &str,
    events: &[Event],
    evaluated_at: u64,
    nanos: bool,
) -> Result<(), Error> {
    if !valid_text(tenant) || events.len() > crate::limits::STREAM_CONTRIBUTORS {
        return Err(Error::Contract(Violation::Limit));
    }
    let mut ids = BTreeSet::new();
    for event in events {
        if !ids.insert(&event.id) {
            return Err(Error::Contract(Violation::Event));
        }
    }
    for chunk in events.chunks(256) {
        Batch {
            format: if nanos { BATCH_NANOS } else { BATCH_SECONDS }.into(),
            tenant: tenant.into(),
            evaluated_at,
            events: chunk.to_vec(),
            limits: crate::TaskLimits::default(),
        }
        .validate_native_input()?;
    }
    Ok(())
}
fn validate_match(
    hit: &StreamMatch,
    latest: u64,
    limits: crate::TaskLimits,
    nanos: bool,
) -> Result<(), Error> {
    if !valid_pin(&hit.id)
        || !valid_text(&hit.rule_id)
        || !valid_text(&hit.trigger_event_id)
        || hit.at > latest
        || hit.emission >= limits.max_matches()
    {
        return Err(Error::Contract(Violation::Evidence));
    }
    if let Some(body) = &hit.correlation {
        if !body.aggregate.is_finite()
            || !(1..=86400).contains(&body.timespan_seconds)
            || body.matching_events.is_empty()
            || body.matching_events.len() > 8192
            || body.group.len() > 8
        {
            return Err(Error::Contract(Violation::Limit));
        }
        let mut fields = BTreeSet::new();
        for (field, _) in &body.group {
            if !valid_text(field) || !fields.insert(field) {
                return Err(Error::Contract(Violation::Evidence));
            }
        }
        let duration = body.timespan_seconds * if nanos { NANOS_PER_SECOND } else { 1 };
        let mut previous = None;
        for event in &body.matching_events {
            let key = (event.at, event.event_id.as_str());
            if !valid_text(&event.event_id)
                || event.at > hit.at
                || event.at < hit.at.saturating_sub(duration)
                || previous.is_some_and(|old| old > key)
            {
                return Err(Error::Contract(Violation::Event));
            }
            previous = Some(key);
        }
    }
    Ok(())
}
fn event_keys(hit: &StreamMatch) -> Result<BTreeSet<(&str, u64)>, Error> {
    let mut keys = BTreeSet::from([(hit.trigger_event_id.as_str(), hit.at)]);
    if let Some(body) = &hit.correlation {
        keys.extend(
            body.matching_events
                .iter()
                .map(|e| (e.event_id.as_str(), e.at)),
        );
    }
    if keys.len() > crate::limits::STREAM_CONTRIBUTORS {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(keys)
}
