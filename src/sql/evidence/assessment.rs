use super::{Contributions, SqlEvidenceResult};
use crate::contracts::codec::{decode, digest, encode};
use crate::{
    Error, Mode, MultiAssessment, Package, RetainedSqlEvents, Violation,
    assessment::{MultiScope, ScopedEvent, assess_many},
    matching::valid_fields,
    sql::assessment::{RetainedEvent, evidence_time, valid_pin},
};
use enrichr::{Resolution, valid_text};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlCorrelationObservation {
    pub id: String,
    pub package_sha256: String,
    pub source_sha256: String,
    pub source_id: String,
    pub tenant: String,
    pub dataset: String,
    pub rule_id: String,
    pub event_time_micros: i64,
    pub scan_from_micros: i64,
    pub sql_evidence_sha256: String,
    pub retained_events_sha256: String,
    pub deployment_revision: String,
    pub upstream: Value,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    observation: SqlCorrelationObservation,
    evaluated_at: u64,
    contributions: Contributions,
    events: Vec<RetainedEvent>,
    #[serde(default, skip_serializing_if = "crate::TaskLimits::is_default")]
    limits: crate::TaskLimits,
}
/// Resume only from independently accepted custody. Digests do not authenticate
/// source-field provenance, the deployment compiler, or the upstream producer.
#[derive(Serialize)]
#[serde(transparent)]
pub struct SqlCorrelationAssessmentInput {
    document: Document,
}
impl SqlEvidenceResult {
    pub fn assessment_inputs(
        &self,
        package: &Package,
        events: &RetainedSqlEvents,
        evaluated_at: u64,
    ) -> Result<Vec<SqlCorrelationAssessmentInput>, Error> {
        let r = &self.receipt;
        let projection = &events.projection;
        if projection.events.len() > r.limits.max_events() {
            return Err(Error::Contract(Violation::Limit));
        }
        if r.package_sha256 != package.pin()
            || r.source_sha256 != projection.source_sha256
            || r.tenant != projection.tenant
            || r.dataset != projection.dataset
        {
            return Err(Error::Contract(Violation::Source));
        }
        let number = |key: &str| {
            r.window[key]
                .as_i64()
                .ok_or(Error::Contract(Violation::Source))
        };
        evidence_time(number("as_of")?, evaluated_at)?;
        let pin = digest(&encode(self)?);
        let mut inputs = Vec::new();
        let mut used = 0usize;
        for (hit, occurrence) in r.matches.iter().zip(&self.occurrences) {
            if hit.id != occurrence.matched_id {
                return Err(Error::Contract(Violation::Evidence));
            }
            let keys = event_keys(&occurrence.contributions, r.limits)?;
            let mut selected = Vec::new();
            for (id, time) in keys {
                let event = projection
                    .events
                    .iter()
                    .find(|e| e.id == id)
                    .filter(|e| e.event_time_micros == time)
                    .ok_or(Error::Contract(Violation::Event))?;
                selected.push(event.clone());
            }
            let input = SqlCorrelationAssessmentInput {
                document: Document {
                    format: "detectr.sql-correlation-input/1".into(),
                    observation: SqlCorrelationObservation {
                        id: hit.id.clone(),
                        package_sha256: r.package_sha256.clone(),
                        source_sha256: r.source_sha256.clone(),
                        source_id: r.source_id.clone(),
                        tenant: r.tenant.clone(),
                        dataset: r.dataset.clone(),
                        rule_id: r.rule_id.clone(),
                        event_time_micros: hit.event_time_micros,
                        scan_from_micros: number("scan_from")?,
                        sql_evidence_sha256: pin.clone(),
                        retained_events_sha256: events.pin.clone(),
                        deployment_revision: self.run[1]["deployment_revision"]
                            .as_str()
                            .ok_or(Error::Contract(Violation::Evidence))?
                            .into(),
                        upstream: occurrence.envelope.clone(),
                    },
                    evaluated_at,
                    contributions: occurrence.contributions.clone(),
                    events: selected,
                    limits: r.limits,
                },
            };
            input.validate()?;
            input.check_package(package)?;
            let bytes = encode(&input)?;
            decode::<serde::de::IgnoredAny>(&bytes)?;
            used = used
                .checked_add(bytes.len())
                .ok_or(Error::Contract(Violation::Limit))?;
            if used > crate::limits::ARTIFACT_BYTES {
                return Err(Error::Contract(Violation::Limit));
            }
            inputs.push(input);
        }
        decode::<serde::de::IgnoredAny>(&encode(&inputs)?)?;
        Ok(inputs)
    }
}
impl SqlCorrelationAssessmentInput {
    pub fn restore(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let document: Document = decode(bytes)?;
        if digest(bytes) != accepted_sha256 {
            return Err(Error::Contract(Violation::Evidence));
        }
        let input = Self { document };
        input.validate()?;
        Ok(input)
    }
    pub fn observation(&self) -> &SqlCorrelationObservation {
        &self.document.observation
    }
    pub(crate) fn check_package(&self, package: &Package) -> Result<(), Error> {
        let obs = self.observation();
        if package.mode() != Mode::Sql
            || package.pin() != obs.package_sha256
            || !package
                .collection
                .correlations
                .iter()
                .any(|r| r.id.as_deref() == Some(obs.rule_id.as_str()))
            || self.document.contributions.events.iter().any(|e| {
                !package.collection.rules.iter().any(|r| {
                    r.id.as_deref() == Some(e.detection.as_str())
                        || r.name.as_deref() == Some(e.detection.as_str())
                })
            })
        {
            return Err(Error::Contract(Violation::Package));
        }
        Ok(())
    }
    pub(crate) fn decision_scope(&self) -> Result<MultiScope<'_>, Error> {
        let doc = &self.document;
        Ok(MultiScope {
            rule_id: &doc.observation.rule_id,
            tenant: &doc.observation.tenant,
            evaluated_at: doc.evaluated_at,
            events: doc
                .events
                .iter()
                .map(|e| {
                    Ok(ScopedEvent {
                        id: &e.id,
                        at: evidence_time(e.event_time_micros, doc.evaluated_at)?,
                        fields: &e.fields,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?,
        })
    }
    fn validate(&self) -> Result<(), Error> {
        let doc = &self.document;
        let obs = &doc.observation;
        let manifest = &doc.contributions;
        let envelope = &obs.upstream;
        let scope = &envelope["scope"];
        if doc.format != "detectr.sql-correlation-input/1"
            || manifest.version != 1
            || [
                &obs.id,
                &obs.package_sha256,
                &obs.source_sha256,
                &obs.source_id,
                &obs.sql_evidence_sha256,
                &obs.retained_events_sha256,
            ]
            .iter()
            .any(|p| !valid_pin(p))
            || [
                &obs.tenant,
                &obs.dataset,
                &obs.rule_id,
                &obs.deployment_revision,
                &manifest.scope.logical_run,
            ]
            .iter()
            .any(|s| !valid_text(s))
            || manifest.scope.tenant != obs.tenant
            || manifest.scope.source != obs.source_id
            || envelope["version"] != 1
            || envelope["dataset"] != obs.dataset
            || envelope["event_time_micros"] != obs.event_time_micros
            || envelope["identity"]["kind"] != "correlation"
            || scope["tenant"] != obs.tenant
            || scope["source"] != obs.source_id
            || scope["rule_id"] != obs.rule_id
            || scope["revision"] != obs.deployment_revision
            || scope["run_id"] != manifest.scope.logical_run
            || envelope["occurrence"]
                != serde_json::to_value(manifest.scope.occurrence).map_err(enrichr::Error::from)?
            || envelope["evidence"]["scope"]
                != serde_json::to_value(&manifest.scope).map_err(enrichr::Error::from)?
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        let bytes = encode(manifest)?;
        let expected = digest(&bytes);
        let actual: [u8; 32] = decode(&encode(&envelope["evidence"]["digest"])?)?;
        let actual: String = actual.iter().map(|b| format!("{b:02x}")).collect();
        if actual != expected
            || envelope["evidence"]["locator"] != format!("inline-sha256:{expected}")
            || envelope["evidence"]["bytes"] != bytes.len()
            || envelope["evidence"]["kind"]["kind"] != "contributions"
            || envelope["evidence"]["kind"]["events"] != manifest.events.len()
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        let to = scope["emit_to_micros"]
            .as_i64()
            .ok_or(Error::Contract(Violation::Evidence))?;
        let from = scope["emit_from_micros"]
            .as_i64()
            .ok_or(Error::Contract(Violation::Evidence))?;
        if obs.scan_from_micros > from || from >= to || doc.events.len() > doc.limits.max_events() {
            return Err(Error::Contract(Violation::Event));
        }
        evidence_time(
            to.checked_sub(1).ok_or(Error::Contract(Violation::Event))?,
            doc.evaluated_at,
        )?;
        evidence_time(obs.event_time_micros, doc.evaluated_at)?;
        let keys = event_keys(manifest, doc.limits)?;
        let mut ids = BTreeSet::new();
        if keys.len() != doc.events.len() {
            return Err(Error::Contract(Violation::Event));
        }
        for event in &doc.events {
            if !ids.insert(&event.id)
                || keys.get(event.id.as_str()) != Some(&event.event_time_micros)
                || !valid_text(&event.id)
                || !valid_fields(&event.fields)
                || event.event_time_micros < obs.scan_from_micros
                || event.event_time_micros >= to
            {
                return Err(Error::Contract(Violation::Event));
            }
            evidence_time(event.event_time_micros, doc.evaluated_at)?;
        }
        Ok(())
    }
}
fn event_keys(
    manifest: &Contributions,
    limits: crate::TaskLimits,
) -> Result<BTreeMap<&str, i64>, Error> {
    if manifest.events.is_empty() || manifest.events.len() > 4096 {
        return Err(Error::Contract(Violation::Limit));
    }
    let mut previous = None;
    let mut keys = BTreeMap::new();
    for e in &manifest.events {
        let key = (e.detection.as_str(), e.event_id.as_str());
        if !valid_text(&e.detection)
            || !valid_text(&e.event_id)
            || previous.is_some_and(|p| p >= key)
            || keys
                .insert(e.event_id.as_str(), e.timestamp)
                .is_some_and(|at| at != e.timestamp)
        {
            return Err(Error::Contract(Violation::Event));
        }
        previous = Some(key);
    }
    if keys.len() > limits.max_events() {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(keys)
}
pub fn assess_sql_correlation(
    package: &Package,
    input: &SqlCorrelationAssessmentInput,
    evidence: &[Resolution],
) -> Result<MultiAssessment<SqlCorrelationObservation>, Error> {
    input.check_package(package)?;
    assess_many(
        package,
        input.observation(),
        input.decision_scope()?,
        evidence,
    )
}
