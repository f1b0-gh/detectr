use crate::{Batch, Error, Observation, Package, SubjectFrom, Violation, matching::match_ids};
use enrichr::{Fact, Request, Resolution, Role, Snapshot, Subject, digest, encode, resolve};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    NeedsEvidence,
    Escalate,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment<O = Observation> {
    pub observation: O,
    pub status: Status,
    pub requests: Vec<Request>,
    pub evidence: Vec<Resolution>,
    pub missing_subjects: Vec<String>,
}

/// This initial policy never dismisses. Source authenticity/acceptance is supplied
/// by the trusted host; this guard independently checks returned scope and facts.
pub fn assess(
    package: &Package,
    batch: &Batch,
    observation: &Observation,
    evidence: &[Resolution],
) -> Result<Assessment, Error> {
    if package.mode() != crate::Mode::Streaming || package.stream.is_some() {
        return Err(Error::Contract(Violation::Mode));
    }
    batch.validate()?;
    if observation.package_sha256 != package.pin
        || observation.batch_sha256 != digest(&encode(batch)?)
        || evidence.len() > 8
    {
        return Err(Error::Contract(Violation::Evidence));
    }
    let event = batch
        .events
        .iter()
        .find(|e| e.id == observation.event_id)
        .ok_or(Error::Contract(Violation::Evidence))?;
    if !match_ids(package, event)?.contains(&observation.rule_id) {
        return Err(Error::Contract(Violation::Evidence));
    }
    assess_scoped(
        package,
        observation,
        AssessmentScope {
            rule_id: &observation.rule_id,
            tenant: &batch.tenant,
            fields: &event.fields,
            event_at: event.at,
            evaluated_at: batch.evaluated_at,
        },
        evidence,
    )
}

pub(crate) struct AssessmentScope<'a> {
    pub rule_id: &'a str,
    pub tenant: &'a str,
    pub fields: &'a Map<String, Value>,
    pub event_at: u64,
    pub evaluated_at: u64,
}

pub(crate) fn assess_scoped<O: Clone + Serialize>(
    package: &Package,
    observation: &O,
    scope: AssessmentScope<'_>,
    evidence: &[Resolution],
) -> Result<Assessment<O>, Error> {
    if evidence.len() > 8 {
        return Err(Error::Contract(Violation::Limit));
    }
    encode(&evidence)?;
    let (required, missing_subjects) = required_requests(package, scope, evidence)?;
    validate_evidence(&required, evidence)?;
    let received: Vec<_> = evidence.iter().map(|r| &r.request).collect();
    let requests: Vec<_> = required
        .into_iter()
        .filter(|q| !received.contains(&q))
        .collect();
    let status = if !requests.is_empty() {
        Status::NeedsEvidence
    } else if !missing_subjects.is_empty()
        || evidence
            .iter()
            .any(|r| r.status != enrichr::Status::Available)
    {
        Status::Inconclusive
    } else {
        Status::Escalate
    };
    let assessment = Assessment {
        observation: observation.clone(),
        status,
        requests,
        evidence: evidence.to_vec(),
        missing_subjects,
    };
    encode(&assessment)?;
    Ok(assessment)
}

/// Collect field requests and one-hop hash pivots. Unrelated evidence is ignored
/// here; callers must validate their complete aggregate against these requests.
pub(crate) fn required_requests(
    package: &Package,
    scope: AssessmentScope<'_>,
    evidence: &[Resolution],
) -> Result<(Vec<Request>, Vec<String>), Error> {
    requests_for_checks(&package.checks, scope, evidence)
}

pub(crate) fn requests_for_checks(
    checks: &[crate::Check],
    scope: AssessmentScope<'_>,
    evidence: &[Resolution],
) -> Result<(Vec<Request>, Vec<String>), Error> {
    let mut required = Vec::new();
    let mut missing_subjects = Vec::new();
    let checks: Vec<_> = checks
        .iter()
        .filter(|c| c.rule_id == scope.rule_id)
        .collect();
    for check in &checks {
        let Some(field) = &check.subject_field else {
            continue;
        };
        let Some(value) = scope.fields.get(field).and_then(|v| v.as_str()) else {
            missing_subjects.push(field.clone());
            continue;
        };
        let subject = match check.role {
            Role::AssetCriticality => Subject::Asset(value.into()),
            Role::HashReputation => Subject::Hash(value.into()),
            Role::DomainContext => Subject::Domain(value.into()),
            Role::ProcessProvenance => Subject::Process(value.into()),
            Role::ActivityAuthorization => Subject::Activity(value.into()),
            Role::IpContext => match value.parse() {
                Ok(ip) => Subject::Ip(ip),
                Err(_) => {
                    missing_subjects.push(field.clone());
                    continue;
                }
            },
        };
        if subject.validate().is_err() {
            missing_subjects.push(field.clone());
            continue;
        }
        let request = Request {
            tenant: scope.tenant.into(),
            subject,
            role: check.role,
            source: check.source.clone(),
            event_at: scope.event_at,
            evaluated_at: scope.evaluated_at,
            max_age: check.max_age,
        };
        if !required.contains(&request) {
            required.push(request);
        }
    }
    for check in checks {
        let Some(SubjectFrom::ProcessSha256 { source }) = &check.subject_from else {
            continue;
        };
        let Some(parent) = required
            .iter()
            .find(|q| q.role == Role::ProcessProvenance && q.source == *source)
        else {
            missing_subjects.push(format!("derived:process_sha256:{source}"));
            continue;
        };
        // The child may only use the exact independently checked parent request.
        let Some(reply) = evidence.iter().find(|r| r.request == *parent) else {
            continue;
        };
        validate_evidence(std::slice::from_ref(parent), std::slice::from_ref(reply))?;
        let Some(subject) = process_hash(reply) else {
            missing_subjects.push(format!("derived:process_sha256:{source}"));
            continue;
        };
        let request = Request {
            tenant: scope.tenant.into(),
            subject,
            role: check.role,
            source: check.source.clone(),
            event_at: scope.event_at,
            evaluated_at: scope.evaluated_at,
            max_age: check.max_age,
        };
        if !required.contains(&request) {
            required.push(request);
        }
    }
    Ok((required, missing_subjects))
}

fn process_hash(reply: &Resolution) -> Option<Subject> {
    if reply.status != enrichr::Status::Available {
        return None;
    }
    let record = reply.records.first()?;
    let Fact::Provenance(value) = &record.value else {
        return None;
    };
    let subject = Subject::Hash(value.strip_prefix("sha256:")?.into());
    if subject.validate().is_err() || reply.records.iter().any(|r| r.value != record.value) {
        return None;
    }
    Some(subject)
}

/// Shared independent scope/fact validation; callers enforce their request budgets.
pub(crate) fn validate_evidence(
    required: &[Request],
    evidence: &[Resolution],
) -> Result<(), Error> {
    if required.len() > 256 || evidence.len() > 256 {
        return Err(Error::Contract(Violation::Limit));
    }
    encode(&evidence)?;
    let mut received: Vec<&Request> = Vec::new();
    for result in evidence {
        if result.format != "enrichr.resolution/1"
            || !required.contains(&result.request)
            || received.contains(&&result.request)
            || result.records.len() > 4096
            || result.snapshot_sha256.len() != 64
            || !result
                .snapshot_sha256
                .bytes()
                .all(|c| c.is_ascii_hexdigit())
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        for record in &result.records {
            record.validate()?;
            if record.tenant != result.request.tenant
                || record.subject != result.request.subject
                || record.role != result.request.role
            {
                return Err(Error::Contract(Violation::Evidence));
            }
        }
        let subset = Snapshot {
            format: "enrichr.snapshot/1".into(),
            source: result.request.source.clone(),
            revision: result.source_revision.clone(),
            records: result.records.clone(),
        };
        let checked = resolve(&result.request, &subset)?;
        if checked.records != result.records
            || (result.status == enrichr::Status::Available
                && (checked.status != enrichr::Status::Available
                    || checked.refresh_at != result.refresh_at))
        {
            return Err(Error::Contract(Violation::Evidence));
        }
        received.push(&result.request);
    }
    Ok(())
}

pub(crate) struct ScopedEvent<'a> {
    pub id: &'a str,
    pub at: u64,
    pub fields: &'a Map<String, Value>,
}
pub(crate) struct MultiScope<'a> {
    pub rule_id: &'a str,
    pub tenant: &'a str,
    pub evaluated_at: u64,
    pub events: Vec<ScopedEvent<'a>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissingSubject {
    pub event_id: String,
    pub field: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiAssessment<O> {
    pub observation: O,
    pub status: Status,
    pub requests: Vec<Request>,
    pub evidence: Vec<Resolution>,
    pub missing_subjects: Vec<MissingSubject>,
}
pub(crate) fn assess_many<O: Clone + Serialize>(
    package: &Package,
    observation: &O,
    scope: MultiScope<'_>,
    evidence: &[Resolution],
) -> Result<MultiAssessment<O>, Error> {
    if evidence.len() > 256 {
        return Err(Error::Contract(Violation::Limit));
    }
    encode(&evidence)?;
    let mut required = Vec::new();
    let mut missing_subjects = Vec::new();
    for event in &scope.events {
        let (event_requests, missing) = required_requests(
            package,
            AssessmentScope {
                rule_id: scope.rule_id,
                tenant: scope.tenant,
                fields: event.fields,
                event_at: event.at,
                evaluated_at: scope.evaluated_at,
            },
            evidence,
        )?;
        for request in event_requests {
            if !required.contains(&request) {
                required.push(request);
            }
            if required.len() > 256 {
                return Err(Error::Contract(Violation::Limit));
            }
        }
        missing_subjects.extend(missing.into_iter().map(|field| MissingSubject {
            event_id: event.id.to_owned(),
            field,
        }));
    }
    validate_evidence(&required, evidence)?;
    let requests: Vec<_> = required
        .into_iter()
        .filter(|q| !evidence.iter().any(|r| r.request == *q))
        .collect();
    let status = if !requests.is_empty() {
        Status::NeedsEvidence
    } else if !missing_subjects.is_empty()
        || evidence
            .iter()
            .any(|r| r.status != enrichr::Status::Available)
    {
        Status::Inconclusive
    } else {
        Status::Escalate
    };
    let result = MultiAssessment {
        observation: observation.clone(),
        status,
        requests,
        evidence: evidence.to_vec(),
        missing_subjects,
    };
    enrichr::decode::<serde::de::IgnoredAny>(&encode(&result)?)?;
    Ok(result)
}
