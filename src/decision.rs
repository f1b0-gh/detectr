use crate::limits::ARTIFACT_BYTES as MAX_BYTES;
mod policy;
#[cfg(feature = "sql")]
use crate::SqlAssessmentInput;
use crate::contracts::codec::{decode, digest, encode};
use crate::{
    Batch, Error, MatchAssessmentInput, Observation, Package, StreamAssessmentInput, Violation,
    assessment::{AssessmentScope, requests_for_checks, validate_evidence},
};
use enrichr::{Fact, Request, Resolution, Role, Subject, resolve};
use policy::Profile;
pub use policy::{DecisionPolicy, RetainedDecisionEvidence};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionDisposition {
    NeedsEvidence,
    Escalate,
    Dismiss,
    Inconclusive,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    EscalationOnly,
    ApprovedDiagnostic,
    ReviewRequired,
    MissingSources,
    EvidenceUnavailable,
    MissingSubject,
    PolicyRequiresReview,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ObligationState {
    Satisfied,
    Contradicted,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Citation {
    accepted_snapshot_sha256: String,
    snapshot_sha256: String,
    request_sha256: String,
    record_id: String,
    record_sha256: String,
    fact: Fact,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Obligation {
    event_id: String,
    event_at: u64,
    role: Role,
    source: String,
    subject: Option<Subject>,
    expected: Option<Fact>,
    status: ObligationState,
    source_status: Option<enrichr::Status>,
    request_sha256: Option<String>,
    citations: Vec<Citation>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceReference {
    source: String,
    accepted_snapshot_sha256: String,
    snapshot_sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    package_sha256: String,
    policy_sha256: String,
    input_sha256: String,
    rule_id: String,
    tenant: String,
    evaluated_at: u64,
    profile: Profile,
    disposition: DecisionDisposition,
    reason: Reason,
    event_ids: Vec<String>,
    sources: Vec<SourceReference>,
    requests: Vec<Request>,
    obligations: Vec<Obligation>,
}
/// Deterministically guarded output. This is domain support, not acceptance or
/// delivery authority. Only the guard constructs this immutable type.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct GuardedDecision {
    document: Document,
}
impl GuardedDecision {
    pub fn disposition(&self) -> DecisionDisposition {
        self.document.disposition
    }
    /// Exact remaining requests after the guard has checked evidence and review.
    pub fn requests(&self) -> &[Request] {
        &self.document.requests
    }
    /// Independently check a worker/model proposal against the recomputed guard,
    /// including exact citations, scope, policy and disposition. No new effects.
    pub fn verify_proposal(&self, bytes: &[u8]) -> Result<(), Error> {
        let proposed: Document = decode(bytes)?;
        if proposed != self.document {
            return Err(Error::Contract(Violation::Evidence));
        }
        Ok(())
    }
}

pub(crate) use crate::assessment::{MultiScope as DecisionScope, ScopedEvent as DecisionEvent};

pub fn decide(
    package: &Package,
    batch: &Batch,
    observation: &Observation,
    policy: &DecisionPolicy,
    sources: &[RetainedDecisionEvidence],
) -> Result<GuardedDecision, Error> {
    let input = MatchAssessmentInput::prepare(package, batch, observation)?;
    decide_match(package, &input, policy, sources)
}

/// Reuse an admitted native occurrence without rerunning matching or assessment.
pub fn decide_match(
    package: &Package,
    input: &MatchAssessmentInput,
    policy: &DecisionPolicy,
    sources: &[RetainedDecisionEvidence],
) -> Result<GuardedDecision, Error> {
    input.check_package(package)?;
    apply(
        package,
        policy,
        input.input_pin().to_owned(),
        input.scope(),
        sources,
    )
}

#[cfg(feature = "sql")]
pub fn decide_sql(
    package: &Package,
    input: &SqlAssessmentInput,
    policy: &DecisionPolicy,
    sources: &[RetainedDecisionEvidence],
) -> Result<GuardedDecision, Error> {
    input.check_package(package)?;
    apply(
        package,
        policy,
        digest(&encode(input)?),
        input.decision_scope()?,
        sources,
    )
}
pub fn decide_stream(
    package: &Package,
    input: &StreamAssessmentInput,
    policy: &DecisionPolicy,
    sources: &[RetainedDecisionEvidence],
) -> Result<GuardedDecision, Error> {
    input.check_package(package)?;
    apply(
        package,
        policy,
        digest(&encode(input)?),
        input.decision_scope(),
        sources,
    )
}

#[cfg(feature = "sql")]
pub fn decide_sql_correlation(
    package: &Package,
    input: &crate::SqlCorrelationAssessmentInput,
    policy: &DecisionPolicy,
    sources: &[RetainedDecisionEvidence],
) -> Result<GuardedDecision, Error> {
    input.check_package(package)?;
    apply(
        package,
        policy,
        digest(&encode(input)?),
        input.decision_scope()?,
        sources,
    )
}

fn apply(
    package: &Package,
    policy: &DecisionPolicy,
    input_sha256: String,
    scope: DecisionScope<'_>,
    sources: &[RetainedDecisionEvidence],
) -> Result<GuardedDecision, Error> {
    apply_guard(
        package.pin(),
        &package.checks,
        policy,
        input_sha256,
        scope,
        sources,
    )
}

pub(crate) fn apply_guard(
    package_pin: &str,
    package_checks: &[crate::Check],
    policy: &DecisionPolicy,
    input_sha256: String,
    scope: DecisionScope<'_>,
    sources: &[RetainedDecisionEvidence],
) -> Result<GuardedDecision, Error> {
    policy.bind_pin(package_pin, scope.rule_id)?;
    if sources.len() > crate::limits::EVIDENCE_SOURCES {
        return Err(Error::Contract(Violation::Limit));
    }
    let checks: Vec<_> = package_checks
        .iter()
        .filter(|c| c.rule_id == scope.rule_id)
        .collect();
    let mut total = 0usize;
    let mut names = BTreeSet::new();
    for source in sources {
        total = total
            .checked_add(source.encoded_len)
            .ok_or(Error::Contract(Violation::Limit))?;
        if total > MAX_BYTES {
            return Err(Error::Contract(Violation::Limit));
        }
        if !names.insert(&source.snapshot.source)
            || !checks.iter().any(|c| c.source == source.snapshot.source)
        {
            return Err(Error::Contract(Violation::Source));
        }
    }
    let mut source_references: Vec<_> = sources
        .iter()
        .map(|source| SourceReference {
            source: source.snapshot.source.clone(),
            accepted_snapshot_sha256: source.accepted_pin.clone(),
            snapshot_sha256: source.canonical_pin.clone(),
        })
        .collect();
    source_references.sort_by(|a, b| a.source.cmp(&b.source));
    let mut document = Document {
        format: "detectr.guarded-decision/1".into(),
        package_sha256: package_pin.into(),
        policy_sha256: policy.pin().into(),
        input_sha256,
        rule_id: scope.rule_id.into(),
        tenant: scope.tenant.into(),
        evaluated_at: scope.evaluated_at,
        profile: policy.profile(),
        disposition: DecisionDisposition::Inconclusive,
        reason: Reason::ReviewRequired,
        event_ids: scope.events.iter().map(|e| e.id.into()).collect(),
        sources: source_references,
        requests: Vec::new(),
        obligations: Vec::new(),
    };
    // Review failure is a stop condition, not permission to spend lookup/proof
    // budgets. Retain source selection even when no facts are interpreted.
    if !policy.review_allows_profile(scope.evaluated_at) {
        return finish(document);
    }
    if policy.profile() == Profile::EscalateOnly {
        document.disposition = DecisionDisposition::Escalate;
        document.reason = Reason::EscalationOnly;
        return finish(document);
    }
    let mut required = Vec::new();
    for event in &scope.events {
        let (requests, _) = requests_for_checks(package_checks, event_scope(&scope, event), &[])?;
        extend_required(&mut required, requests)?;
    }
    // Only one explicit dependency level is admitted: process proof -> binary hash.
    // Resolve roots first, then derive children from those immutable resolutions.
    let mut resolved = Vec::new();
    let mut resolved_bytes = 0usize;
    resolve_available(&required, sources, &mut resolved, &mut resolved_bytes)?;
    let mut per_event = Vec::new();
    let mut missing_subject = false;
    for event in &scope.events {
        let (requests, missing) =
            requests_for_checks(package_checks, event_scope(&scope, event), &resolved)?;
        missing_subject |= !missing.is_empty();
        extend_required(&mut required, requests.clone())?;
        per_event.push(requests);
    }
    resolve_available(&required, sources, &mut resolved, &mut resolved_bytes)?;
    let mut requests: Vec<_> = required
        .iter()
        .filter(|q| !resolved.iter().any(|r| r.request == **q))
        .cloned()
        .collect();
    validate_evidence(&required, &resolved)?;
    let mut obligations = Vec::new();
    let mut proof_bytes = 0usize;
    for (event, event_requests) in scope.events.iter().zip(&per_event) {
        for check in &checks {
            let q = event_requests.iter().find(|q| q.role == check.role);
            let result = q.and_then(|q| resolved.iter().find(|r| r.request == *q));
            let expected = expected(check.role, event_requests);
            let activity_mismatch = q.is_some_and(|q| {
                q.role == Role::ActivityAuthorization
                    && q.subject != Subject::Activity(event.id.into())
            });
            let status = if activity_mismatch {
                ObligationState::Contradicted
            } else if let (Some(expected), Some(r)) = (
                &expected,
                result.filter(|r| r.status == enrichr::Status::Available),
            ) {
                if r.records.iter().all(|r| r.value == *expected) {
                    ObligationState::Satisfied
                } else {
                    ObligationState::Contradicted
                }
            } else {
                ObligationState::Unknown
            };
            let mut citations = Vec::new();
            if let Some(result) = result {
                let source = sources
                    .iter()
                    .find(|s| s.snapshot.source == result.request.source)
                    .ok_or(Error::Contract(Violation::Source))?;
                let request_sha256 = digest(&encode(&result.request)?);
                for record in &result.records {
                    let citation = Citation {
                        accepted_snapshot_sha256: source.accepted_pin.clone(),
                        snapshot_sha256: result.snapshot_sha256.clone(),
                        request_sha256: request_sha256.clone(),
                        record_id: record.id.clone(),
                        record_sha256: digest(&encode(record)?),
                        fact: record.value.clone(),
                    };
                    proof_bytes = proof_bytes
                        .checked_add(encode(&citation)?.len())
                        .ok_or(Error::Contract(Violation::Limit))?;
                    if proof_bytes > MAX_BYTES {
                        return Err(Error::Contract(Violation::Limit));
                    }
                    citations.push(citation);
                }
            }
            obligations.push(Obligation {
                event_id: event.id.into(),
                event_at: event.at,
                role: check.role,
                source: check.source.clone(),
                subject: q.map(|q| q.subject.clone()),
                expected,
                status,
                source_status: result.map(|r| r.status),
                request_sha256: q
                    .map(|q| encode(q).map(|bytes| digest(&bytes)))
                    .transpose()?,
                citations,
            });
        }
    }
    let (disposition, reason) = if obligations
        .iter()
        .any(|o| o.status == ObligationState::Contradicted)
    {
        (DecisionDisposition::Escalate, Reason::PolicyRequiresReview)
    } else if missing_subject {
        (DecisionDisposition::Inconclusive, Reason::MissingSubject)
    } else if !requests.is_empty() {
        (DecisionDisposition::NeedsEvidence, Reason::MissingSources)
    } else if obligations.is_empty()
        || obligations
            .iter()
            .any(|o| o.status == ObligationState::Unknown)
    {
        (
            DecisionDisposition::Inconclusive,
            Reason::EvidenceUnavailable,
        )
    } else {
        (DecisionDisposition::Dismiss, Reason::ApprovedDiagnostic)
    };
    if disposition != DecisionDisposition::NeedsEvidence {
        requests.clear();
    }
    document.disposition = disposition;
    document.reason = reason;
    document.requests = requests;
    document.obligations = obligations;
    finish(document)
}
fn event_scope<'a>(
    scope: &'a DecisionScope<'a>,
    event: &'a DecisionEvent<'a>,
) -> AssessmentScope<'a> {
    AssessmentScope {
        rule_id: scope.rule_id,
        tenant: scope.tenant,
        fields: event.fields,
        event_at: event.at,
        evaluated_at: scope.evaluated_at,
    }
}
fn extend_required(required: &mut Vec<Request>, requests: Vec<Request>) -> Result<(), Error> {
    for request in requests {
        if !required.contains(&request) {
            required.push(request);
        }
        if required.len() > crate::limits::MULTI_EVIDENCE {
            return Err(Error::Contract(Violation::Limit));
        }
    }
    Ok(())
}
fn resolve_available(
    required: &[Request],
    sources: &[RetainedDecisionEvidence],
    resolved: &mut Vec<Resolution>,
    resolved_bytes: &mut usize,
) -> Result<(), Error> {
    for request in required {
        if resolved.iter().any(|r| r.request == *request) {
            continue;
        }
        let Some(source) = sources.iter().find(|s| s.snapshot.source == request.source) else {
            continue;
        };
        let result = resolve(request, &source.snapshot)?;
        *resolved_bytes = resolved_bytes
            .checked_add(encode(&result)?.len())
            .filter(|n| *n <= MAX_BYTES)
            .ok_or(Error::Contract(Violation::Limit))?;
        resolved.push(result);
    }
    Ok(())
}
fn finish(document: Document) -> Result<GuardedDecision, Error> {
    let decision = GuardedDecision { document };
    decode::<serde::de::IgnoredAny>(&encode(&decision)?)?;
    Ok(decision)
}

fn expected(role: Role, requests: &[Request]) -> Option<Fact> {
    match role {
        Role::ProcessProvenance => requests.iter().find_map(|q| match (&q.role, &q.subject) {
            (Role::HashReputation, Subject::Hash(hash)) => {
                Some(Fact::Provenance(format!("sha256:{hash}")))
            }
            _ => None,
        }),
        Role::AssetCriticality => Some(Fact::Criticality(3)),
        Role::HashReputation => Some(Fact::Classification("approved_diagnostic_binary".into())),
        Role::ActivityAuthorization => Some(Fact::Authorization(true)),
        _ => None,
    }
}
