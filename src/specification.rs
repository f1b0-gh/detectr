//! A finite qualification view over actual matching and guarded decisions.
//! Fixture ownership supplies the synthetic pins; this grants no deployment authority.
use crate::contracts::codec::{decode, digest, encode};
use crate::{
    Batch, DecisionDisposition, DecisionPolicy, Error, Package, RetainedDecisionEvidence,
    Violation, decide, evaluate,
};
use enrichr::{Request, Snapshot};
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod detection;
pub use detection::{
    DetectionSpecObservation, SpecGuardObservation, SpecProposalObservation,
    observe_detection_specification,
};
mod scenario;
pub use scenario::{
    IocSpecObservation, IocSpecStep, StreamSpecObservation, observe_ioc_specification,
    observe_stream_specification,
};

/// Select an explicit observation profile. The original guard observation keeps
/// its schema and limits; richer native profiles never borrow its WASI proof.
pub fn observe_specification_case(bytes: &[u8]) -> Result<Value, Error> {
    Ok(decode(&encode_specification_case(bytes)?)?)
}

/// Encode the selected profile directly, preserving the original guard's field
/// order for CLI consumers retaining exact observation bytes.
pub fn encode_specification_case(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() > 64 * 1024 {
        return Err(Error::Contract(Violation::Limit));
    }
    #[derive(Deserialize)]
    struct Header {
        format: String,
    }
    let header: Header = decode(bytes)?;
    let observation = match header.format.as_str() {
        "detectr.spec-case/1" => encode(&observe_specification(bytes)?)?,
        "detectr.detection-spec-case/1" => encode(&observe_detection_specification(bytes)?)?,
        "detectr.stream-spec-case/1" => encode(&observe_stream_specification(bytes)?)?,
        "detectr.ioc-spec-case/1" => encode(&observe_ioc_specification(bytes)?)?,
        _ => return Err(Error::Contract(Violation::Version)),
    };
    Ok(observation)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    implementation_sha256: String,
    package: Value,
    policy: Value,
    batch: Batch,
    snapshots: Vec<Snapshot>,
}

/// This profile verifies disposition and complete remaining request scopes.
/// Native regression tests separately verify the complete citation documents.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpecObservation {
    pub format: String,
    /// Declared provenance pinned by the lo-spec source, not self-attestation.
    pub implementation_sha256: String,
    pub package_sha256: String,
    pub policy_sha256: String,
    pub disposition: DecisionDisposition,
    pub requests: Vec<Request>,
}

/// Invoke the same single-event matcher, evidence resolver and guard used natively.
/// Expectations remain outside this API and outside the WASI component.
pub fn observe_specification(bytes: &[u8]) -> Result<SpecObservation, Error> {
    if bytes.len() > 8192 {
        return Err(Error::Contract(Violation::Limit));
    }
    let input: Input = decode(bytes)?;
    if !crate::contracts::is_sha256(&input.implementation_sha256)
        || input.format != "detectr.spec-case/1"
        || input.batch.events.len() != 1
        || input.snapshots.len() > 8
    {
        return Err(Error::Contract(Violation::Arguments));
    }
    let package = Package::admit(&encode(&input.package)?)?;
    let bytes = encode(&input.policy)?;
    let policy = DecisionPolicy::admit(&package, &bytes, &digest(&bytes))?;
    let matched = evaluate(&package, &input.batch)?;
    if matched.matches.len() != 1 {
        return Err(Error::Contract(Violation::Event));
    }
    let observation = matched
        .matches
        .first()
        .ok_or(Error::Contract(Violation::Event))?;
    let sources = input
        .snapshots
        .iter()
        .map(|snapshot| {
            let bytes = encode(snapshot)?;
            RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let decision = decide(&package, &input.batch, observation, &policy, &sources)?;
    let observation = SpecObservation {
        format: "detectr.guard-spec-observation/1".into(),
        implementation_sha256: input.implementation_sha256,
        package_sha256: package.pin().into(),
        policy_sha256: policy.pin().into(),
        disposition: decision.disposition(),
        requests: decision.requests().to_vec(),
    };
    if encode(&observation)?.len() > 4096 {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(observation)
}

/// Exercise the shared guard, including evidence resolution and exact requests.
/// This qualification-only view does not admit/match Sigma rules, validate guides,
/// or return a deployable GuardedDecision. Native fixtures cover those boundaries.
pub fn observe_guard_specification(bytes: &[u8]) -> Result<SpecObservation, Error> {
    if bytes.len() > 8192 {
        return Err(Error::Contract(Violation::Limit));
    }
    let input: Input = decode(bytes)?;
    if !crate::contracts::is_sha256(&input.implementation_sha256)
        || input.format != "detectr.spec-case/1"
        || input.batch.events.len() != 1
        || input.snapshots.len() > 8
    {
        return Err(Error::Contract(Violation::Arguments));
    }
    let rule = input.policy["rule_id"]
        .as_str()
        .ok_or(Error::Contract(Violation::Package))?;
    let package = encode(&input.package)?;
    let package_pin = digest(&package);
    let checks = crate::matching::guard_fixture_checks(&package, rule)?;
    let policy_bytes = encode(&input.policy)?;
    let policy = DecisionPolicy::admit_for_guard(
        &package_pin,
        &checks,
        &policy_bytes,
        &digest(&policy_bytes),
    )?;
    let event = input
        .batch
        .events
        .first()
        .ok_or(Error::Contract(Violation::Event))?;
    let sources = input
        .snapshots
        .iter()
        .map(|s| {
            let bytes = encode(s)?;
            RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let decision = crate::decision::apply_guard(
        &package_pin,
        &checks,
        &policy,
        digest(bytes),
        crate::decision::DecisionScope {
            rule_id: rule,
            tenant: &input.batch.tenant,
            evaluated_at: input.batch.evaluated_at,
            events: vec![crate::decision::DecisionEvent {
                id: &event.id,
                at: event.at,
                fields: &event.fields,
            }],
        },
        &sources,
    )?;
    let observation = SpecObservation {
        format: "detectr.guard-spec-observation/1".into(),
        implementation_sha256: input.implementation_sha256,
        package_sha256: package_pin,
        policy_sha256: policy.pin().into(),
        disposition: decision.disposition(),
        requests: decision.requests().to_vec(),
    };
    if encode(&observation)?.len() > 4096 {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(observation)
}
