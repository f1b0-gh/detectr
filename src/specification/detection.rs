//! Complete native detection observations, separate from the retained guard ABI.
use crate::contracts::codec::{decode, digest, encode};
use crate::{
    Batch, DecisionPolicy, Error, GuardedDecision, Package, Receipt, RetainedDecisionEvidence,
    Violation, decide, evaluate,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const INPUT_LIMIT: usize = 64 * 1024;
const OUTPUT_LIMIT: usize = 128 * 1024;

/// Qualification fixtures use canonical JSON document bytes. The independently
/// supplied digest must match those bytes; this adapter never invents acceptance.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedDocument {
    document: Value,
    accepted_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardFixture {
    policy: AcceptedDocument,
    snapshots: Vec<AcceptedDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposalCheck {
    guard_index: usize,
    decision_index: usize,
    document: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    implementation_sha256: String,
    package: Value,
    batch: Batch,
    guards: Vec<GuardFixture>,
    #[serde(default)]
    proposal_checks: Vec<ProposalCheck>,
}

/// A comparison with the recomputed guard, never acceptance or delivery authority.
#[derive(Debug, Serialize)]
pub struct SpecProposalObservation {
    pub guard_index: usize,
    pub decision_index: usize,
    pub proposal_sha256: String,
    pub conforms: bool,
}

/// Every decision is the complete production guard output, including all source
/// references, obligations and citations. No-match cases have empty decisions.
#[derive(Debug, Serialize)]
pub struct SpecGuardObservation {
    pub policy_sha256: String,
    pub rule_id: String,
    pub decisions: Vec<GuardedDecision>,
}

/// A bounded observation, not deployment acceptance or delivery authority.
#[derive(Debug, Serialize)]
pub struct DetectionSpecObservation {
    pub format: String,
    pub implementation_sha256: String,
    pub input_sha256: String,
    pub receipt: Receipt,
    pub guards: Vec<SpecGuardObservation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub proposal_checks: Vec<SpecProposalObservation>,
}

/// Run actual package admission, Sigma matching and selected guarded decisions.
/// Empty or multiple matches are valid. Each policy's snapshots are admitted
/// even when its rule does not match, so an empty result cannot bypass pin checks.
pub fn observe_detection_specification(bytes: &[u8]) -> Result<DetectionSpecObservation, Error> {
    if bytes.len() > INPUT_LIMIT {
        return Err(Error::Contract(Violation::Limit));
    }
    let input: Input = decode(bytes)?;
    if input.format != "detectr.detection-spec-case/1"
        || !crate::contracts::is_sha256(&input.implementation_sha256)
    {
        return Err(Error::Contract(Violation::Arguments));
    }
    if input.batch.events.len() > 16 || input.guards.len() > 8 || input.proposal_checks.len() > 16 {
        return Err(Error::Contract(Violation::Limit));
    }
    let package = Package::admit(&encode(&input.package)?)?;
    let mut admitted = Vec::new();
    let mut rules = BTreeSet::new();
    for guard in &input.guards {
        if guard.snapshots.len() > 8 {
            return Err(Error::Contract(Violation::Limit));
        }
        let policy = DecisionPolicy::admit(
            &package,
            &encode(&guard.policy.document)?,
            &guard.policy.accepted_sha256,
        )?;
        let rule = guard.policy.document["rule_id"]
            .as_str()
            .ok_or(Error::Contract(Violation::Package))?;
        if !rules.insert(rule) {
            return Err(Error::Contract(Violation::Package));
        }
        let mut names = BTreeSet::new();
        let sources = guard
            .snapshots
            .iter()
            .map(|snapshot| {
                let retained = RetainedDecisionEvidence::admit(
                    &encode(&snapshot.document)?,
                    &snapshot.accepted_sha256,
                )?;
                let name = snapshot.document["source"]
                    .as_str()
                    .ok_or(Error::Contract(Violation::Source))?;
                if !names.insert(name)
                    || !package
                        .checks
                        .iter()
                        .any(|c| c.rule_id == rule && c.source == name)
                {
                    return Err(Error::Contract(Violation::Source));
                }
                Ok(retained)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        admitted.push((rule, policy, sources));
    }
    let receipt = evaluate(&package, &input.batch)?;
    let mut guards = Vec::new();
    let mut retained_bytes = encode(&receipt)?.len();
    for (rule, policy, sources) in admitted {
        let mut decisions = Vec::new();
        for observation in receipt.matches.iter().filter(|m| m.rule_id == rule) {
            let decision = decide(&package, &input.batch, observation, &policy, &sources)?;
            retained_bytes = retained_bytes
                .checked_add(encode(&decision)?.len())
                .ok_or(Error::Contract(Violation::Limit))?;
            if retained_bytes > OUTPUT_LIMIT {
                return Err(Error::Contract(Violation::Limit));
            }
            decisions.push(decision);
        }
        guards.push(SpecGuardObservation {
            policy_sha256: policy.pin().into(),
            rule_id: rule.into(),
            decisions,
        });
    }
    let mut proposal_checks = Vec::new();
    for proposal in &input.proposal_checks {
        let decision = guards
            .get(proposal.guard_index)
            .and_then(|guard| guard.decisions.get(proposal.decision_index))
            .ok_or(Error::Contract(Violation::Source))?;
        let bytes = encode(&proposal.document)?;
        let conforms = match decision.verify_proposal(&bytes) {
            Ok(()) => true,
            Err(Error::Contract(Violation::Evidence)) => false,
            Err(error) => return Err(error),
        };
        proposal_checks.push(SpecProposalObservation {
            guard_index: proposal.guard_index,
            decision_index: proposal.decision_index,
            proposal_sha256: digest(&bytes),
            conforms,
        });
    }
    let observation = DetectionSpecObservation {
        format: "detectr.detection-spec-observation/1".into(),
        implementation_sha256: input.implementation_sha256,
        input_sha256: digest(bytes),
        receipt,
        guards,
        proposal_checks,
    };
    if encode(&observation)?.len() > OUTPUT_LIMIT {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(observation)
}
