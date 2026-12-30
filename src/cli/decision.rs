use super::CliError;
use detectr::contracts::codec::{decode, read, write_stdout};
use detectr::{
    Batch, DecisionPolicy, Error, MatchAssessmentInput, Package, RetainedDecisionEvidence,
    Violation, decide_match, evaluate, limits,
};
use std::path::Path;

pub(super) fn run(args: &[String]) -> Result<(), CliError> {
    let [_, package, batch, rule, event, policy, pin, rest @ ..] = args else {
        return Err(Error::Contract(Violation::Arguments).into());
    };
    let (snapshots, remainder) = rest.as_chunks::<2>();
    if !remainder.is_empty() || snapshots.len() > limits::EVIDENCE_SOURCES {
        return Err(Error::Contract(Violation::Arguments).into());
    }
    let package = Package::admit(&read(Path::new(package))?)?;
    let policy = DecisionPolicy::admit(&package, &read(Path::new(policy))?, pin)?;
    let batch: Batch = decode(&read(Path::new(batch))?)?;
    let receipt = evaluate(&package, &batch)?;
    let matched = receipt
        .matches
        .iter()
        .find(|hit| hit.rule_id == *rule && hit.event_id == *event)
        .ok_or(Error::Contract(Violation::Event))?;
    let input = MatchAssessmentInput::prepare(&package, &batch, matched)?;
    let mut sources = Vec::with_capacity(snapshots.len());
    let mut remaining = limits::ARTIFACT_BYTES;
    for [path, accepted] in snapshots {
        let bytes = read(Path::new(path))?;
        remaining = remaining
            .checked_sub(bytes.len())
            .ok_or(Error::Contract(Violation::Limit))?;
        sources.push(RetainedDecisionEvidence::admit(&bytes, accepted)?);
    }
    write_stdout(&decide_match(&package, &input, &policy, &sources)?)?;
    Ok(())
}
