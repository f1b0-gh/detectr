//! Controlled diagnostic fixture. Locally calculated fixture pins do not
//! authenticate a real review, source authority or deployment approval.
use detectr::{
    Batch, DecisionPolicy, Error, Package, RetainedDecisionEvidence, Violation, decide, evaluate,
};
use enrichr::{Snapshot, decode, digest, encode, write_stdout};

fn main() -> Result<(), Error> {
    let package = Package::admit(include_bytes!("decision-package.json"))?;
    let batch: Batch = decode(include_bytes!("decision-batch.json"))?;
    let policy_bytes = include_bytes!("decision-policy.json");
    let policy = DecisionPolicy::admit(&package, policy_bytes, &digest(policy_bytes))?;
    let snapshots: Vec<Snapshot> = decode(include_bytes!("decision-snapshots.json"))?;
    let mut sources = Vec::new();
    for snapshot in snapshots {
        let bytes = encode(&snapshot)?;
        sources.push(RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))?);
    }
    let matched = evaluate(&package, &batch)?;
    let observation = matched
        .matches
        .first()
        .ok_or(Error::Contract(Violation::Event))?;
    let decision = decide(&package, &batch, observation, &policy, &sources)?;
    decision.verify_proposal(&encode(&decision)?)?;
    write_stdout(&decision)?;
    Ok(())
}
