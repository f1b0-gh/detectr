//! Controlled finite continuations. Fixture pins do not authenticate real sources.
use detectr::{
    Batch, DecisionPolicy, Error, Package, RetainedDecisionEvidence, Violation, decide, evaluate,
};
use enrichr::{Snapshot, decode, digest, encode, write_stdout};
use serde_json::json;

fn main() -> Result<(), Error> {
    let package = Package::admit(include_bytes!("process-pivot-package.json"))?;
    let batch: Batch = decode(include_bytes!("process-pivot-batch.json"))?;
    let bytes = include_bytes!("process-pivot-policy.json");
    let policy = DecisionPolicy::admit(&package, bytes, &digest(bytes))?;
    let snapshots: Vec<Snapshot> = decode(include_bytes!("decision-snapshots.json"))?;
    let matched = evaluate(&package, &batch)?;
    let observation = matched
        .matches
        .first()
        .ok_or(Error::Contract(Violation::Event))?;
    let initial = decide(&package, &batch, observation, &policy, &[])?;
    let mut sources = Vec::new();
    for snapshot in snapshots.iter().filter(|s| s.source != "binary") {
        let bytes = encode(snapshot)?;
        sources.push(RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))?);
    }
    let after_process_proof = decide(&package, &batch, observation, &policy, &sources)?;
    let binary = snapshots
        .iter()
        .find(|s| s.source == "binary")
        .ok_or(Error::Contract(Violation::Source))?;
    let bytes = encode(binary)?;
    sources.push(RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))?);
    let final_decision = decide(&package, &batch, observation, &policy, &sources)?;
    write_stdout(
        &json!({"initial": initial, "after_process_proof": after_process_proof, "final": final_decision}),
    )?;
    Ok(())
}
