//! Bounded, explicit scenarios over the actual checkpoint and local IOC APIs.
use crate::contracts::codec::{decode, digest, encode};
use crate::{
    Batch, Error, IocPackage, IocReceipt, IocSnapshot, Package, PreparedIocs, StreamCheckpoint,
    StreamResult, StreamTask, Violation, run_stream,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

const INPUT_LIMIT: usize = 64 * 1024;
const OUTPUT_LIMIT: usize = 128 * 1024;

fn read_input<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.len() > INPUT_LIMIT {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(decode(bytes)?)
}
fn header(format: &str, implementation: &str, expected: &str, steps: usize) -> Result<(), Error> {
    if format != expected || !crate::contracts::is_sha256(implementation) {
        return Err(Error::Contract(Violation::Arguments));
    }
    if steps == 0 || steps > 16 {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(())
}
fn event_budget(batch: &Batch, total: &mut usize) -> Result<(), Error> {
    *total = total
        .checked_add(batch.events.len())
        .ok_or(Error::Contract(Violation::Limit))?;
    if batch.events.len() > 16 || *total > 64 {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(())
}
fn retain_output(value: &impl Serialize, total: &mut usize) -> Result<(), Error> {
    *total = total
        .checked_add(encode(value)?.len())
        .ok_or(Error::Contract(Violation::Limit))?;
    if *total > OUTPUT_LIMIT {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamStep {
    checkpoint_from: Option<usize>,
    task: StreamTask,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamInput {
    format: String,
    implementation_sha256: String,
    package: Value,
    steps: Vec<StreamStep>,
}

/// Every checkpoint and receipt is retained unchanged, including empty matches.
#[derive(Serialize)]
pub struct StreamSpecObservation {
    pub format: String,
    pub implementation_sha256: String,
    pub input_sha256: String,
    pub steps: Vec<StreamResult>,
}

/// Restore earlier step output against the pin explicitly supplied in the next
/// task. A repeated step can select the same predecessor; no implicit advancement
/// or acceptance of the most recent output takes place here.
pub fn observe_stream_specification(bytes: &[u8]) -> Result<StreamSpecObservation, Error> {
    let input: StreamInput = read_input(bytes)?;
    header(
        &input.format,
        &input.implementation_sha256,
        "detectr.stream-spec-case/1",
        input.steps.len(),
    )?;
    let package = Package::admit(&encode(&input.package)?)?;
    let mut steps: Vec<StreamResult> = Vec::new();
    let (mut events, mut output_bytes) = (0, 0);
    for step in &input.steps {
        event_budget(&step.task.batch, &mut events)?;
        let predecessor = step
            .checkpoint_from
            .map(|index| {
                let previous = steps.get(index).ok_or(Error::Contract(Violation::Source))?;
                let accepted = step
                    .task
                    .predecessor_sha256
                    .as_deref()
                    .ok_or(Error::Contract(Violation::Source))?;
                StreamCheckpoint::restore(&encode(&previous.checkpoint)?, accepted)
            })
            .transpose()?;
        let result = run_stream(&package, &step.task, predecessor.as_ref())?;
        retain_output(&result, &mut output_bytes)?;
        steps.push(result);
    }
    let observation = StreamSpecObservation {
        format: "detectr.stream-spec-observation/1".into(),
        implementation_sha256: input.implementation_sha256,
        input_sha256: digest(bytes),
        steps,
    };
    retain_output(&observation, &mut 0)?;
    Ok(observation)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotDocument {
    document: Value,
    accepted_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IocStep {
    snapshot: usize,
    batch: Batch,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IocInput {
    format: String,
    implementation_sha256: String,
    package: Value,
    snapshots: Vec<SnapshotDocument>,
    steps: Vec<IocStep>,
}

#[derive(Debug, Serialize)]
pub struct IocSpecStep {
    pub accepted_snapshot_sha256: String,
    pub receipt: IocReceipt,
}
#[derive(Debug, Serialize)]
pub struct IocSpecObservation {
    pub format: String,
    pub implementation_sha256: String,
    pub input_sha256: String,
    pub steps: Vec<IocSpecStep>,
}

/// Prepare each supplied, pinned index once and explicitly select it per step.
/// Every call rechecks freshness at that batch's cutoff. No provider acquisition,
/// refresh scheduling or remote effect is performed by a qualification scenario.
pub fn observe_ioc_specification(bytes: &[u8]) -> Result<IocSpecObservation, Error> {
    let input: IocInput = read_input(bytes)?;
    header(
        &input.format,
        &input.implementation_sha256,
        "detectr.ioc-spec-case/1",
        input.steps.len(),
    )?;
    if input.snapshots.is_empty() || input.snapshots.len() > 8 {
        return Err(Error::Contract(Violation::Limit));
    }
    let package = IocPackage::admit(&encode(&input.package)?)?;
    let snapshots = input
        .snapshots
        .iter()
        .map(|snapshot| {
            let bytes = encode(&snapshot.document)?;
            if digest(&bytes) != snapshot.accepted_sha256 {
                return Err(Error::Contract(Violation::Source));
            }
            Ok(decode::<IocSnapshot>(&bytes)?)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let prepared = snapshots
        .iter()
        .map(|snapshot| PreparedIocs::new(&package, snapshot))
        .collect::<Result<Vec<_>, _>>()?;
    let (mut events, mut output_bytes) = (0, 0);
    let mut steps = Vec::new();
    for step in &input.steps {
        event_budget(&step.batch, &mut events)?;
        let index = prepared
            .get(step.snapshot)
            .ok_or(Error::Contract(Violation::Source))?;
        let selected = input
            .snapshots
            .get(step.snapshot)
            .ok_or(Error::Contract(Violation::Source))?;
        let result = IocSpecStep {
            accepted_snapshot_sha256: selected.accepted_sha256.clone(),
            receipt: index.evaluate(&step.batch)?,
        };
        retain_output(&result, &mut output_bytes)?;
        steps.push(result);
    }
    let observation = IocSpecObservation {
        format: "detectr.ioc-spec-observation/1".into(),
        implementation_sha256: input.implementation_sha256,
        input_sha256: digest(bytes),
        steps,
    };
    retain_output(&observation, &mut 0)?;
    Ok(observation)
}
