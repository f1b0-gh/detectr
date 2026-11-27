mod support;
use detectr::storage::{AdmittedBatch, RawPublication, TableContract};
use enrichr::{MAX_BYTES, digest, encode};
use serde_json::{Value, json};
use std::{fs, process::Command};
use support::OwnedDir as Scratch;
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Storage(#[from] detectr::storage::StorageError),
    #[error(transparent)]
    Artifact(#[from] enrichr::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
#[test]
fn stdout_at_exact_limit_remains_a_readable_artifact() -> Result<(), Error> {
    let run = Scratch::new()?;
    let contract =
        TableContract::compile(include_bytes!("../examples/storage/raw-profile.json"), None)?;
    let contract_bytes = encode(&contract)?;
    let table = TableContract::admit(&contract_bytes)?;
    let mut input = json!({"format":"pipeline.raw-input/1","capture":{"tenant":"t","producer":"p","capture_id":"c","input_sha256":"0".repeat(64)},"rows":(0..8).map(|i|json!({"ordinal":i,"received_at_ns":0,"encoding":"text","body":"x".repeat(261000),"reason":"unsupported"})).collect::<Vec<_>>()});
    let plan_len = |input: &Value| -> Result<usize, Error> {
        let bytes = encode(input)?;
        Ok(encode(&table.plan(AdmittedBatch::Raw(RawPublication::admit(
            &bytes,
            &digest(&bytes),
        )?))?)?
        .len())
    };
    let remaining = MAX_BYTES - plan_len(&input)?;
    for i in 0..8 {
        input["rows"][i]["body"] =
            json!("x".repeat(261000 + remaining / 8 + usize::from(i < remaining % 8)));
    }
    assert_eq!(plan_len(&input)?, MAX_BYTES);
    let bytes = encode(&input)?;
    fs::write(run.0.join("input.json"), &bytes)?;
    fs::write(run.0.join("destination.json"), contract_bytes)?;
    let batch = json!({"format":"pipeline.publication-input/1","source":{"kind":"raw","input":{"path":"input.json","sha256":digest(&bytes)}}});
    fs::write(run.0.join("batch.json"), encode(&batch)?)?;
    let output = Command::new(env!("CARGO_BIN_EXE_publication-plan"))
        .arg(run.0.join("batch.json"))
        .arg(run.0.join("destination.json"))
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.len() <= MAX_BYTES, "{}", output.stdout.len());
    let _: Value = enrichr::decode(&output.stdout)?;
    Ok(())
}
