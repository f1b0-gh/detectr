mod support;
use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn checkpoint_file_is_exact_restorable_and_never_overwritten()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = support::OwnedDir::new()?;
    let path = dir.join("checkpoint.json");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_detectr"))
            .args([
                "stream",
                "examples/stream-package.json",
                "examples/stream-task.json",
                "--checkpoint-out",
            ])
            .arg(&path)
            .output()
    };
    let output = run()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = enrichr::decode(&output.stdout)?;
    let bytes = fs::read(&path)?;
    assert_eq!(
        result["receipt"]["checkpoint_sha256"],
        enrichr::digest(&bytes)
    );
    let digest = enrichr::digest(&bytes);
    detectr::StreamCheckpoint::restore(&bytes, &digest)?;
    assert!(result.get("checkpoint").is_none());
    assert_eq!(result["checkpoint_artifact"]["sha256"], digest);
    let mut task: Value = enrichr::decode(include_bytes!("../examples/stream-task.json"))?;
    task["from_offset"] = result["receipt"]["to_offset"].clone();
    task["predecessor_sha256"] = serde_json::json!(digest);
    task["batch"]["events"] = serde_json::json!([]);
    let next_watermark = result["receipt"]["watermark"].as_u64().ok_or("watermark")? + 1;
    task["watermark"] = serde_json::json!(next_watermark);
    task["batch"]["evaluated_at"] = serde_json::json!(next_watermark);
    let task_path = dir.join("successor.json");
    fs::write(&task_path, enrichr::encode(&task)?)?;
    let resumed = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .args(["stream", "examples/stream-package.json"])
        .arg(task_path)
        .arg(&path)
        .arg(&digest)
        .arg("--checkpoint-out")
        .arg(dir.join("successor-checkpoint.json"))
        .output()?;
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let successor: Value = enrichr::decode(&resumed.stdout)?;
    assert_eq!(successor["receipt"]["predecessor_sha256"], digest);
    assert_eq!(successor["receipt"]["processed"], 0);
    assert!(!run()?.status.success());
    assert_eq!(fs::read(path)?, bytes);
    Ok(())
}

#[test]
fn checkpoint_output_failure_emits_no_success_receipt() -> Result<(), Box<dyn std::error::Error>> {
    let dir = support::OwnedDir::new()?;
    let output = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .args([
            "--json-errors",
            "stream",
            "examples/stream-package.json",
            "examples/stream-task.json",
            "--checkpoint-out",
        ])
        .arg(dir.join("missing/checkpoint.json"))
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = enrichr::decode(&output.stderr)?;
    assert_eq!(error["format"], "detectr.diagnostic/1");
    Ok(())
}

#[cfg(unix)]
#[test]
fn failed_checkpoint_write_leaves_an_unaccepted_proposal() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = support::OwnedDir::new()?;
    let path = dir.join("incomplete.json");
    // Ignore SIGXFSZ so the worker receives EFBIG and follows its typed error path.
    let output = Command::new("bash")
        .args([
            "-c",
            "trap '' XFSZ; ulimit -f 0; exec \"$@\"",
            "checkpoint-test",
        ])
        .arg(env!("CARGO_BIN_EXE_detectr"))
        .args([
            "--json-errors",
            "stream",
            "examples/stream-package.json",
            "examples/stream-task.json",
            "--checkpoint-out",
        ])
        .arg(&path)
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&path)?, b"");
    let diagnostic: Value = enrichr::decode(&output.stderr)?;
    assert_eq!(diagnostic["code"], "artifact.io");
    Ok(())
}
