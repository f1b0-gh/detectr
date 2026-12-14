use serde_json::json;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn sequence(command: &str, package: &Path, frames: &[u8]) -> Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .args(["--json-errors", command])
        .arg(package)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("missing child stdin")?
        .write_all(frames)?;
    Ok(child.wait_with_output()?)
}

#[test]
fn finite_sequences_flush_exact_native_results_and_refuse_the_unresolved_suffix() -> Result<()> {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    for (mode, prefix, file) in [
        ("match", "sigma", "sigma-batch.json"),
        ("stream", "stream", "stream-task.json"),
    ] {
        let package = examples.join(format!("{prefix}-package.json"));
        let input = examples.join(file);
        let single = Command::new(env!("CARGO_BIN_EXE_detectr"))
            .arg(mode)
            .arg(&package)
            .arg(&input)
            .output()?;
        assert!(single.status.success());
        let request = format!("{}\n", json!({"input":input}));
        let command = format!("{mode}-sequence");
        let both = sequence(&command, &package, request.repeat(2).as_bytes())?;
        assert!(
            both.status.success(),
            "{}",
            String::from_utf8_lossy(&both.stderr)
        );
        assert_eq!(both.stdout, single.stdout.repeat(2));
        for malformed in [
            "{\"input\":\"x\",\"input\":\"y\"}\n".to_owned(),
            "x".repeat(16_385),
            "{}".to_owned(),
        ] {
            let failed = sequence(
                &command,
                &package,
                format!("{request}{malformed}").as_bytes(),
            )?;
            assert!(!failed.status.success());
            assert_eq!(failed.stdout, single.stdout);
            let _: serde_json::Value = serde_json::from_slice(&failed.stderr)?;
        }
    }
    Ok(())
}
