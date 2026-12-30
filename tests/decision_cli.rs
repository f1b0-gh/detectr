mod support;

use enrichr::{decode, digest, encode};
use serde_json::Value;
use std::{fs, process::Command};

fn command(event: &str, pin: &str) -> Command {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_detectr"));
    cli.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "--json-errors",
        "decide",
        "examples/decision-package.json",
        "examples/decision-batch.json",
        "lsass",
        event,
        "examples/decision-policy.json",
        pin,
    ]);
    cli
}

#[test]
fn cli_selects_the_exact_match_and_checks_each_independent_pin()
-> Result<(), Box<dyn std::error::Error>> {
    let pin = digest(include_bytes!("../examples/decision-policy.json"));
    let mut cli = command("e1", &pin);
    let result = cli.output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let pending: Value = decode(&result.stdout)?;
    assert_eq!(pending["disposition"], "needs_evidence");
    assert_eq!(pending["requests"].as_array().map(Vec::len), Some(4));

    let inputs: Vec<Value> = decode(include_bytes!("../examples/decision-snapshots.json"))?;
    let dir = support::OwnedDir::new()?;
    for (index, snapshot) in inputs.iter().enumerate() {
        let path = dir.join(format!("snapshot-{index}"));
        let bytes = encode(snapshot)?;
        fs::write(&path, &bytes)?;
        cli.arg(path).arg(digest(&bytes));
    }
    let result = cli.output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let supported: Value = decode(&result.stdout)?;
    assert_eq!(supported["disposition"], "dismiss");
    assert_eq!(supported["obligations"].as_array().map(Vec::len), Some(4));
    assert_eq!(pending["input_sha256"], supported["input_sha256"]);

    fs::write(dir.join("snapshot-0"), encode(&inputs[1])?)?;
    for negative in [
        cli.output()?,
        command("other", &pin).output()?,
        command("e1", &"0".repeat(64)).output()?,
        command("e1", &pin).arg("orphan").output()?,
        command("e1", &pin).args(["x"; 18]).output()?,
    ] {
        assert!(!negative.status.success());
        assert!(negative.stdout.is_empty());
        assert_eq!(
            decode::<Value>(&negative.stderr)?["format"],
            "detectr.diagnostic/1"
        );
    }
    Ok(())
}
