use detectr::Error;
use enrichr::{decode, read};
use serde_json::Value;
use std::{
    path::Path,
    process::{Command, Output},
};

fn run(args: &[&str]) -> Result<Output, Error> {
    Ok(Command::new(env!("CARGO_BIN_EXE_detectr"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .map_err(enrichr::Error::from)?)
}
const PACKAGE: &str = "examples/guidance/lsass/package.json";
const GUIDE: &str = "examples/guidance/lsass/guide.json";
const REFERENCE: &str = "examples/guidance/lsass/rationale.md";

#[test]
fn cli_reads_index_skill_and_one_pinned_reference() -> Result<(), Error> {
    let output = run(&["guide-index", PACKAGE, "lsass", GUIDE])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let index: Value = decode(&output.stdout)?;
    assert_eq!(index["id"], "lsass");
    assert_eq!(index["execution_admitted"], false);
    assert!(index.get("skill_markdown").is_none());
    let output = run(&["guide", PACKAGE, "lsass", GUIDE])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let full: Value = decode(&output.stdout)?;
    assert_eq!(full["index"], index);
    let skill =
        read(&Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/guidance/lsass/SKILL.md"))?;
    assert_eq!(
        full["skill_markdown"].as_str().map(str::as_bytes),
        Some(skill.as_slice())
    );
    let output = run(&[
        "guide-reference",
        PACKAGE,
        "lsass",
        GUIDE,
        "rationale",
        REFERENCE,
    ])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let selected: Value = decode(&output.stdout)?;
    assert_eq!(selected["guide_sha256"], index["guide_sha256"]);
    assert_eq!(selected["reference_id"], "rationale");
    assert!(
        selected["text"]
            .as_str()
            .is_some_and(|s| s.starts_with("# Why these checks"))
    );
    Ok(())
}

#[test]
fn cli_refuses_wrong_scope_missing_or_substituted_artifacts_without_partial_output()
-> Result<(), Error> {
    for args in [
        vec!["guide-index", PACKAGE, "other", GUIDE],
        vec![
            "guide-index",
            "examples/process-pivot-package.json",
            "lsass",
            GUIDE,
        ],
        vec!["guide", PACKAGE, "lsass", "examples/sigma-package.json"],
        vec![
            "guide",
            PACKAGE,
            "lsass",
            "examples/guidance/lsass/absent.json",
        ],
        vec![
            "guide-reference",
            PACKAGE,
            "lsass",
            GUIDE,
            "missing",
            REFERENCE,
        ],
        vec![
            "guide-reference",
            PACKAGE,
            "lsass",
            GUIDE,
            "rationale",
            "examples/guidance/lsass/qualification.md",
        ],
        vec!["guide-index", PACKAGE],
    ] {
        let output = run(&args)?;
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    Ok(())
}
