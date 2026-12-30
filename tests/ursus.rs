#![cfg(all(feature = "ursus", target_os = "linux"))]

mod support;
use detectr::{Package, ursus::match_snapshot};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const PACKAGE: &[u8] = include_bytes!("../examples/sigma-package.json");
const SOURCE: &[u8] = include_bytes!("../examples/ursus-source.json");
const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/ursus.parquet");
type Result = std::result::Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_failed_or_malformed_scan_cannot_be_a_zero_match_receipt() -> Result {
    let package = Package::admit(PACKAGE)?;
    let dir = support::OwnedDir::new()?;
    let runner = dir.join("runner");
    let file = dir.join("events.parquet");
    fs::copy(FILE, &file)?;
    let run = || match_snapshot(&package, SOURCE, &digest(SOURCE), &file, &runner);
    let script = |body: &str| -> std::io::Result<()> {
        fs::write(
            &runner,
            format!("#!/bin/sh\nset -eu\ntest \"$1\" = --scan-snapshot\ncat >/dev/null\n{body}\n"),
        )?;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o700))
    };
    for body in [
        r#"echo '{"events":[]}'; exit 3"#,
        r#"echo '{"events":[],"extra":1}'"#,
        r#"echo '{"events":[{"occurrence_id":"a","ts_ns":1,"payload":{}}]}'"#,
        r#"echo '{"events":[{"occurrence_id":"a","ts_ns":101000000000,"payload":{}}]}'"#,
        r#"echo '{"events":[{"occurrence_id":"a","ts_ns":0,"payload":{}},{"occurrence_id":"a","ts_ns":0,"payload":{}}]}'"#,
        "head -c 65537 /dev/zero >&2",
    ] {
        script(body)?;
        assert!(run().is_err(), "{body}");
    }
    script(r#"echo '{"events":[]}'"#)?;
    assert_eq!(run()?.receipt.processed, 0);
    assert!(match_snapshot(&package, SOURCE, &"0".repeat(64), &file, &runner).is_err());
    let mut bad_source: Value = decode(SOURCE)?;
    bad_source["package_sha256"] = json!("f".repeat(64));
    let bytes = encode(&bad_source)?;
    assert!(match_snapshot(&package, &bytes, &digest(&bytes), &file, &runner).is_err());
    script(r#"printf altered > "$(dirname "$0")/events.parquet"; echo '{"events":[]}'"#)?;
    assert!(run().is_err());
    assert!(run().is_err());
    Ok(())
}

#[test]
#[ignore = "requires an absolute RSIGMA_URSUS_NATIVE executable"]
fn real_snapshot_preserves_cutoff_order_and_zero_matches() -> Result {
    let runner = PathBuf::from(std::env::var("RSIGMA_URSUS_NATIVE")?);
    let result = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "match-ursus",
            "examples/sigma-package.json",
            "examples/ursus-source.json",
            &digest(SOURCE),
            FILE,
        ])
        .arg(&runner)
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let doc: Value = decode(&result.stdout)?;
    assert_eq!(doc["source_sha256"], digest(SOURCE));
    assert_eq!(doc["receipt"]["processed"], 2);
    assert_eq!(doc["receipt"]["matches"].as_array().map(Vec::len), Some(1));
    assert_eq!(doc["receipt"]["matches"][0]["event_id"], "event-1");
    assert_eq!(doc["batch"]["events"][1]["id"], "event-2");
    let mut source: Value = decode(SOURCE)?;
    let mut package_doc: Value = decode(PACKAGE)?;
    package_doc["rules"] = json!(
        "title: Other\nid: whoami\nlogsource: {product: windows, category: process_creation}\ndetection: {sel: {CommandLine: absent}, condition: sel}\n"
    );
    let package = Package::admit(&encode(&package_doc)?)?;
    source["package_sha256"] = json!(package.pin());
    let bytes = encode(&source)?;
    let result = match_snapshot(&package, &bytes, &digest(&bytes), Path::new(FILE), &runner)?;
    assert_eq!(result.receipt.processed, 2);
    assert!(result.receipt.matches.is_empty());
    source["limits"] = json!({"max_events":1,"max_matches":1});
    let bytes = encode(&source)?;
    assert!(match_snapshot(&package, &bytes, &digest(&bytes), Path::new(FILE), &runner).is_err());
    Ok(())
}
