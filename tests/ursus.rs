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
        r#"echo '{"events":[{"occurrence_id":"a","ts_ns":1,"payload":{"detectr.timestamp_ns":2}}]}'"#,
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

#[test]
#[ignore = "requires RSIGMA_URSUS_NATIVE with start_at support"]
fn real_snapshot_applies_both_bounds_before_the_row_limit() -> Result {
    let runner = PathBuf::from(std::env::var("RSIGMA_URSUS_NATIVE")?);
    let package = Package::admit(PACKAGE)?;
    let mut source: Value = decode(SOURCE)?;
    source["limits"] = json!({"max_events":1,"max_matches":1});
    let mut start = 90_000_000_000_u64;
    for (second, expected) in [(90, "event-1"), (95, "event-2"), (101, "event-3")] {
        let end = second * 1_000_000_000_u64;
        source["start_at"] = json!(start);
        source["evaluated_at"] = json!(end);
        let bytes = encode(&source)?;
        let page = match_snapshot(&package, &bytes, &digest(&bytes), Path::new(FILE), &runner)?;
        assert_eq!(page.receipt.processed, 1);
        assert_eq!(page.batch.events[0].id, expected);
        start = end + 1;
    }
    Ok(())
}

#[test]
fn large_shard_and_fractional_cutoff_preserve_exact_times_and_bounds() -> Result {
    let dir = support::OwnedDir::new()?;
    let runner = dir.join("runner");
    let file = dir.join("events.parquet");
    let package = Package::admit(PACKAGE)?;
    let blob = vec![1u8; detectr::limits::ARTIFACT_BYTES + 1];
    fs::write(&file, &blob)?;
    let mut source: Value = decode(SOURCE)?;
    source["start_at"] = json!(100_000_000_001_u64);
    source["evaluated_at"] = json!(100_000_000_002_u64);
    source["parquet_sha256"] = json!(digest(&blob));
    let script = r#"#!/bin/sh
set -eu
request=$(cat)
echo "$request" | grep -q '"as_of":100000000002'
echo "$request" | grep -q '"start_at":100000000001'
echo '{"events":[{"occurrence_id":"z","ts_ns":100000000001,"payload":{"CommandLine":"whoami"}},{"occurrence_id":"a","ts_ns":100000000002,"payload":{}}]}'
"#;
    fs::write(&runner, script)?;
    fs::set_permissions(&runner, fs::Permissions::from_mode(0o700))?;
    let bytes = encode(&source)?;
    let run = || match_snapshot(&package, &bytes, &digest(&bytes), &file, &runner);
    let result = run()?;
    assert_eq!(result.batch.events[0].at, 100_000_000_001);
    assert_eq!(result.batch.events[1].at, result.batch.evaluated_at);
    assert_eq!(result.receipt.matches[0].event_id, "z");
    assert_eq!(result.receipt.batch_sha256, digest(&encode(&result.batch)?));
    let mut reversed = source.clone();
    reversed["start_at"] = json!(100_000_000_003_u64);
    let bad = encode(&reversed)?;
    assert!(matches!(
        match_snapshot(&package, &bad, &digest(&bad), &file, &runner),
        Err(detectr::Error::Contract(detectr::Violation::Source))
    ));
    fs::write(
        &runner,
        script.replace("100000000001,\"payload", "100000000000,\"payload"),
    )?;
    assert!(matches!(
        run(),
        Err(detectr::Error::Contract(detectr::Violation::Event))
    ));
    fs::write(
        &runner,
        script.replace("100000000002,\"payload", "100000000003,\"payload"),
    )?;
    assert!(matches!(
        run(),
        Err(detectr::Error::Time(detectr::contracts::TimeError::Future))
    ));
    fs::File::create(&file)?.set_len(detectr::ursus::MAX_PARQUET_BYTES + 1)?;
    assert!(matches!(
        run(),
        Err(detectr::Error::Contract(detectr::Violation::Limit))
    ));
    Ok(())
}
