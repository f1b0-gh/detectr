use serde_json::Value;
use std::{path::Path, process::Command};
type Result = std::result::Result<(), Box<dyn std::error::Error>>;
fn run(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new(env!("CARGO_BIN_EXE_detectr"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
}
#[test]
fn capabilities_and_inspection_describe_real_compiled_worker() -> Result {
    let output = run(&["capabilities"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(doc["format"], "detectr.capabilities/1");
    assert_eq!(doc["features"]["ursus"], cfg!(feature = "ursus"));
    assert_eq!(doc["features"]["registry"], cfg!(feature = "registry"));
    assert_eq!(
        doc["entry_contracts"]["stream_task"][2],
        "detectr.stream-task/3"
    );
    assert_eq!(doc["features"]["sql"], cfg!(feature = "sql"));
    assert_eq!(
        doc["features"]["sql_admission"],
        cfg!(feature = "sql-admission")
    );
    assert_eq!(doc["features"]["authoring"], cfg!(feature = "authoring"));
    assert_eq!(
        doc["features"]["publication"],
        cfg!(feature = "publication")
    );
    assert_eq!(doc["limits"]["batch_events"], 256);
    for (file, kind) in [
        ("examples/sigma-package.json", "sigma"),
        ("examples/ioc-package.json", "ioc"),
    ] {
        assert!(Path::new(env!("CARGO_MANIFEST_DIR")).join(file).is_file());
        let output = run(&["inspect", file])?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let doc: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(doc["format"], "detectr.inspection/1");
        assert_eq!(doc["kind"], kind);
        assert_eq!(
            doc["package_sha256"],
            enrichr::digest(&std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR")).join(file)
            )?)
        );
        assert_eq!(doc["execution_performed"], false);
    }
    Ok(())
}
#[test]
fn json_diagnostics_are_single_structured_records_without_input_leaks() -> Result {
    let output = run(&["--json-errors", "inspect", "SECRET-PRIVATE-FILE"])?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let doc: Value = serde_json::from_slice(&output.stderr)?;
    assert_eq!(doc["format"], "detectr.diagnostic/1");
    assert_eq!(doc["code"], "artifact.io");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("SECRET"));
    assert!(doc["causes"].as_array().is_some_and(|v| !v.is_empty()));
    Ok(())
}

#[test]
fn invalid_payloads_remain_typed_and_diagnostics_never_echo_parser_text() -> Result {
    use detectr::{Error, Violation};
    use std::error::Error as _;
    let error = detectr::inspection::inspect_package(br#"{"secret":"SECRET-INPUT",}"#)
        .err()
        .ok_or("accepted invalid JSON")?;
    assert!(error.source().is_some());
    let doc = serde_json::to_string(&error.diagnostic())?;
    assert!(!doc.contains("SECRET"));
    assert_eq!(
        Error::Contract(Violation::Checks).diagnostic().code,
        "contract.checks"
    );
    for (feature, command, enabled) in [
        ("sql", "plan-sql", cfg!(feature = "sql")),
        ("ursus", "match-ursus", cfg!(feature = "ursus")),
        ("authoring", "check", cfg!(feature = "authoring")),
    ] {
        if enabled {
            continue;
        }
        let output = run(&["--json-errors", command])?;
        let doc: Value = serde_json::from_slice(&output.stderr)?;
        assert_eq!(doc["code"], "command.feature_disabled");
        assert_eq!(doc["field"], feature);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_utf8_arguments_use_safe_json_diagnostics() -> Result {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let output = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .args(["--json-errors", "inspect"])
        .arg(OsStr::from_bytes(b"SECRET-SENTINEL-\xff"))
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("SECRET"));
    let doc: Value = serde_json::from_slice(&output.stderr)?;
    assert_eq!(doc["code"], "command.arguments");
    Ok(())
}

#[cfg(feature = "sql")]
#[test]
fn inspection_distinguishes_admission_from_sql_operator_preparation() -> Result {
    let mut document: Value =
        serde_json::from_slice(include_bytes!("../examples/sql-correlation-package.json"))?;
    document["rules"] = serde_json::json!(
        document["rules"]
            .as_str()
            .ok_or("rules")?
            .replace("condition: {gte: 2}", "condition: not selected")
    );
    let bytes = enrichr::encode(&document)?;
    let inspected = detectr::inspection::inspect_package(&bytes)?;
    let package = detectr::Package::admit(&bytes)?;
    let source: Value =
        serde_json::from_slice(include_bytes!("../examples/sql-correlation-source.json"))?;
    assert!(detectr::plan_sql(&package, &source).is_err());
    assert_eq!(inspected["source_preparation_required"], true);
    assert!(
        detectr::inspection::capabilities()["operator_support"]
            .as_str()
            .is_some_and(|s| s.contains("SQL source preparation"))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn help_write_failures_use_json_diagnostics() -> Result {
    use std::{
        os::{fd::OwnedFd, unix::net::UnixStream},
        process::Stdio,
    };
    let (reader, writer) = UnixStream::pair()?;
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_detectr"))
        .args(["--json-errors", "--help"])
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let doc: Value = serde_json::from_slice(&output.stderr)?;
    assert_eq!(doc["code"], "artifact.io");
    Ok(())
}

#[test]
fn lifecycle_uses_the_same_detections_and_correlations_as_admission()
-> std::result::Result<(), detectr::Error> {
    use detectr::{Package, RuleStatus};
    let rules = "title: Base\nid: base\nstatus: experimental\nlogsource: {product: demo}\ndetection: {sel: {cmd: cat}, condition: sel}\n---\ntitle: Count\nid: count\ncorrelation: {type: event_count, rules: [base], timespan: 1m, condition: {gte: 2}}";
    let mut document = serde_json::json!({"format":"detectr.package/2","id":"chain","revision":"1","mode":"streaming","checks":[],"rules":rules});
    let bytes = enrichr::encode(&document)?;
    let package = Package::admit(&bytes)?;
    let mismatch = package.require_rule_status(RuleStatus::Experimental);
    assert!(matches!(mismatch,Err(cause) if cause.rule=="count" && cause.actual.is_none()));
    let inspected = detectr::inspection::inspect_package(&bytes)?;
    assert_eq!(inspected["rules"][0]["status"], "experimental");
    assert!(inspected["correlations"][0]["status"].is_null());
    document["rules"] = rules
        .replace("id: count\n", "id: count\nstatus: experimental\n")
        .into();
    let package = Package::admit(&enrichr::encode(&document)?)?;
    assert_eq!(package.rules().correlations.len(), 1);
    assert!(
        package
            .require_rule_status(RuleStatus::Experimental)
            .is_ok()
    );
    assert!(
        matches!(package.require_rule_status(RuleStatus::Stable), Err(cause)
        if cause.rule == "base" && cause.actual == Some(RuleStatus::Experimental))
    );
    Ok(())
}
