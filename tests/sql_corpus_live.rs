//! Tiny partitioned Normalizr → Parquet → REST Iceberg → RSigma qualification.
use antalya_rs::{Config, Credentials, Endpoint};
use detectr::{CorpusSelection, Package, ProjectionPlan, prepare_sql_selected};
use enrichr::{decode, encode};
use rsigma_antalya_runner::{
    catalog::{CatalogTarget, Catalogs},
    execution::{Runner, RunnerLimits},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, process::Command, time::Duration};

#[path = "support/sql_execution.rs"]
mod sql_execution;
use sql_execution::{Error, Result, execute};

#[test]
#[ignore = "run scripts/qualify-corpus.py inside the owned Iceberg fixture"]
fn mixed_profiles_and_versions_are_selected_before_correlation() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(qualify())
}
fn package(target: &str) -> Result<Package> {
    Ok(Package::admit(&encode(
        &json!({"format":"detectr.package/2","id":"corpus","revision":"1","mode":"sql","checks":[],
 "rules":format!("title: tool\nid: tool\nlogsource: {{product: windows, category: process_creation}}\ndetection: {{sel: {{process.executable: '{target}'}}, condition: sel}}\n---\ntitle: repeated\ngenerate: true\nid: repeated\ncorrelation:\n  type: event_count\n  rules: [tool]\n  group-by: [process.executable]\n  timespan: 1s\n  window: sliding\n  condition: {{gte: 2}}\n")}),
    )?)?)
}
async fn qualify() -> Result {
    let meta: Value = decode(&std::fs::read(std::env::var("DETECTR_CORPUS_METADATA")?)?)?;
    let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
    if !container.starts_with("antalya-rs-") {
        return Err(Error::Fixture);
    }
    let out = Command::new("docker")
        .args([
            "exec",
            &container,
            "clickhouse-client",
            "--query",
            "DESCRIBE TABLE rsigma_ice.`logs.detectr_corpus` FORMAT JSON",
        ])
        .output()?;
    if !out.status.success() {
        return Err(Error::Fixture);
    }
    let description: Value = decode(&out.stdout)?;
    let mut columns = BTreeMap::new();
    for row in description["data"].as_array().ok_or(Error::Fixture)? {
        columns.insert(
            row["name"].as_str().ok_or(Error::Fixture)?,
            row["type"].as_str().ok_or(Error::Fixture)?,
        );
    }
    let endpoint = Endpoint::parse_insecure_http(&std::env::var("ANTALYA_TEST_URL")?)?;
    let mut runner = Runner::with_catalogs(
        Config::new(
            endpoint.clone(),
            Credentials::bearer(&std::env::var("ANTALYA_TEST_TOKEN")?)?,
        )
        .timeout(Duration::from_secs(30)),
        RunnerLimits {
            max_rows: 256,
            ..RunnerLimits::default()
        },
        Catalogs::new(vec![CatalogTarget::new(
            "rsigma_ice",
            "logs.detectr_corpus",
            meta["catalog_url"].as_str().ok_or(Error::Fixture)?,
            "rsigma-fixture-token",
        )?])?,
    )?;
    let plan = ProjectionPlan::admit(include_bytes!("fixtures/normalizr-v3/projection.json"))?;
    let current: CorpusSelection = serde_json::from_value(meta["current_selection"].clone())?;
    let old: CorpusSelection = serde_json::from_value(meta["old_selection"].clone())?;
    let base = 1_716_811_200_000_000_000i64;
    let source = |snapshot: &str| {
        json!({"version":1,"source":{"dataset":"mixed.events","tenant":"dmz","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
  "database":"rsigma_ice","table":"logs.detectr_corpus","columns":columns,"version":{"kind":"iceberg","table_uuid":meta["table_uuid"],"snapshot_id":meta[snapshot]}}]},
  "window":{"unit":"nanoseconds","from":base,"to":base+1_000_000_000,"history":1_000_000_000,"scan_from":base-1_000_000_000,"as_of":base+999_999_999}})
    };
    let p = package("tool.exe")?;
    let mut reports = Vec::new();
    for (snapshot, selection, ids, correlations) in [
        ("initial", &current, vec!["s1"], 0),
        ("late", &current, vec!["late", "s1"], 1),
        ("initial", &current, vec!["s1"], 0),
        ("initial", &old, vec!["old-only", "s1"], 1),
        ("late", &old, vec!["old-only", "s1"], 1),
        ("conflicting", &old, vec!["old-only", "s1"], 1),
    ] {
        let tasks = prepare_sql_selected(&p, &source(snapshot), &plan, selection)?;
        assert_eq!(tasks.len(), 2);
        for task in tasks {
            let correlation = task.query().rule_id() == "repeated";
            let receipt = execute(&mut runner, task, &endpoint, correlation).await?;
            let matches = receipt["matches"].as_array().ok_or(Error::Fixture)?;
            if correlation {
                assert_eq!(matches.len(), correlations);
            } else {
                let mut actual = matches
                    .iter()
                    .map(|m| m["event_id"].as_str().ok_or(Error::Fixture))
                    .collect::<Result<Vec<_>>>()?;
                actual.sort();
                assert_eq!(actual, ids);
            }
            reports.push(json!({"snapshot":snapshot,"selection":selection,"receipt":receipt}));
        }
    }
    let task = prepare_sql_selected(&package("absent.exe")?, &source("late"), &plan, &current)?
        .into_iter()
        .find(|t| t.query().rule_id() == "tool")
        .ok_or(Error::Fixture)?;
    let zero = execute(&mut runner, task, &endpoint, false).await?;
    assert_eq!(zero["result_rows"], 0);
    reports.push(json!({"snapshot":"late","selection":current,"receipt":zero}));
    for (ns, id) in [(base + 100_000_789, "s1"), (base + 100_000_790, "late")] {
        let mut narrow = source("late");
        narrow["window"] = json!({"unit":"nanoseconds","from":ns,"to":ns+1,"as_of":ns,
            "history":1_000_000_000,"scan_from":ns-1_000_000_000});
        let task = prepare_sql_selected(&p, &narrow, &plan, &current)?
            .into_iter()
            .find(|t| t.query().rule_id() == "tool")
            .ok_or(Error::Fixture)?;
        let receipt = execute(&mut runner, task, &endpoint, false).await?;
        assert_eq!(receipt["result_rows"], 1);
        assert_eq!(receipt["matches"][0]["event_id"], id);
        assert_eq!(receipt["matches"][0]["event_time_nanos"], ns);
        reports.push(json!({"snapshot":"late","selection":current,"receipt":receipt}));
    }
    // Both a detection and a correlation must refuse selected conflicting identity,
    // even though the injected competing payload does not match the Sigma predicate.
    let mut refusals = Vec::new();
    for (snapshot, target) in [
        ("conflicting", "tool.exe"),
        ("conflicting", "absent.exe"),
        ("representation_conflict", "tool.exe"),
    ] {
        for task in prepare_sql_selected(&package(target)?, &source(snapshot), &plan, &current)? {
            let correlation = task.query().rule_id() == "repeated";
            let failure = execute(&mut runner, task, &endpoint, correlation).await;
            let (query_id, diagnostic) = match failure {
                Err(Error::Response { query_id, cause }) => (query_id, format!("{cause:?}")),
                Err(other) => return Err(other),
                Ok(_) => return Err(Error::Fixture),
            };
            // An exception inside an Arrow response may surface only as a decode
            // failure. The exact query's terminal server record is the oracle.
            let flush = Command::new("docker")
                .args([
                    "exec",
                    &container,
                    "clickhouse-client",
                    "--query",
                    "SYSTEM FLUSH LOGS",
                ])
                .output()?;
            if !flush.status.success() {
                return Err(Error::Fixture);
            }
            let logged = Command::new("docker").args(["exec", &container, "clickhouse-client", &format!("--param_id={query_id}"), "--query",
                "SELECT exception_code, exception FROM system.query_log WHERE query_id={id:String} AND type IN ('ExceptionBeforeStart','ExceptionWhileProcessing') FORMAT JSON"]).output()?;
            if !logged.status.success() {
                return Err(Error::Fixture);
            }
            let record: Value = decode(&logged.stdout)?;
            let rows = record["data"].as_array().ok_or(Error::Fixture)?;
            assert_eq!(rows.len(), 1);
            assert!(
                rows[0]["exception"]
                    .as_str()
                    .is_some_and(|s| s.contains("conflicting or empty event identity")),
                "{record}"
            );
            refusals.push(json!({"snapshot": snapshot, "target": target, "correlation": correlation, "query_id": query_id, "client_diagnostic": diagnostic, "server": rows[0]}));
        }
    }
    assert_eq!(refusals.len(), 6);
    std::fs::write(
        std::env::var("DETECTR_CORPUS_REPORT")?,
        encode(
            &json!({"receipts":reports,"expected_identity_refusals":refusals.len(),"refusals":refusals}),
        )?,
    )?;
    Ok(())
}
