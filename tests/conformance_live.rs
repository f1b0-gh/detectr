//! Run only inside the owned Antalya + REST Iceberg qualification fixture.
#[path = "support/conformance.rs"]
mod conformance;
#[path = "support/sql_execution.rs"]
mod sql_execution;
use antalya_rs::{Config, Credentials, Endpoint};
use conformance::RuleProfile;
use detectr::{CorpusSelection, ProjectionPlan, prepare_sql_selected};
use enrichr::{decode, encode};
use rsigma_antalya_runner::{
    catalog::{CatalogTarget, Catalogs},
    execution::{Runner, RunnerLimits},
};
use serde_json::{Value, json};
use sql_execution::{Error, execute};
use std::{process::Command, time::Duration};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
fn query(container: &str, sql: &str) -> Result<Value> {
    let output = Command::new("docker")
        .args(["exec", container, "clickhouse-client", "--query", sql])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "fixture query failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    if output.stdout.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(decode(&output.stdout)?)
    }
}
#[test]
#[ignore = "run scripts/qualify-conformance.py inside the owned Iceberg fixture"]
fn streaming_hot_and_iceberg_follow_explicit_business_expectations() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(qualify())
}
async fn qualify() -> Result {
    let coverage = conformance::verify_coverage()?;
    let streaming = conformance::verify_streaming()?;
    let corpus = conformance::corpus()?;
    let meta: Value = decode(&std::fs::read(std::env::var(
        "DETECTR_CONFORMANCE_METADATA",
    )?)?)?;
    let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
    if !container.starts_with("antalya-rs-")
        || !container
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err(Error::Fixture.into());
    }
    let endpoint = Endpoint::parse_insecure_http(&std::env::var("ANTALYA_TEST_URL")?)?;
    let selection: CorpusSelection = serde_json::from_value(meta["selection"].clone())?;
    let plan = ProjectionPlan::admit(include_bytes!("fixtures/normalizr-v3/projection.json"))?;
    let mut targets = Vec::new();
    for case in corpus["cases"].as_array().ok_or("cases")? {
        let id = case["id"].as_str().ok_or("id")?;
        targets.push(CatalogTarget::new(
            "rsigma_ice",
            &format!("logs.conformance_{id}"),
            meta["tables"][id]["catalog_url"]
                .as_str()
                .ok_or("catalog")?,
            "rsigma-fixture-token",
        )?);
    }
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
        Catalogs::new(targets)?,
    )?;
    let mut reports = Vec::new();
    let mut refusals = Vec::new();
    for case in corpus["cases"].as_array().ok_or("cases")? {
        let id = case["id"].as_str().ok_or("id")?;
        let metadata = &meta["tables"][id];
        let snapshots = if case["late"].is_array() {
            vec!["initial", "late", "initial"]
        } else {
            vec!["initial"]
        };
        for snapshot in snapshots {
            for backend in ["hot", "iceberg"] {
                let (database, table, version) = if backend == "hot" {
                    let name = format!("{id}_{snapshot}");
                    let rows = query(
                        &container,
                        &format!(
                            "SELECT toString(uuid) AS uuid FROM system.tables WHERE database='detectr_conformance' AND name='{name}' FORMAT JSON"
                        ),
                    )?;
                    (
                        "detectr_conformance",
                        name,
                        json!({"kind":"sealed_hot","table_uuid":rows["data"][0]["uuid"]}),
                    )
                } else {
                    (
                        "rsigma_ice",
                        format!("logs.conformance_{id}"),
                        json!({"kind":"iceberg","table_uuid":metadata["table_uuid"],"snapshot_id":metadata[snapshot]}),
                    )
                };
                let description = query(
                    &container,
                    &format!("DESCRIBE TABLE {database}.`{table}` FORMAT JSON"),
                )?;
                let mut columns = serde_json::Map::new();
                for col in description["data"].as_array().ok_or("columns")? {
                    columns.insert(
                        col["name"].as_str().ok_or("column")?.to_owned(),
                        col["type"].clone(),
                    );
                }
                let window_us = &corpus["window"];
                let ticks = |key: &str| {
                    window_us[key]
                        .as_i64()
                        .ok_or("window unit")
                        .map(|v| v * 1000)
                };
                let window = json!({"unit":"nanoseconds", "from":ticks("from")?, "to":ticks("to")?,
                    "scan_from":ticks("scan_from")?, "history":ticks("history")?, "as_of":ticks("to")? - 1});
                let source = json!({"version":1,"source":{"dataset":"conformance","tenant":"dmz","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{"database":database,"table":table,"version":version,"columns":columns}]},"window":window});
                for profile in [
                    RuleProfile::Detection,
                    RuleProfile::EventCount,
                    RuleProfile::DistinctExecutables,
                ] {
                    let correlated = profile != RuleProfile::Detection;
                    let expected = profile.expected_count(case);
                    if correlated && expected.is_none() {
                        continue;
                    }
                    let package = conformance::package("sql", profile)?;
                    let rule = profile.rule_id();
                    let task = prepare_sql_selected(&package, &source, &plan, &selection)?
                        .into_iter()
                        .find(|t| t.query().rule_id() == rule)
                        .ok_or("missing task")?;
                    let receipt = execute(&mut runner, task, &endpoint, correlated).await;
                    if case["sql_ids"].is_null() {
                        let query_id = match receipt {
                            Err(Error::Response { query_id, .. }) => query_id,
                            Err(e) => return Err(e.into()),
                            Ok(_) => return Err("conflict accepted".into()),
                        };
                        query(&container, "SYSTEM FLUSH LOGS")?;
                        let output=Command::new("docker").args(["exec",&container,"clickhouse-client",&format!("--param_id={query_id}"),"--query","SELECT exception_code, exception FROM system.query_log WHERE query_id={id:String} AND type IN ('ExceptionBeforeStart','ExceptionWhileProcessing') FORMAT JSON"]).output()?;
                        assert!(output.status.success());
                        let record: Value = decode(&output.stdout)?;
                        assert_eq!(record["data"].as_array().ok_or("exception rows")?.len(), 1);
                        assert_eq!(record["data"][0]["exception_code"], 395);
                        assert!(
                            record["data"][0]["exception"]
                                .as_str()
                                .is_some_and(|s| s.contains("conflicting or empty event identity"))
                        );
                        refusals.push(json!({"case":id,"backend":backend,"query_id":query_id,"server":record["data"][0]}));
                        continue;
                    }
                    let receipt = receipt?;
                    let matches = receipt["matches"].as_array().ok_or("matches")?;
                    if let Some(expected) = expected {
                        assert_eq!(matches.len() as u64, expected, "{id} {backend}");
                        if profile == RuleProfile::DistinctExecutables {
                            for hit in matches {
                                assert_eq!(hit["anchor"]["kind"], "evaluation_nanos");
                                assert_eq!(hit["anchor"]["as_of_nanos"], window["as_of"]);
                            }
                        }
                    } else {
                        let mut ids = matches
                            .iter()
                            .map(|m| m["event_id"].as_str().ok_or("match id"))
                            .collect::<std::result::Result<Vec<_>, _>>()?;
                        ids.sort();
                        assert_eq!(
                            json!(ids),
                            case[if snapshot == "late" {
                                "late_sql_ids"
                            } else {
                                "sql_ids"
                            }],
                            "{id} {backend}"
                        );
                    }
                    reports.push(json!({"case":id,"backend":backend,"snapshot":snapshot,"rule":rule,"receipt":receipt}));
                }
            }
        }
    }
    assert_eq!(reports.len(), 28);
    assert_eq!(refusals.len(), 2);
    let pins = conformance::fixture_pins();
    std::fs::write(
        std::env::var("DETECTR_CONFORMANCE_REPORT")?,
        encode(
            &json!({"streaming":streaming,"corpus_sha256":pins["corpus_sha256"],"rules_sha256":pins["rules_sha256"],"distinct_rules_sha256":pins["distinct_rules_sha256"],"coverage":coverage,"receipts":reports,"refusals":refusals}),
        )?,
    )?;
    Ok(())
}
