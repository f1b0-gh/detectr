//! Tiny partitioned Normalizr → Parquet → REST Iceberg → RSigma qualification.
use antalya_rs::{AuthorizationContext, Config, Credentials, Endpoint};
use detectr::{CorpusSelection, Package, ProjectionPlan, prepare_sql_selected};
use enrichr::{decode, encode};
use rsigma_antalya_runner::{
    catalog::{CatalogTarget, Catalogs},
    execution::{RunState, Runner, RunnerLimits},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, process::Command, time::Duration};

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("detection failed")]
    Detectr(#[from] detectr::Error),
    #[error("SDK failed")]
    Sdk(#[from] antalya_rs::Error),
    #[error("runner failed")]
    Runner(#[from] rsigma_antalya_runner::execution::RunError),
    #[error("catalog failed")]
    Catalog(#[from] rsigma_antalya_runner::catalog::CatalogError),
    #[error("encoding failed")]
    Contract(#[from] enrichr::Error),
    #[error("JSON failed")]
    Json(#[from] serde_json::Error),
    #[error("I/O failed")]
    Io(#[from] std::io::Error),
    #[error("environment missing")]
    Env(#[from] std::env::VarError),
    #[error("fixture invariant failed")]
    Fixture,
}
type Result<T = ()> = std::result::Result<T, Error>;

#[test]
#[ignore = "run scripts/qualify-storage.py inside the owned Iceberg fixture"]
fn partitioned_publications_replay_and_observe_late_arrivals() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(qualify())
}
async fn qualify() -> Result {
    let meta: Value = decode(&std::fs::read(std::env::var("DETECTR_STORAGE_METADATA")?)?)?;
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
            "DESCRIBE TABLE rsigma_ice.`logs.detectr_storage` FORMAT JSON",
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
            "logs.detectr_storage",
            meta["catalog_url"].as_str().ok_or(Error::Fixture)?,
            "rsigma-fixture-token",
        )?])?,
    )?;
    let base = 1_716_811_200_000_000_000i64;
    let mut reports = Vec::new();
    // All nine profiles are published. Only the read selects the process corpus.
    let projection =
        ProjectionPlan::admit(include_bytes!("fixtures/normalizr-v3/projection.json"))?;
    let selection: CorpusSelection = serde_json::from_value(meta["selection"].clone())?;
    for (snapshot, expected) in [("initial", 1usize), ("current", 2), ("initial", 1)] {
        let source = json!({"version":1,"source":{"dataset":"normalizr.sysmon1/1","tenant":"dmz","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
            "database":"rsigma_ice","table":"logs.detectr_storage","columns":columns,
            "version":{"kind":"iceberg","table_uuid":meta["table_uuid"],"snapshot_id":meta[snapshot]}}]},
            "window":{"unit":"nanoseconds","from":base,"to":base+1_000_000_000,"history":0,"scan_from":base,"as_of":base+999_999_999}});
        for absent in [false, true] {
            let target = if absent { "absent.exe" } else { "tool.exe" };
            let p = Package::admit(&encode(
                &json!({"format":"detectr.package/2","id":"storage","revision":"1","mode":"sql","checks":[],
                "rules":format!("title: tool\nid: tool\nlogsource: {{product: windows, category: process_creation}}\ndetection: {{sel: {{process.executable: '{target}'}}, condition: sel}}\n")}),
            )?)?;
            let task = prepare_sql_selected(&p, &source, &projection, &selection)?
                .pop()
                .ok_or(Error::Fixture)?;
            let (approved, binding) = task.authorize(
                endpoint.clone(),
                AuthorizationContext {
                    receipt_id: "storage-fixture".into(),
                    expected_principal: "fixture".into(),
                },
                "storage-read",
            )?;
            let id = runner.admit(approved)?;
            let recovery = runner.prepare(id).await?;
            runner.ready_transport(id).await?;
            runner.start(id)?;
            while runner.poll_response(id).await? == RunState::Running {}
            assert!(runner.take_verified(id).is_err());
            assert_eq!(runner.confirm_completion(id).await?, RunState::Succeeded);
            let result = runner.take_verified(id)?;
            let receipt = binding.decode(&result, &recovery)?;
            assert_eq!(receipt.matches.len(), if absent { 0 } else { expected });
            let mut ids = receipt
                .matches
                .iter()
                .map(|m| m.event_id.clone())
                .collect::<Vec<_>>();
            ids.sort();
            if !absent {
                assert_eq!(json!(ids), meta[format!("{snapshot}_ids")]);
            }
            reports.push(serde_json::to_value(receipt)?);
        }
    }
    std::fs::write(std::env::var("DETECTR_STORAGE_REPORT")?, encode(&reports)?)?;
    Ok(())
}
