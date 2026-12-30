//! Tiny partitioned Normalizr → Parquet → REST Iceberg → RSigma qualification.
use antalya_rs::{AuthorizationContext, Config, Credentials, Endpoint};
use detectr::{
    CorpusSelection, Package, ProjectionPlan, SqlRoleSelection, SqlTask, prepare_sql_roles,
};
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
    #[error("response failed for query {query_id}")]
    Response {
        query_id: String,
        #[source]
        cause: Box<rsigma_antalya_runner::execution::RunError>,
    },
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
#[ignore = "run scripts/qualify-roles.py inside the owned Iceberg fixture"]
fn process_then_connection_across_profiles() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(qualify())
}
fn package(target: &str, condition: &str) -> Result<Package> {
    Ok(Package::admit(&encode(
        &json!({"format":"detectr.package/2","id":"process-network","revision":"1","mode":"sql","checks":[],"rules":format!("title: process\nid: proc\nlogsource: {{product: windows, category: process_creation}}\ndetection: {{sel: {{process.executable: '{target}'}}, condition: '{condition}'}}\n---\ntitle: network\nid: net\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{destination.port: 443}}, condition: sel}}\n---\ntitle: connection after creation\nid: chain\ncorrelation:\n  type: temporal_ordered\n  rules: [proc, net]\n  group-by: [process.entity_id]\n  timespan: 1s\n") }),
    )?)?)
}
async fn execute(
    runner: &mut Runner,
    task: SqlTask,
    endpoint: &Endpoint,
    correlation: bool,
) -> Result<Value> {
    let (approved, binding) = task.authorize(
        endpoint.clone(),
        AuthorizationContext {
            receipt_id: "mixed-corpus".into(),
            expected_principal: "fixture".into(),
        },
        "corpus-read",
    )?;
    let id = runner.admit(approved)?;
    let recovery = runner.prepare(id).await?;
    runner.ready_transport(id).await?;
    runner.start(id)?;
    while runner
        .poll_response(id)
        .await
        .map_err(|cause| Error::Response {
            query_id: recovery.query_id().to_owned(),
            cause: Box::new(cause),
        })?
        == RunState::Running
    {}
    assert!(runner.take_verified(id).is_err());
    assert_eq!(runner.confirm_completion(id).await?, RunState::Succeeded);
    let result = runner.take_verified(id)?;
    Ok(if correlation {
        serde_json::to_value(binding.decode_correlations(&result, &recovery)?)?
    } else {
        serde_json::to_value(binding.decode(&result, &recovery)?)?
    })
}
async fn qualify() -> Result {
    let meta: Value = decode(&std::fs::read(std::env::var("DETECTR_ROLES_METADATA")?)?)?;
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
            "DESCRIBE TABLE rsigma_ice.`logs.detectr_roles` FORMAT JSON",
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
            "logs.detectr_roles",
            meta["catalog_url"].as_str().ok_or(Error::Fixture)?,
            "rsigma-fixture-token",
        )?])?,
    )?;
    let plan = ProjectionPlan::admit(include_bytes!("fixtures/normalizr-v3/projection.json"))?;
    let current: CorpusSelection = serde_json::from_value(meta["current_selection"].clone())?;
    let mut network = current.clone();
    network.profile = "sysmon/3".into();
    let roles = vec![
        SqlRoleSelection {
            role: "process".into(),
            rule_ids: vec!["proc".into()],
            selection: current,
        },
        SqlRoleSelection {
            role: "network".into(),
            rule_ids: vec!["net".into()],
            selection: network,
        },
    ];
    let base = 1_716_811_200_000_000_000i64;
    let source = |snapshot: &str| {
        json!({"version":1,"source":{"dataset":"mixed.events","tenant":"dmz","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
      "database":"rsigma_ice","table":"logs.detectr_roles","columns":columns,"version":{"kind":"iceberg","table_uuid":meta["table_uuid"],"snapshot_id":meta[snapshot]}}]},
      "window":{"unit":"nanoseconds","from":base,"to":base+1_000_000_000,"history":1_000_000_000,"scan_from":base-1_000_000_000,"as_of":base+999_999_999}})
    };
    let mut reports = Vec::new();
    for (snapshot, target, condition, cutoff, groups) in [
        ("initial", "tool.exe", "sel", 1_000_000, vec!["good"]),
        ("late", "tool.exe", "sel", 1_000_000, vec!["good", "late"]),
        ("initial", "tool.exe", "sel", 1_000_000, vec!["good"]),
        ("late", "absent.exe", "1 of them", 1_000_000, vec![]),
        (
            "late",
            "tool.exe",
            "1 of them",
            1_000_000,
            vec!["good", "late"],
        ),
        (
            "late",
            "tool.exe",
            "all of sel*",
            1_000_000,
            vec!["good", "late"],
        ),
        ("initial", "tool.exe", "sel", 2_000_000, vec![]),
    ] {
        let mut manifest = source(snapshot);
        if cutoff == 2_000_000 {
            manifest["window"] = json!({"unit":"nanoseconds","from":base+1_000_000_000,"to":base+cutoff*1000,"history":1_000_000_000,"scan_from":base,"as_of":base+cutoff*1000-1});
        }
        let task = prepare_sql_roles(&package(target, condition)?, &manifest, &plan, &roles)?
            .into_iter()
            .find(|q| q.query().rule_id() == "chain")
            .ok_or(Error::Fixture)?;
        let saved = task
            .query()
            .source_manifest()
            .ok_or(Error::Fixture)?
            .clone();
        let receipt = execute(&mut runner, task, &endpoint, true).await?;
        let mut actual: Vec<_> = receipt["matches"]
            .as_array()
            .ok_or(Error::Fixture)?
            .iter()
            .map(|m| {
                m["groups"]["process.entity_id"]
                    .as_str()
                    .ok_or(Error::Fixture)
            })
            .collect::<Result<Vec<_>>>()?;
        actual.sort();
        assert_eq!(actual, groups);
        assert_eq!(receipt["source_sha256"], enrichr::digest(&encode(&saved)?));
        reports.push(json!({"snapshot":snapshot,"target":target,"condition":condition,"cutoff":cutoff,"source":saved,"receipt":receipt}));
    }
    let mut refusals = Vec::new();
    for target in ["tool.exe", "absent.exe"] {
        let task = prepare_sql_roles(
            &package(target, "sel")?,
            &source("conflicting"),
            &plan,
            &roles,
        )?
        .into_iter()
        .find(|q| q.query().rule_id() == "chain")
        .ok_or(Error::Fixture)?;
        let failure = execute(&mut runner, task, &endpoint, true).await;
        let (query_id, diagnostic) = match failure {
            Err(Error::Response { query_id, cause }) => (query_id, format!("{cause:?}")),
            Err(e) => return Err(e),
            Ok(_) => return Err(Error::Fixture),
        };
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
        refusals.push(json!({"snapshot": "conflicting", "target": target, "correlation": true, "query_id": query_id, "client_diagnostic": diagnostic, "server": rows[0]}));
    }
    std::fs::write(
        std::env::var("DETECTR_ROLES_REPORT")?,
        encode(&json!({"receipts":reports,"refusals":refusals}))?,
    )?;
    Ok(())
}
