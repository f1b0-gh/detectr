//! Real Parquet/S3 + REST catalog qualification, using owned sibling fixtures.
use antalya_rs::{AuthorizationContext, Config, Credentials, Endpoint, RecoveryReceipt};
use detectr::{Package, SqlResultBinding, SqlTask, prepare_sql};
use enrichr::encode;
use rsigma_antalya_runner::{
    catalog::{CatalogTarget, Catalogs},
    execution::{RunState, Runner, RunnerLimits, VerifiedResult},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, process::Command, time::Duration};

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("Detectr failed")]
    Detectr(#[from] detectr::Error),
    #[error("SDK failed")]
    Sdk(#[from] antalya_rs::Error),
    #[error("runner failed")]
    Runner(#[from] rsigma_antalya_runner::execution::RunError),
    #[error("catalog failed")]
    Catalog(#[from] rsigma_antalya_runner::catalog::CatalogError),
    #[error("I/O failed")]
    Io(#[from] std::io::Error),
    #[error("fixture encoding failed")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("fixture environment missing")]
    Env(#[from] std::env::VarError),
    #[error("fixture JSON failed")]
    Json(#[from] serde_json::Error),
    #[error("JSON contract failed")]
    Contract(#[from] enrichr::Error),
    #[error("fixture contract failed")]
    Fixture,
}
type Result<T = ()> = std::result::Result<T, Error>;

fn admin(container: &str, sql: &str) -> Result<String> {
    let result = Command::new("docker")
        .args(["exec", container, "clickhouse-client", "--query", sql])
        .output()?;
    if !result.status.success() {
        return Err(Error::Fixture);
    }
    Ok(String::from_utf8(result.stdout)?.trim().into())
}

fn package(value: &str, correlation: bool) -> Result<Package> {
    let selector = if correlation {
        format!("E: '{value}', n: [1,3,4]")
    } else {
        format!("E: '{value}'")
    };
    let mut rules = format!(
        "title: selected\nid: selected\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{{selector}}}, condition: sel}}\n"
    );
    if correlation {
        rules.push_str("---\ntitle: repeated\nid: repeated\ncorrelation:\n  type: event_count\n  rules: [selected]\n  group-by: [E]\n  timespan: 1s\n  window: sliding\n  condition: {gte: 3}\n");
    }
    Ok(Package::admit(&encode(
        &json!({"format":"detectr.package/2",
        "id":"iceberg-fixture","revision":"v1","mode":"sql","checks":[],"rules":rules}),
    )?)?)
}

fn task(package: &Package, source: &Value, rule: &str) -> Result<SqlTask> {
    prepare_sql(package, source)?
        .into_iter()
        .find(|t| t.query().rule_id() == rule)
        .ok_or(Error::Fixture)
}

fn runner(endpoint: &Endpoint, catalog: bool) -> Result<Runner> {
    let config = Config::new(
        endpoint.clone(),
        Credentials::bearer(&std::env::var("ANTALYA_TEST_TOKEN")?)?,
    )
    .timeout(Duration::from_secs(20));
    let limits = RunnerLimits {
        max_attempts: 4,
        max_rows: 512,
        ..RunnerLimits::default()
    };
    Ok(if catalog {
        Runner::with_catalogs(
            config,
            limits,
            Catalogs::new(vec![CatalogTarget::new(
                "rsigma_ice",
                "logs.events_cold",
                &std::env::var("RSIGMA_ICEBERG_CATALOG_URL")?,
                &std::env::var("RSIGMA_ICEBERG_CATALOG_TOKEN")?,
            )?])?,
        )?
    } else {
        Runner::new(config, limits)?
    })
}

fn grant() -> AuthorizationContext {
    AuthorizationContext {
        receipt_id: "iceberg-fixture".into(),
        expected_principal: "fixture".into(),
    }
}

async fn execute(
    runner: &mut Runner,
    task: SqlTask,
    endpoint: &Endpoint,
) -> Result<(SqlResultBinding, VerifiedResult, RecoveryReceipt)> {
    let (approved, binding) = task.authorize(endpoint.clone(), grant(), "snapshot-evaluation")?;
    let id = runner.admit(approved)?;
    let retained = runner.prepare(id).await?;
    assert!(runner.take_verified(id).is_err());
    runner.ready_transport(id).await?;
    runner.start(id)?;
    while runner.poll_response(id).await? == RunState::Running {}
    assert_eq!(runner.state(id)?, RunState::ResponseComplete);
    assert!(runner.take_verified(id).is_err());
    assert_eq!(runner.confirm_completion(id).await?, RunState::Succeeded);
    Ok((binding, runner.take_verified(id)?, retained))
}

#[test]
#[ignore = "run inside antalya-rs fixture.py and rsigma-antalya-runner iceberg_fixture.py"]
fn pinned_iceberg_is_replayable_and_late_data_creates_a_new_evaluation() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(qualify())
}

async fn qualify() -> Result {
    let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
    if !container.starts_with("antalya-rs-") {
        return Err(Error::Fixture);
    }
    let metadata: Value =
        serde_json::from_slice(&std::fs::read(std::env::var("RSIGMA_ICEBERG_METADATA")?)?)?;
    let initial = &metadata["initial"]["metadata"];
    let current = &metadata["current"]["metadata"];
    let first = initial["current-snapshot-id"]
        .as_i64()
        .ok_or(Error::Fixture)?;
    let latest = current["current-snapshot-id"]
        .as_i64()
        .ok_or(Error::Fixture)?;
    assert_ne!(first, latest);
    let description: Value = serde_json::from_str(&admin(
        &container,
        "DESCRIBE TABLE rsigma_ice.`logs.events_cold` FORMAT JSON",
    )?)?;
    let mut columns = BTreeMap::new();
    for row in description["data"].as_array().ok_or(Error::Fixture)? {
        columns.insert(
            row["name"].as_str().ok_or(Error::Fixture)?,
            row["type"].as_str().ok_or(Error::Fixture)?,
        );
    }
    let base: i64 = admin(
        &container,
        "SELECT toUnixTimestamp64Micro(toDateTime64('2026-11-10 12:00:00',6,'UTC'))",
    )?
    .parse()
    .map_err(|_| Error::Fixture)?;
    let source = json!({"version":1,"source":{"dataset":"fixture.events/1","tenant":"dmz",
        "tenant_field":"host_group","event_id":"event_id","timestamp":"ts","sources":[{
        "database":"rsigma_ice","table":"logs.events_cold",
        "version":{"kind":"iceberg","table_uuid":initial["table-uuid"],"snapshot_id":first},"columns":columns}]},
        "window":{"from":base,"to":base+1_000_000,"history":1_000_000,"scan_from":base-1_000_000,"as_of":base+999_999}});
    let endpoint = Endpoint::parse_insecure_http(&std::env::var("ANTALYA_TEST_URL")?)?;
    let mut runner = runner(&endpoint, true)?;
    let p = package("a", false)?;
    let mut reports = Vec::new();
    let mut identities = Vec::new();
    for (snapshot, expected) in [
        (first, vec![1, 3]),
        (latest, vec![1, 2, 3, 4]),
        (first, vec![1, 3]),
    ] {
        let mut input = source.clone();
        input["source"]["sources"][0]["version"]["snapshot_id"] = json!(snapshot);
        let select = task(&p, &input, "selected")?;
        assert_eq!(
            select.query().settings().get("iceberg_snapshot_id"),
            Some(&snapshot.to_string())
        );
        let (binding, result, recovery) = execute(&mut runner, select, &endpoint).await?;
        let receipt = binding.decode(&result, &recovery)?;
        let mut ids: Vec<_> = receipt.matches.iter().map(|m| m.event_id.clone()).collect();
        ids.sort();
        assert_eq!(
            ids,
            expected
                .iter()
                .map(|n| format!("00000000-0000-0000-0000-{n:012}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(receipt.source_sha256, enrichr::digest(&encode(&input)?));
        assert!(
            receipt
                .matches
                .iter()
                .all(|m| m.event_time_micros >= base && m.event_time_micros < base + 1_000_000)
        );
        let mut changed = input.clone();
        changed["source"]["sources"][0]["version"]["snapshot_id"] =
            json!(if snapshot == first { latest } else { first });
        let (_, wrong) = task(&p, &changed, "selected")?.authorize(
            endpoint.clone(),
            grant(),
            "snapshot-evaluation",
        )?;
        assert!(wrong.decode(&result, &recovery).is_err());
        identities.push(receipt.source_sha256.clone());
        reports.push(serde_json::to_value(receipt)?);
    }
    assert_eq!(identities[0], identities[2]);
    assert_ne!(identities[0], identities[1]);
    // Exclude the migrated hot row (n=2): only the late event (n=4)
    // can move this correlation from two to three matching occurrences.
    let correlated = package("a", true)?;
    for (snapshot, expected) in [(first, 0), (latest, 1)] {
        let mut input = source.clone();
        input["source"]["sources"][0]["version"]["snapshot_id"] = json!(snapshot);
        let (binding, result, recovery) = execute(
            &mut runner,
            task(&correlated, &input, "repeated")?,
            &endpoint,
        )
        .await?;
        let receipt = binding.decode_correlations(&result, &recovery)?;
        assert_eq!(receipt.matches.len(), expected);
        reports.push(serde_json::to_value(receipt)?);
    }
    let (binding, result, recovery) = execute(
        &mut runner,
        task(&package("absent", false)?, &source, "selected")?,
        &endpoint,
    )
    .await?;
    let zero = binding.decode(&result, &recovery)?;
    assert_eq!(zero.result_rows, 0);
    assert!(zero.matches.is_empty());
    reports.push(serde_json::to_value(zero)?);

    let mut narrow = source.clone();
    narrow["window"] = json!({"from":base+400_000,"to":base+600_000,"history":0,
        "scan_from":base+400_000,"as_of":base+599_999});
    let (binding, result, recovery) =
        execute(&mut runner, task(&p, &narrow, "selected")?, &endpoint).await?;
    let receipt = binding.decode(&result, &recovery)?;
    assert_eq!(receipt.matches.len(), 1);
    assert_eq!(
        receipt.matches[0].event_id,
        "00000000-0000-0000-0000-000000000003"
    );
    assert_eq!(receipt.matches[0].event_time_micros, base + 500_000);
    reports.push(serde_json::to_value(receipt)?);

    // Both hot rows are also in the current Iceberg snapshot. Emptying hot
    // after migration must preserve four occurrences, not create six hits.
    let mut before_migration = Vec::new();
    for table in ["hot", "hot_after_migration"] {
        let mut input = source.clone();
        input["source"]["sources"][0]["version"]["snapshot_id"] = json!(latest);
        let uuid = admin(
            &container,
            &format!(
                "SELECT toString(uuid) FROM system.tables WHERE database='rsigma_ice_fixture' AND name='{table}'"
            ),
        )?;
        let description: Value = serde_json::from_str(&admin(
            &container,
            &format!("DESCRIBE TABLE rsigma_ice_fixture.{table} FORMAT JSON"),
        )?)?;
        let mut columns = BTreeMap::new();
        for row in description["data"].as_array().ok_or(Error::Fixture)? {
            columns.insert(
                row["name"].as_str().ok_or(Error::Fixture)?,
                row["type"].as_str().ok_or(Error::Fixture)?,
            );
        }
        input["source"]["sources"]
            .as_array_mut()
            .ok_or(Error::Fixture)?
            .push(json!({
            "database":"rsigma_ice_fixture","table":table,
            "version":{"kind":"sealed_hot","table_uuid":uuid},"columns":columns}));
        let (binding, result, recovery) =
            execute(&mut runner, task(&p, &input, "selected")?, &endpoint).await?;
        let receipt = binding.decode(&result, &recovery)?;
        assert_eq!(receipt.matches.len(), 4);
        let mut occurrences: Vec<_> = receipt
            .matches
            .iter()
            .map(|m| (m.event_id.clone(), m.event_time_micros))
            .collect();
        occurrences.sort();
        if table == "hot" {
            before_migration = occurrences;
        } else {
            assert_eq!(occurrences, before_migration);
        }
        reports.push(serde_json::to_value(receipt)?);
    }
    runner.shutdown().await?;

    // Catalog, UUID, snapshot membership and schema must be verified before dispatch.
    for kind in [
        "missing_catalog",
        "wrong_uuid",
        "absent_snapshot",
        "wrong_schema",
    ] {
        let mut runner = self::runner(&endpoint, kind != "missing_catalog")?;
        let mut invalid = source.clone();
        match kind {
            "wrong_uuid" => {
                invalid["source"]["sources"][0]["version"]["table_uuid"] =
                    json!("00000000-0000-0000-0000-000000000099")
            }
            "absent_snapshot" => {
                invalid["source"]["sources"][0]["version"]["snapshot_id"] = json!(1)
            }
            "wrong_schema" => invalid["source"]["sources"][0]["columns"]["E"] = json!("UInt64"),
            _ => {}
        }
        let (approved, _) =
            task(&p, &invalid, "selected")?.authorize(endpoint.clone(), grant(), "refusal")?;
        let id = runner.admit(approved)?;
        assert!(runner.prepare(id).await.is_err(), "{kind}");
        assert!(runner.take_verified(id).is_err());
        runner.shutdown().await?;
    }
    if let Ok(path) = std::env::var("DETECTR_ICEBERG_EVIDENCE") {
        std::fs::write(
            path,
            encode(&json!({"version":std::env::var("ANTALYA_TEST_VERSION")?,
            "initial_snapshot":first,"current_snapshot":latest,"source":source,"reports":reports,
            "checked":["pinned replay after append","tenant isolation","event-time scope","late-event correlation",
            "zero matches","hot/cold overlap and migration","EOF insufficient","substituted snapshot binding refused","missing catalog refused",
            "wrong UUID refused","absent snapshot refused","schema mismatch refused"]}))?,
        )?;
    }
    Ok(())
}
