//! Real pinned Antalya qualification. The fixture owns all credentials/resources.
use antalya_rs::{AuthorizationContext, Config, Credentials, Endpoint, RecoveryReceipt};
use detectr::{
    Error, Package, RetainedSqlEvents, SqlAssessmentInput, SqlReceipt, SqlResultBinding, SqlTask,
    Status, assess_sql, prepare_sql,
};
use enrichr::encode;
use rsigma_antalya_runner::execution::{RunError, RunState, Runner, RunnerLimits, VerifiedResult};
use serde_json::{Value, json};
use std::{process::Command, time::Duration};

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("Detectr failed")]
    Detectr(#[from] Error),
    #[error("SDK failed")]
    Sdk(#[from] antalya_rs::Error),
    #[error("runner failed")]
    Runner(#[from] RunError),
    #[error("I/O failed")]
    Io(#[from] std::io::Error),
    #[error("fixture encoding failed")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("fixture environment missing")]
    Env(#[from] std::env::VarError),
    #[error("JSON contract failed")]
    Contract(#[from] enrichr::Error),
    #[error("fixture setup or result contract failed")]
    Fixture,
}
type TestResult<T = ()> = Result<T, TestError>;

fn admin(container: &str, sql: &str) -> TestResult<String> {
    let result = Command::new("docker")
        .args([
            "exec",
            container,
            "clickhouse-client",
            "--multiquery",
            "--query",
            sql,
        ])
        .output()?;
    if !result.status.success() {
        return Err(TestError::Fixture);
    }
    Ok(String::from_utf8(result.stdout)?.trim().into())
}
fn package(value: &str) -> TestResult<Package> {
    Ok(Package::admit(&encode(
        &json!({"format":"detectr.package/1","id":"sql-fixture","revision":"v1","mode":"sql","checks":[{
        "rule_id":"selected","role":"asset_criticality","source":"cmdb","subject_field":"E","max_age":10}],
        "rules":format!("title: selected\nid: selected\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{E: '{value}'}}, condition: sel}}\n")}),
    )?)?)
}
fn task(package: &Package, source: &Value) -> TestResult<SqlTask> {
    prepare_sql(package, source)?
        .pop()
        .ok_or(TestError::Fixture)
}
async fn execute(
    runner: &mut Runner,
    task: SqlTask,
    endpoint: &Endpoint,
) -> TestResult<(SqlResultBinding, VerifiedResult, RecoveryReceipt)> {
    let (approved, binding) = task.authorize(
        endpoint.clone(),
        AuthorizationContext {
            receipt_id: "fixture-select".into(),
            expected_principal: "fixture".into(),
        },
        "pipeline-task",
    )?;
    let id = runner.admit(approved)?;
    let retained = runner.prepare(id).await?;
    // A real coordinator persists this identity before dispatch; the test keeps
    // the original typed receipt. Response EOF alone must never be publishable.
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
#[ignore = "run with local/dependencies/antalya-rs/scripts/fixture.py in an owned fixture"]
fn real_sql_results_are_completion_bound_and_scope_checked() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(qualify())
}
async fn qualify() -> TestResult {
    let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
    if !container.starts_with("antalya-rs-") {
        return Err(TestError::Fixture);
    }
    if let Ok(path) = std::env::var("DETECTR_SQL_EVIDENCE") {
        let mounts = Command::new("docker")
            .args(["inspect", "--format", "{{json .Mounts}}", &container])
            .output()?;
        if !mounts.status.success() {
            return Err(TestError::Fixture);
        }
        std::fs::write(
            path,
            encode(
                &json!({"container":container,"version":std::env::var("ANTALYA_TEST_VERSION")?,
            "mounts_json":String::from_utf8(mounts.stdout)?}),
            )?,
        )?;
    }
    let endpoint = Endpoint::parse(&std::env::var("ANTALYA_TEST_URL")?)?;
    let token = std::env::var("ANTALYA_TEST_TOKEN")?;
    // All DDL is confined to the disposable fixture container.
    admin(
        &container,
        "CREATE DATABASE detectr_test; CREATE TABLE detectr_test.events (tenant String, event_id String, ts DateTime64(6,'UTC'), E String) ENGINE=MergeTree ORDER BY (tenant,event_id); INSERT INTO detectr_test.events VALUES ('acme','hit','1970-01-01 00:00:01.123456','a'),('acme','negative','1970-01-01 00:00:01.4','b'),('other','foreign','1970-01-01 00:00:01.5','a'),('acme','old','1970-01-01 00:00:00.5','a');",
    )?;
    let uuid = admin(
        &container,
        "SELECT toString(uuid) FROM system.tables WHERE database='detectr_test' AND name='events'",
    )?;
    let source = json!({"version":1,"source":{"dataset":"fixture.events/1","tenant":"acme",
        "tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
        "database":"detectr_test","table":"events","version":{"kind":"sealed_hot","table_uuid":uuid},
        "columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","E":"String"}}]},
        "window":{"from":1000000,"to":2000000,"history":0,"scan_from":1000000,"as_of":1999999}});
    let config = Config::new(endpoint.clone(), Credentials::bearer(&token)?)
        .timeout(Duration::from_secs(20));
    let mut runner = Runner::new(
        config,
        RunnerLimits {
            max_attempts: 2,
            max_rows: 512,
            ..RunnerLimits::default()
        },
    )?;
    let p = package("a")?;
    let (binding, result, retained) = execute(&mut runner, task(&p, &source)?, &endpoint).await?;
    assert!(binding.decode_correlations(&result, &retained).is_err());
    let receipt: SqlReceipt = binding.decode(&result, &retained)?;
    assert_eq!(receipt.result_rows, 1);
    assert_eq!(receipt.matches.len(), 1);
    assert_eq!(receipt.matches[0].event_id, "hit");
    assert_eq!(receipt.matches[0].event_time_micros, 1_123_456);
    assert_eq!(receipt.package_sha256, p.pin());
    assert_eq!(receipt.source_sha256, enrichr::digest(&encode(&source)?));
    let projection = json!({"format":"detectr.sql-events/1","source_sha256":receipt.source_sha256,
        "tenant":"acme","dataset":"fixture.events/1","events":[{
        "id":"hit","event_time_micros":1_123_456,"fields":{"E":"a"}}]});
    let bytes = encode(&projection)?;
    let events = RetainedSqlEvents::admit(&bytes, &enrichr::digest(&bytes))?;
    let inputs = binding.assessment_inputs(&result, &retained, &events, 2)?;
    assert_eq!(inputs.len(), 1);
    // Projection admission fits exactly 100,000 JSON values. Lineage metadata
    // must not make Detectr emit an input that its restore boundary will reject.
    let mut near_limit = projection.clone();
    near_limit["events"][0]["fields"] = json!({"payload":vec![0;99_989]});
    let large_bytes = encode(&near_limit)?;
    let large = RetainedSqlEvents::admit(&large_bytes, &enrichr::digest(&large_bytes))?;
    assert!(
        binding
            .assessment_inputs(&result, &retained, &large, 2)
            .is_err()
    );
    let input_bytes = encode(&inputs[0])?;
    let input = SqlAssessmentInput::restore(&input_bytes, &enrichr::digest(&input_bytes))?;
    let initial = assess_sql(&p, &input, &[])?;
    assert_eq!(initial.status, Status::NeedsEvidence);
    assert_eq!(initial.observation.id, receipt.matches[0].id);
    assert_eq!(initial.observation.event_time_micros, 1_123_456);
    assert_eq!(
        initial.observation.sql_receipt_sha256,
        enrichr::digest(&encode(&receipt)?)
    );
    assert_eq!(
        initial.observation.retained_events_sha256,
        enrichr::digest(&bytes)
    );
    let q = &initial.requests[0];
    assert_eq!(q.subject, enrichr::Subject::Asset("a".into()));
    let snapshot = enrichr::Snapshot {
        format: "enrichr.snapshot/1".into(),
        source: "cmdb".into(),
        revision: "v1".into(),
        records: vec![enrichr::Record {
            id: "asset".into(),
            tenant: "acme".into(),
            subject: q.subject.clone(),
            role: q.role,
            value: enrichr::Fact::Criticality(4),
            observed_at: 1,
            retrieved_at: 1,
            applies_from: 1,
            applies_until: 2,
            expires_at: 10,
        }],
    };
    let evidence = enrichr::resolve(q, &snapshot)?;
    assert_eq!(
        assess_sql(&p, &input, &[evidence])?.status,
        Status::Escalate
    );
    assert!(
        binding
            .assessment_inputs(&result, &retained, &events, 1)
            .is_err()
    );
    for (pointer, value) in [
        ("/source_sha256", json!("0".repeat(64))),
        ("/tenant", json!("other")),
        ("/dataset", json!("other")),
        ("/events/0/event_time_micros", json!(1_123_455)),
        ("/events", json!([])),
        ("/events/0/id", json!("other")),
    ] {
        let mut invalid = projection.clone();
        *invalid.pointer_mut(pointer).ok_or(TestError::Fixture)? = value;
        let bytes = encode(&invalid)?;
        let invalid = RetainedSqlEvents::admit(&bytes, &enrichr::digest(&bytes))?;
        assert!(
            binding
                .assessment_inputs(&result, &retained, &invalid, 2)
                .is_err(),
            "{pointer}"
        );
    }
    let old_occurrence = receipt.matches[0].id.clone();
    let (second, second_result, second_retained) =
        execute(&mut runner, task(&p, &source)?, &endpoint).await?;
    assert!(binding.decode(&second_result, &retained).is_err());
    assert!(
        binding
            .assessment_inputs(&second_result, &retained, &events, 2)
            .is_err()
    );
    assert!(binding.decode(&result, &second_retained).is_err());
    assert_eq!(
        second.decode(&second_result, &second_retained)?.matches[0].id,
        old_occurrence
    );
    let foreign = RecoveryReceipt::restore(
        Endpoint::parse("http://127.0.0.1:9")?,
        retained.query_id().into(),
        retained.marker().into(),
        retained.principal().into(),
    )?;
    assert!(binding.decode(&result, &foreign).is_err());
    drop(result);
    drop(second_result);
    let (empty, empty_result, empty_retained) =
        execute(&mut runner, task(&package("absent")?, &source)?, &endpoint).await?;
    assert!(
        empty
            .decode_correlations(&empty_result, &empty_retained)
            .is_err()
    );
    let zero = empty.decode(&empty_result, &empty_retained)?;
    assert_eq!(zero.result_rows, 0);
    assert!(zero.matches.is_empty());
    assert_eq!(zero.completion.query_id, empty_retained.query_id());
    assert!(
        empty
            .assessment_inputs(&empty_result, &empty_retained, &events, 2)?
            .is_empty()
    );
    drop(empty_result);
    // Each table is populated before admission and stays immutable during its
    // scans. Distinct tables/UUIDs prevent a mutable fixture masquerading as a
    // new version of an already accepted sealed source.
    for (table, selection, refusal, expected_count) in [
        (
            "limit_ok",
            "concat('row-',toString(number)) FROM numbers(256)",
            None,
            256,
        ),
        (
            "too_many",
            "concat('row-',toString(number)) FROM numbers(257)",
            Some(detectr::Violation::Limit),
            0,
        ),
        (
            "configured_limits",
            "concat('row-',toString(number)) FROM numbers(308)",
            None,
            308,
        ),
        ("duplicates", "'duplicate' FROM numbers(2)", None, 1),
        (
            "invalid_id",
            "if(number=0,'valid','  ') FROM numbers(2)",
            Some(detectr::Violation::Event),
            0,
        ),
        (
            "control_id",
            "if(number=0,'valid',concat('invalid',char(10))) FROM numbers(2)",
            Some(detectr::Violation::Event),
            0,
        ),
        ("long_id_ok", "repeat('x',256)", None, 1),
        (
            "long_id",
            "if(number=0,'valid',repeat('x',257)) FROM numbers(2)",
            Some(detectr::Violation::Event),
            0,
        ),
    ] {
        admin(
            &container,
            &format!(
                "CREATE TABLE detectr_test.{table} AS detectr_test.events; INSERT INTO detectr_test.{table} SELECT 'acme',event,toDateTime64('1970-01-01 00:00:01.3',6,'UTC'),'a' FROM (SELECT {selection}) AS source(event)"
            ),
        )?;
        let uuid = admin(
            &container,
            &format!(
                "SELECT toString(uuid) FROM system.tables WHERE database='detectr_test' AND name='{table}'"
            ),
        )?;
        let mut selected = source.clone();
        selected["source"]["sources"][0]["table"] = json!(table);
        selected["source"]["sources"][0]["version"]["table_uuid"] = json!(uuid);
        let selected_task = task(&p, &selected)?;
        let selected_task = if table == "configured_limits" {
            selected_task.with_limits(detectr::TaskLimits::new(512, 512)?)
        } else {
            selected_task
        };
        let (binding, result, retained) = execute(&mut runner, selected_task, &endpoint).await?;
        let decoded = binding.decode(&result, &retained);
        if matches!(table, "limit_ok" | "configured_limits") {
            let mut projection = json!({"format":"detectr.sql-events/1",
                "source_sha256":enrichr::digest(&encode(&selected)?),"tenant":"acme","dataset":"fixture.events/1",
                "events":(0..expected_count).map(|n| json!({"id":format!("row-{n}"),"event_time_micros":1_300_000,"fields":{"E":"a"}})).collect::<Vec<_>>()});
            if table == "configured_limits" {
                projection["limits"] = json!({"max_events":512,"max_matches":512});
                assert_eq!(
                    decoded.as_ref().map_err(|_| TestError::Fixture)?.limits,
                    detectr::TaskLimits::new(512, 512)?
                );
            }
            let bytes = encode(&projection)?;
            let events = RetainedSqlEvents::admit(&bytes, &enrichr::digest(&bytes))?;
            assert_eq!(
                binding
                    .assessment_inputs(&result, &retained, &events, 2)?
                    .len(),
                expected_count
            );
            let last = decoded
                .as_ref()
                .map_err(|_| TestError::Fixture)?
                .matches
                .last()
                .ok_or(TestError::Fixture)?;
            let event = projection["events"]
                .as_array_mut()
                .ok_or(TestError::Fixture)?
                .iter_mut()
                .find(|event| event["id"] == last.event_id)
                .ok_or(TestError::Fixture)?;
            event["event_time_micros"] = json!(1_300_001);
            let bytes = encode(&projection)?;
            let events = RetainedSqlEvents::admit(&bytes, &enrichr::digest(&bytes))?;
            assert!(
                binding
                    .assessment_inputs(&result, &retained, &events, 2)
                    .is_err()
            );
        }
        match refusal {
            Some(expected) => assert!(
                matches!(&decoded,Err(Error::Contract(actual)) if *actual==expected),
                "{table}: rows={}, decoded={decoded:?}",
                result.rows()
            ),
            None => assert_eq!(decoded?.matches.len(), expected_count),
        }
    }
    assert_eq!(runner.buffered_bytes(), 0);
    assert_eq!(runner.occupied_slots(), 0);
    // Source integrity is checked before rule filtering: identical physical
    // duplicates above collapse, but conflicting values cannot select a winner.
    admin(
        &container,
        "CREATE TABLE detectr_test.conflicting AS detectr_test.events; INSERT INTO detectr_test.conflicting VALUES ('acme','duplicate','1970-01-01 00:00:01.3','a'),('acme','duplicate','1970-01-01 00:00:01.3','b')",
    )?;
    let uuid = admin(
        &container,
        "SELECT toString(uuid) FROM system.tables WHERE database='detectr_test' AND name='conflicting'",
    )?;
    let mut conflicting = source.clone();
    conflicting["source"]["sources"][0]["table"] = json!("conflicting");
    conflicting["source"]["sources"][0]["version"]["table_uuid"] = json!(uuid);
    let (approved, _) = task(&p, &conflicting)?.authorize(
        endpoint.clone(),
        AuthorizationContext {
            receipt_id: "fixture-conflict".into(),
            expected_principal: "fixture".into(),
        },
        "conflicting-source",
    )?;
    let id = runner.admit(approved)?;
    let _retained = runner.prepare(id).await?;
    runner.ready_transport(id).await?;
    runner.start(id)?;
    loop {
        match runner.poll_response(id).await {
            Ok(RunState::Running) => continue,
            Ok(state) => {
                assert_ne!(state, RunState::Succeeded);
                break;
            }
            Err(_) => break,
        }
    }
    assert!(runner.take_verified(id).is_err());
    assert_eq!(runner.reconcile(id).await?, RunState::Failed);
    assert!(runner.take_verified(id).is_err());
    runner.retire(id)?;
    assert_eq!(runner.buffered_bytes(), 0);
    assert_eq!(runner.occupied_slots(), 0);
    qualify_correlations(&mut runner, &container, &endpoint).await?;
    qualify_evidence(&mut runner, &container, &endpoint).await?;
    qualify_evidence_bundle_bound(&mut runner, &container, &endpoint).await?;
    runner.shutdown().await?;
    Ok(())
}

async fn qualify_correlations(
    runner: &mut Runner,
    container: &str,
    endpoint: &Endpoint,
) -> TestResult {
    admin(
        container,
        "CREATE TABLE detectr_test.correlation_events (tenant String, event_id String, ts DateTime64(6,'UTC'), E String) ENGINE=MergeTree ORDER BY (tenant,event_id); INSERT INTO detectr_test.correlation_events VALUES ('acme','a1','1970-01-01 00:00:01','a'),('acme','a2','1970-01-01 00:00:02','a'),('acme','b1','1970-01-01 00:00:02','b'),('other','foreign','1970-01-01 00:00:02','a');",
    )?;
    let uuid = admin(
        container,
        "SELECT toString(uuid) FROM system.tables WHERE database='detectr_test' AND name='correlation_events'",
    )?;
    let rules = "title: selected\nid: selected\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: [a,b]}, condition: sel}\n---\ntitle: repeated\nid: repeated\ncorrelation:\n  type: event_count\n  rules: [selected]\n  group-by: [E]\n  timespan: 5s\n  window: WINDOW\n  condition: {gte: 2}\n";
    for window in ["sliding", "tumbling", "session"] {
        let package_doc = json!({"format":"detectr.package/2","id":"correlation","revision":"v1","mode":"sql","checks":[],"rules":rules.replace("WINDOW", if window == "session" { "session\n  gap: 5s" } else { window })});
        let p = Package::admit(&encode(&package_doc)?)?;
        let mut source = json!({"version":1,"source":{"dataset":"correlations/1","tenant":"acme","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{"database":"detectr_test","table":"correlation_events","version":{"kind":"sealed_hot","table_uuid":uuid},"columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","E":"String"}}]},"window":{"from":0,"to":5000000,"history":5000000,"scan_from":-5000000,"as_of":4999999}});
        if window == "session" {
            source["version"] = json!(5);
            source["window"] = json!({"from":5000000,"to":10000000,"history":5000000,"scan_from":-5000000,"as_of":9999999,"session_history":-5000000});
        }
        let select = |p: &Package, source: &Value| -> TestResult<SqlTask> {
            prepare_sql(p, source)?
                .into_iter()
                .find(|t| t.query().rule_id() == "repeated")
                .ok_or(TestError::Fixture)
        };
        let (binding, result, retained) = execute(runner, select(&p, &source)?, endpoint).await?;
        assert!(binding.decode(&result, &retained).is_err());
        let receipt = binding.decode_correlations(&result, &retained)?;
        assert_eq!(receipt.format, "detectr.sql-correlations/1");
        assert_eq!(receipt.matches.len(), 1, "{window}");
        let hit = &receipt.matches[0];
        assert_eq!(
            hit.groups,
            std::collections::BTreeMap::from([("E".to_owned(), "a".to_owned())])
        );
        let value: Value = enrichr::decode(&encode(hit)?)?;
        let expected = match window {
            "sliding" => json!({"kind":"evaluation","as_of_micros":4999999}),
            "tumbling" => json!({"kind":"bucket","start_micros":0}),
            _ => json!({"kind":"session","start_micros":1000000,"closed_micros":6000001}),
        };
        assert_eq!(value["anchor"], expected, "{window}");
        assert_eq!(
            hit.event_time_micros,
            match window {
                "sliding" => 4_999_999,
                "tumbling" => 0,
                _ => 6_000_001,
            }
        );
        assert_eq!(receipt.source_sha256, enrichr::digest(&encode(&source)?));
        let old_id = hit.id.clone();
        let (retry, retry_result, retry_retained) =
            execute(runner, select(&p, &source)?, endpoint).await?;
        assert!(
            binding
                .decode_correlations(&retry_result, &retained)
                .is_err()
        );
        assert!(retry.decode_correlations(&retry_result, &retained).is_err());
        assert_eq!(
            retry
                .decode_correlations(&retry_result, &retry_retained)?
                .matches[0]
                .id,
            old_id
        );
        drop(result);
        drop(retry_result);
        if window == "sliding" {
            source["window"]["to"] = json!(6_000_000);
            source["window"]["as_of"] = json!(5_999_999);
            let (changed, result, retained) =
                execute(runner, select(&p, &source)?, endpoint).await?;
            assert_ne!(
                changed.decode_correlations(&result, &retained)?.matches[0].id,
                old_id
            );
            drop(result);
        }
        let mut empty_doc = package_doc;
        empty_doc["rules"] = json!(
            rules
                .replace(
                    "WINDOW",
                    if window == "session" {
                        "session\n  gap: 5s"
                    } else {
                        window
                    }
                )
                .replace("gte: 2", "gte: 9")
        );
        let empty_p = Package::admit(&encode(&empty_doc)?)?;
        let (empty, result, retained) =
            execute(runner, select(&empty_p, &source)?, endpoint).await?;
        let zero = empty.decode_correlations(&result, &retained)?;
        assert!(zero.matches.is_empty());
        assert_eq!(zero.result_rows, 0);
        assert!(empty.decode(&result, &retained).is_err());
        drop(result);
    }
    Ok(())
}

async fn execute_evidence(
    runner: &mut Runner,
    task: detectr::SqlEvidenceTask,
    endpoint: &Endpoint,
) -> TestResult<(detectr::SqlEvidenceBinding, VerifiedResult, RecoveryReceipt)> {
    let (approved, binding) = task.authorize(
        endpoint.clone(),
        AuthorizationContext {
            receipt_id: "evidence-grant".into(),
            expected_principal: "fixture".into(),
        },
        "evidence-task",
    )?;
    let id = runner.admit(approved)?;
    let retained = runner.prepare(id).await?;
    runner.ready_transport(id).await?;
    runner.start(id)?;
    while runner.poll_response(id).await? == RunState::Running {}
    assert!(runner.take_verified(id).is_err());
    assert_eq!(runner.confirm_completion(id).await?, RunState::Succeeded);
    Ok((binding, runner.take_verified(id)?, retained))
}

async fn qualify_evidence(runner: &mut Runner, container: &str, endpoint: &Endpoint) -> TestResult {
    use detectr::{
        DecisionDisposition, DecisionPolicy, RetainedDecisionEvidence,
        SqlCorrelationAssessmentInput, assess_sql_correlation, decide_sql_correlation,
    };
    use enrichr::{Fact, Record, Role, Snapshot, Subject, digest};
    admin(
        container,
        "CREATE TABLE detectr_test.evidence_events (tenant String, event_id String, ts DateTime64(6,'UTC'), E String, P String) ENGINE=MergeTree ORDER BY (tenant,event_id); INSERT INTO detectr_test.evidence_events VALUES ('acme','a1','1970-01-01 00:00:01.123456','a','p1'),('acme','a2','1970-01-01 00:00:02.234567','a','p2');",
    )?;
    let uuid = admin(
        container,
        "SELECT toString(uuid) FROM system.tables WHERE database='detectr_test' AND name='evidence_events'",
    )?;
    let source = json!({"version":1,"source":{"dataset":"evidence/1","tenant":"acme","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{"database":"detectr_test","table":"evidence_events","version":{"kind":"sealed_hot","table_uuid":uuid},"columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","E":"String","P":"String"}}]},"window":{"from":0,"to":5000000,"history":5000000,"scan_from":-5000000,"as_of":4999999}});
    let rules = "title: input\nid: selected\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n---\ntitle: second input\nid: second\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n---\ntitle: repeated\nid: repeated\ncorrelation: {type: event_count, rules: [selected, second], group-by: [E], timespan: 5s, condition: {gte: 2}}\n";
    let doc = json!({"format":"detectr.package/2","id":"evidence","revision":"1","mode":"sql","rules":rules,"checks":[
        {"rule_id":"repeated","role":"process_provenance","source":"process","subject_field":"P","max_age":30},
        {"rule_id":"repeated","role":"asset_criticality","source":"asset","subject_field":"E","max_age":30},
        {"rule_id":"repeated","role":"hash_reputation","source":"binary","subject_from":{"kind":"process_sha256","source":"process"},"max_age":30},
        {"rule_id":"repeated","role":"activity_authorization","source":"activity","subject_field":"activity","max_age":30}]});
    let p = Package::admit(&encode(&doc)?)?;
    let config = rsigma_antalya_runner::deployment::DeploymentConfig {
        tenant: "acme".into(),
        stream: "evidence".into(),
        release: p.pin().into(),
        rule_id: "repeated".into(),
        compiler: [7; 32],
        origin: 0,
        cadence: 5_000_000,
        allowed_lateness: 0,
        page_limit: 1,
        session_history: None,
    };
    let prepare = || detectr::prepare_sql_evidence(&p, &source, config.clone());
    let (binding, result, retained) = execute_evidence(runner, prepare()?, endpoint).await?;
    let output = binding.decode(&result, &retained)?;
    let no_lower_bound = RecoveryReceipt::restore(
        endpoint.clone(),
        retained.query_id().into(),
        retained.marker().into(),
        retained.principal().into(),
    )?;
    assert!(binding.decode(&result, &no_lower_bound).is_err());

    let raw: Value = enrichr::decode(&encode(&output)?)?;
    assert_eq!(raw["occurrences"][0]["envelope"]["aggregate"]["value"], 4);
    assert_eq!(
        raw["occurrences"][0]["contributions"]["events"],
        json!([
        {"detection":"second","event_id":"a1","timestamp":1123456},
        {"detection":"second","event_id":"a2","timestamp":2234567},
        {"detection":"selected","event_id":"a1","timestamp":1123456},
        {"detection":"selected","event_id":"a2","timestamp":2234567}])
    );
    let projection = json!({"format":"detectr.sql-events/1","source_sha256":digest(&encode(&source)?),"tenant":"acme","dataset":"evidence/1","events":[
        {"id":"a1","event_time_micros":1123456,"fields":{"E":"a","P":"p1","activity":"a1"}},
        {"id":"a2","event_time_micros":2234567,"fields":{"E":"a","P":"p2","activity":"a2"}}]});
    let bytes = encode(&projection)?;
    let events = RetainedSqlEvents::admit(&bytes, &digest(&bytes))?;
    let inputs = output.assessment_inputs(&p, &events, 5)?;
    assert_eq!(inputs.len(), 1);
    // A larger separately admitted projection cannot override this task's
    // smaller event budget, even when the extra rows are not contributors.
    let mut oversized = projection.clone();
    oversized["limits"] = json!({"max_events":512,"max_matches":512});
    oversized["events"].as_array_mut().ok_or(TestError::Fixture)?.extend(
        (0..255).map(|i| json!({"id":format!("padding-{i}"),"event_time_micros":1_123_456,"fields":{"E":"a"}})));
    let oversized = encode(&oversized)?;
    let oversized = RetainedSqlEvents::admit(&oversized, &digest(&oversized))?;
    assert!(matches!(
        output.assessment_inputs(&p, &oversized, 5),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    let bytes = encode(&inputs[0])?;
    let input = SqlCorrelationAssessmentInput::restore(&bytes, &digest(&bytes))?;
    if let Ok(path) = std::env::var("DETECTR_SQL_INPUT_EVIDENCE") {
        std::fs::write(path, &bytes)?;
    }
    let input_doc: Value = enrichr::decode(&bytes)?;
    for (pointer, value) in [
        ("/evaluated_at", json!(2)),
        ("/events/0/event_time_micros", json!(1123457)),
        ("/events", json!([])),
        ("/contributions/events/0/timestamp", json!(1123457)),
        ("/observation/source_id", json!("0".repeat(64))),
    ] {
        let mut changed = input_doc.clone();
        *changed.pointer_mut(pointer).ok_or(TestError::Fixture)? = value;
        let changed = encode(&changed)?;
        assert!(
            SqlCorrelationAssessmentInput::restore(&changed, &digest(&changed)).is_err(),
            "{pointer}"
        );
    }

    assert!(SqlCorrelationAssessmentInput::restore(&bytes, &"0".repeat(64)).is_err());
    let initial = assess_sql_correlation(&p, &input, &[])?;
    assert_eq!(initial.status, Status::NeedsEvidence);
    assert_eq!(initial.requests.len(), 6);
    assert_eq!(
        initial
            .requests
            .iter()
            .map(|r| r.event_at)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([1, 2])
    );
    let mut snapshots = vec![];
    for (source, role, subjects) in [
        (
            "process",
            Role::ProcessProvenance,
            vec![
                (
                    Subject::Process("p1".into()),
                    Fact::Provenance(format!("sha256:{}", "a".repeat(64))),
                ),
                (
                    Subject::Process("p2".into()),
                    Fact::Provenance(format!("sha256:{}", "b".repeat(64))),
                ),
            ],
        ),
        (
            "asset",
            Role::AssetCriticality,
            vec![(Subject::Asset("a".into()), Fact::Criticality(3))],
        ),
        (
            "binary",
            Role::HashReputation,
            vec![
                (
                    Subject::Hash("a".repeat(64)),
                    Fact::Classification("approved_diagnostic_binary".into()),
                ),
                (
                    Subject::Hash("b".repeat(64)),
                    Fact::Classification("approved_diagnostic_binary".into()),
                ),
            ],
        ),
        (
            "activity",
            Role::ActivityAuthorization,
            vec![
                (Subject::Activity("a1".into()), Fact::Authorization(true)),
                (Subject::Activity("a2".into()), Fact::Authorization(true)),
            ],
        ),
    ] {
        snapshots.push(Snapshot {
            format: "enrichr.snapshot/1".into(),
            source: source.into(),
            revision: "1".into(),
            records: subjects
                .into_iter()
                .enumerate()
                .map(|(i, (subject, value))| Record {
                    id: format!("{source}-{i}"),
                    tenant: "acme".into(),
                    subject,
                    role,
                    value,
                    observed_at: 0,
                    retrieved_at: 0,
                    applies_from: 0,
                    applies_until: 10,
                    expires_at: 30,
                })
                .collect(),
        });
    }
    let resolutions = initial
        .requests
        .iter()
        .map(|q| {
            let snapshot = snapshots
                .iter()
                .find(|s| s.source == q.source)
                .ok_or(TestError::Fixture)?;
            Ok(enrichr::resolve(q, snapshot)?)
        })
        .collect::<TestResult<Vec<_>>>()?;
    let next = assess_sql_correlation(&p, &input, &resolutions)?;
    assert_eq!(
        next.requests
            .iter()
            .map(|q| (q.event_at, q.subject.clone()))
            .collect::<Vec<_>>(),
        vec![
            (1, Subject::Hash("a".repeat(64))),
            (2, Subject::Hash("b".repeat(64)))
        ]
    );
    let policy_bytes = encode(
        &json!({"format":"detectr.decision-policy/1","id":"diagnostic","revision":"1","package_sha256":p.pin(),"rule_id":"repeated","profile":"approved_diagnostic_process_v1","review":{"status":"reviewed","reviewer":"fixture","reference":"synthetic-approval","reviewed_at":0,"valid_until":20}}),
    )?;
    let policy = DecisionPolicy::admit(&p, &policy_bytes, &digest(&policy_bytes))?;
    let retained_sources = |sources: &[Snapshot]| -> TestResult<Vec<RetainedDecisionEvidence>> {
        sources
            .iter()
            .map(|s| {
                let bytes = encode(s)?;
                Ok(RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))?)
            })
            .collect()
    };
    let decision = decide_sql_correlation(&p, &input, &policy, &retained_sources(&snapshots)?)?;
    assert_eq!(decision.disposition(), DecisionDisposition::Dismiss);
    let d: Value = enrichr::decode(&encode(&decision)?)?;
    let obligations = d["obligations"].as_array().ok_or(TestError::Fixture)?;
    let mut actual = obligations
        .iter()
        .map(|o| {
            (
                o["event_id"].as_str().unwrap_or_default().to_owned(),
                o["role"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect::<Vec<_>>();
    let mut expected = vec![];
    for id in ["a1", "a2"] {
        for role in [
            "process_provenance",
            "asset_criticality",
            "hash_reputation",
            "activity_authorization",
        ] {
            expected.push((id.to_owned(), role.to_owned()));
        }
    }
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
    snapshots[2].records.pop();
    assert_eq!(
        decide_sql_correlation(&p, &input, &policy, &retained_sources(&snapshots)?)?.disposition(),
        DecisionDisposition::Inconclusive
    );
    for (pointer, value) in [
        ("/events/1/event_time_micros", json!(2234568)),
        ("/events", json!([])),
        ("/source_sha256", json!("0".repeat(64))),
    ] {
        let mut changed = projection.clone();
        *changed.pointer_mut(pointer).ok_or(TestError::Fixture)? = value;
        let bytes = encode(&changed)?;
        let changed = RetainedSqlEvents::admit(&bytes, &digest(&bytes))?;
        assert!(
            output.assessment_inputs(&p, &changed, 5).is_err(),
            "{pointer}"
        );
    }
    assert!(output.assessment_inputs(&p, &events, 2).is_err());
    let (other, other_result, other_retained) =
        execute_evidence(runner, prepare()?, endpoint).await?;
    assert!(binding.decode(&other_result, &retained).is_err());
    assert!(other.decode(&other_result, &retained).is_err());
    let again = other.decode(&other_result, &other_retained)?;
    let again: Value = enrichr::decode(&encode(&again)?)?;
    assert_eq!(
        again["receipt"]["matches"][0]["id"],
        raw["receipt"]["matches"][0]["id"]
    );
    drop(result);
    drop(other_result);
    let mut zero_doc = doc.clone();
    zero_doc["rules"] = json!(rules.replace("gte: 2", "gte: 99"));
    let zero_p = Package::admit(&encode(&zero_doc)?)?;
    let mut zero_config = config;
    zero_config.release = zero_p.pin().into();
    let (zero_binding, zero_result, zero_retained) = execute_evidence(
        runner,
        detectr::prepare_sql_evidence(&zero_p, &source, zero_config)?,
        endpoint,
    )
    .await?;
    let zero = zero_binding.decode(&zero_result, &zero_retained)?;
    let zero_value: Value = enrichr::decode(&encode(&zero)?)?;
    assert_eq!(zero_value["occurrences"], json!([]));
    assert_eq!(zero_value["receipt"]["result_rows"], 0);
    assert!(zero.assessment_inputs(&zero_p, &events, 5)?.is_empty());
    drop(zero_result);
    Ok(())
}

async fn qualify_evidence_bundle_bound(
    runner: &mut Runner,
    container: &str,
    endpoint: &Endpoint,
) -> TestResult {
    admin(
        container,
        "CREATE TABLE detectr_test.evidence_limits (tenant String, event_id String, ts DateTime64(6,'UTC'), E String) ENGINE=MergeTree ORDER BY (tenant,event_id); INSERT INTO detectr_test.evidence_limits SELECT 'acme',concat(leftPad(toString(number),7,'0'),'-',repeat('x',248)),toDateTime64('1970-01-01 00:00:01',6,'UTC'),toString(intDiv(number,2000)) FROM numbers(8000)",
    )?;
    let uuid = admin(
        container,
        "SELECT toString(uuid) FROM system.tables WHERE database='detectr_test' AND name='evidence_limits'",
    )?;
    let source = json!({"version":1,"source":{"dataset":"evidence-limits/1","tenant":"acme","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{"database":"detectr_test","table":"evidence_limits","version":{"kind":"sealed_hot","table_uuid":uuid},"columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","E":"String"}}]},"window":{"from":0,"to":5000000,"history":5000000,"scan_from":-5000000,"as_of":4999999}});
    for (selection, exceeds) in [("E: '0'", false), ("E|exists: true", true)] {
        let p = Package::admit(&encode(
            &json!({"format":"detectr.package/2","id":"evidence-limit","revision":"1","mode":"sql","checks":[],"rules":format!("title: input\nid: selected\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{{selection}}}, condition: sel}}\n---\ntitle: grouped\nid: grouped\ncorrelation: {{type: event_count, rules: [selected], group-by: [E], timespan: 5s, condition: {{gte: 1}}}}\n")}),
        )?)?;
        let config = rsigma_antalya_runner::deployment::DeploymentConfig {
            tenant: "acme".into(),
            stream: "bounds".into(),
            release: p.pin().into(),
            rule_id: "grouped".into(),
            compiler: [7; 32],
            origin: 0,
            cadence: 5_000_000,
            allowed_lateness: 0,
            page_limit: 1,
            session_history: None,
        };
        let (binding, result, retained) = execute_evidence(
            runner,
            detectr::prepare_sql_evidence(&p, &source, config)?,
            endpoint,
        )
        .await?;
        assert_eq!(result.rows(), if exceeds { 4 } else { 1 });
        let decoded = binding.decode(&result, &retained);
        if exceeds {
            // The running aggregate guard must reject before collecting an
            // oversized result and relying on its final JSON encoder to fail.
            assert!(
                matches!(decoded, Err(Error::Contract(detectr::Violation::Limit))),
                "whole-bundle guard: {:?}",
                decoded.err()
            );
        } else {
            let bytes = encode(&decoded?)?;
            assert!(bytes.len() > 600_000 && bytes.len() < enrichr::MAX_BYTES);
            let value: Value = enrichr::decode(&bytes)?;
            assert_eq!(
                value["occurrences"][0]["contributions"]["events"]
                    .as_array()
                    .map(Vec::len),
                Some(2000)
            );
        }
        drop(result);
    }
    Ok(())
}

#[test]
#[ignore = "run with local/dependencies/antalya-rs/scripts/fixture.py in an owned fixture"]
fn one_nanosecond_windows_bind_exact_events_to_enrichr_requests() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(qualify_nanoseconds())
}
async fn qualify_nanoseconds() -> TestResult {
    let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
    if !container.starts_with("antalya-rs-") {
        return Err(TestError::Fixture);
    }
    admin(
        &container,
        "CREATE DATABASE detectr_precision; CREATE TABLE detectr_precision.events (tenant String,event_id String,ts DateTime64(9,'UTC'), E String) ENGINE=MergeTree ORDER BY (tenant,ts); INSERT INTO detectr_precision.events VALUES ('acme','before','1970-01-01 00:00:01.999999999','a'),('acme','at','1970-01-01 00:00:02.000000000','a')",
    )?;
    let uuid = admin(
        &container,
        "SELECT toString(uuid) FROM system.tables WHERE database='detectr_precision' AND name='events'",
    )?;
    let endpoint = Endpoint::parse(&std::env::var("ANTALYA_TEST_URL")?)?;
    let config = Config::new(
        endpoint.clone(),
        Credentials::bearer(&std::env::var("ANTALYA_TEST_TOKEN")?)?,
    )
    .timeout(Duration::from_secs(30));
    let p = package("a")?;
    let mut runner = Runner::new(config, RunnerLimits::default())?;
    let mut ids = Vec::new();
    let mut source = json!({"version":1,"source":{"dataset":"precise","tenant":"acme","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{"database":"detectr_precision","table":"events","version":{"kind":"sealed_hot","table_uuid":uuid},"columns":{"tenant":"String","event_id":"String","ts":"DateTime64(9,'UTC')","E":"String"}}]}});
    for (event, ns, second) in [("before", 1_999_999_999_i64, 1), ("at", 2_000_000_000, 2)] {
        source["window"] =
            json!({"unit":"nanoseconds","from":ns,"to":ns+1,"as_of":ns,"history":0,"scan_from":ns});
        let (binding, result, retained) =
            execute(&mut runner, task(&p, &source)?, &endpoint).await?;
        let receipt = binding.decode(&result, &retained)?;
        assert_eq!(receipt.format, "detectr.sql-matches/2");
        assert_eq!(receipt.matches.len(), 1);
        let hit = &receipt.matches[0];
        assert_eq!(
            (hit.event_id.as_str(), hit.event_time_nanos),
            (event, Some(ns))
        );
        let mut projection = json!({"format":"detectr.sql-events/2","source_sha256":receipt.source_sha256,"dataset":"precise","tenant":"acme","events":[{"id":event,"event_time_micros":ns/1000,"event_time_nanos":ns,"fields":{"E":"a"}}]});
        let bytes = encode(&projection)?;
        let events = RetainedSqlEvents::admit(&bytes, &enrichr::digest(&bytes))?;
        let inputs = binding.assessment_inputs(&result, &retained, &events, 2)?;
        let assessed = assess_sql(&p, &inputs[0], &[])?;
        assert_eq!(assessed.requests[0].event_at, second);
        assert_eq!(assessed.observation.event_time_nanos, Some(ns));
        ids.push(assessed.observation.id.clone());
        projection["events"][0]["event_time_nanos"] = json!(ns + 1);
        projection["events"][0]["event_time_micros"] = json!((ns + 1) / 1000);
        let bytes = encode(&projection)?;
        let drifted = RetainedSqlEvents::admit(&bytes, &enrichr::digest(&bytes))?;
        assert!(
            binding
                .assessment_inputs(&result, &retained, &drifted, 2)
                .is_err()
        );
    }
    assert_ne!(ids[0], ids[1]);
    let rules = "title: input\nid: selected\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n---\ntitle: repeated\nid: repeated\ncorrelation: {type: event_count, rules: [selected], group-by: [E], timespan: 5s, condition: {gte: 2}}\n";
    let p = Package::admit(&encode(
        &json!({"format":"detectr.package/2","id":"evidence","revision":"1","mode":"sql","rules":rules,"checks":[{"rule_id":"repeated","role":"asset_criticality","source":"asset","subject_field":"E","max_age":5}]}),
    )?)?;
    source["window"] = json!({"unit":"nanoseconds","from":0,"to":5_000_000_000_i64,"as_of":4_999_999_999_i64,"history":5_000_000_000_i64,"scan_from":-5_000_000_000_i64});
    let config = rsigma_antalya_runner::deployment::DeploymentConfig {
        tenant: "acme".into(),
        stream: "evidence".into(),
        release: p.pin().into(),
        rule_id: "repeated".into(),
        compiler: [7; 32],
        origin: 0,
        cadence: 5_000_000,
        allowed_lateness: 0,
        page_limit: 1,
        session_history: None,
    };
    let (binding, result, retained) = execute_evidence(
        &mut runner,
        detectr::prepare_sql_evidence(&p, &source, config)?,
        &endpoint,
    )
    .await?;
    let output = binding.decode(&result, &retained)?;
    let value: Value = enrichr::decode(&encode(&output)?)?;
    assert_eq!(value["occurrences"][0]["contributions"]["version"], 2);
    let events = encode(
        &json!({"format":"detectr.sql-events/2","source_sha256":value["receipt"]["source_sha256"],
        "tenant":"acme","dataset":"precise","events":[{"id":"before","event_time_micros":1_999_999,"event_time_nanos":1_999_999_999,"fields":{"E":"a"}},
        {"id":"at","event_time_micros":2_000_000,"event_time_nanos":2_000_000_000,"fields":{"E":"a"}}]}),
    )?;
    let events = RetainedSqlEvents::admit(&events, &enrichr::digest(&events))?;
    let inputs = output.assessment_inputs(&p, &events, 5)?;
    assert_eq!(inputs.len(), 1);
    let bytes = encode(&inputs[0])?;
    let resumed =
        detectr::SqlCorrelationAssessmentInput::restore(&bytes, &enrichr::digest(&bytes))?;
    let assessed = detectr::assess_sql_correlation(&p, &resumed, &[])?;
    assert_eq!(assessed.observation.event_time_nanos, Some(4_999_999_999));
    let mut seconds = assessed
        .requests
        .iter()
        .map(|r| r.event_at)
        .collect::<Vec<_>>();
    seconds.sort();
    assert_eq!(seconds, [1, 2]);
    Ok(())
}
