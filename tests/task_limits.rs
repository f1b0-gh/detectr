use detectr::{
    Batch, Error, Package, RetainedStreamEvents, RetainedStreamReceipt, StreamAssessmentInput,
    StreamTask, evaluate, run_stream,
};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};

fn package(stateful: bool) -> Result<Package, Error> {
    let mut rules = "title: Base\nid: base\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n".to_owned();
    if stateful {
        rules.push_str("---\ntitle: Count\nid: count\ncorrelation:\n  type: event_count\n  rules: [base]\n  group-by: [host]\n  timespan: 1s\n  condition: {gte: 1}\n");
    }
    Package::admit(&encode(
        &json!({"format":if stateful {"detectr.package/2"} else {"detectr.package/1"},
        "id":"limits","revision":"1","mode":"streaming","checks":[],"rules":rules}),
    )?)
}
fn batch_doc(count: usize) -> Value {
    json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":5000,
        "events":(0..count).map(|i| json!({"id":format!("event-{i}"),"at":i+1,
            "logsource":{"product":"network","category":"connection","service":null},"fields":{"E":"a","host":"asset"}})).collect::<Vec<_>>()})
}
fn batch(value: &Value) -> Result<Batch, Error> {
    Ok(decode(&encode(value)?)?)
}

#[test]
fn default_wire_and_256_limit_stay_unchanged() -> Result<(), Error> {
    let doc = batch_doc(256);
    assert_eq!(decode::<Value>(&encode(&batch(&doc)?)?)?, doc);
    let p = package(false)?;
    let receipt = evaluate(&p, &batch(&doc)?)?;
    assert!(decode::<Value>(&encode(&receipt)?)?.get("limits").is_none());
    assert!(evaluate(&p, &batch(&batch_doc(257))?).is_err());
    Ok(())
}

#[test]
fn host_limits_admit_larger_batches_and_bound_results_independently() -> Result<(), Error> {
    let p = package(false)?;
    let mut doc = batch_doc(308);
    doc["limits"] = json!({"max_events":512,"max_matches":512});
    let b = batch(&doc)?;
    let receipt = evaluate(&p, &b)?;
    assert_eq!(receipt.matches.len(), 308);
    assert_eq!(
        decode::<Value>(&encode(&receipt)?)?["limits"],
        doc["limits"]
    );
    let input = detectr::MatchAssessmentInput::prepare(&p, &b, &receipt.matches[307])?;
    let bytes = encode(&input)?;
    detectr::MatchAssessmentInput::restore(&bytes, &digest(&bytes))?;
    doc["limits"]["max_matches"] = json!(307);
    assert!(evaluate(&p, &batch(&doc)?).is_err());
    for event in doc["events"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Batch))?
    {
        event["fields"]["E"] = json!("not-selected");
    }
    let zero = evaluate(&p, &batch(&doc)?)?;
    assert_eq!(zero.processed, 308);
    assert!(zero.matches.is_empty());
    Ok(())
}

#[test]
fn invalid_budgets_and_late_invalid_events_never_escape_as_receipts() -> Result<(), Error> {
    let p = package(false)?;
    for limits in [
        json!({"max_events":0,"max_matches":256}),
        json!({"max_events":4097,"max_matches":256}),
        json!({"max_events":256,"max_matches":0}),
        json!({"max_events":256,"max_matches":4097}),
        json!({"max_events":512}),
        json!({"max_events":512,"max_matches":512,"unknown":1}),
    ] {
        let mut doc = batch_doc(0);
        doc["limits"] = limits;
        assert!(batch(&doc).and_then(|b| evaluate(&p, &b)).is_err());
    }
    let mut doc = batch_doc(308);
    doc["limits"] = json!({"max_events":512,"max_matches":512});
    doc["events"][307]["id"] = json!("event-0");
    assert!(evaluate(&p, &batch(&doc)?).is_err());
    Ok(())
}

#[test]
fn selected_event_budget_and_hard_ceiling_are_exact() -> Result<(), Error> {
    let p = package(false)?;
    let mut doc = batch_doc(4096);
    doc["limits"] = json!({"max_events":4096,"max_matches":4096});
    assert_eq!(evaluate(&p, &batch(&doc)?)?.matches.len(), 4096);
    doc["limits"]["max_events"] = json!(4095);
    assert!(evaluate(&p, &batch(&doc)?).is_err());
    let mut small = batch_doc(2);
    small["limits"] = json!({"max_events":1,"max_matches":2});
    assert!(evaluate(&p, &batch(&small)?).is_err());
    Ok(())
}

#[test]
fn raised_counts_cannot_return_a_receipt_larger_than_the_artifact_bound() -> Result<(), Error> {
    let rule = "r".repeat(250);
    let rules = format!(
        "title: Wide receipt\nid: {rule}\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{E: a}}, condition: sel}}\n"
    );
    let p = Package::admit(&encode(
        &json!({"format":"detectr.package/1","id":"wide","revision":"1","mode":"streaming","checks":[],"rules":rules}),
    )?)?;
    let mut doc = batch_doc(4096);
    doc["limits"] = json!({"max_events":4096,"max_matches":4096});
    for (i, event) in doc["events"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Batch))?
        .iter_mut()
        .enumerate()
    {
        event["id"] = json!(format!("{}-{i:04}", "e".repeat(245)));
    }
    let b = batch(&doc)?;
    b.validate()?;
    assert!(encode(&b)?.len() < detectr::limits::ARTIFACT_BYTES);
    assert!(evaluate(&p, &b).is_err());
    Ok(())
}

#[test]
fn larger_stream_receipts_and_assessments_restore_with_retained_limits() -> Result<(), Error> {
    let p = package(true)?;
    let mut b = batch_doc(308);
    b["limits"] = json!({"max_events":512,"max_matches":512});
    let doc = json!({"format":"detectr.stream-task/1","stream_id":"limits","from_offset":0,
        "predecessor_sha256":null,"watermark":5000,"batch":b});
    let task: StreamTask = decode(&encode(&doc)?)?;
    let result = run_stream(&p, &task, None)?;
    assert_eq!(result.receipt.processed, 308);
    assert_eq!(result.receipt.matches.len(), 308);
    let bytes = encode(&result.receipt)?;
    let retained = RetainedStreamReceipt::admit(&bytes, &digest(&bytes))?;
    let events = encode(
        &json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"limits","events":b["events"]}),
    )?;
    let events = RetainedStreamEvents::admit(&events, &digest(&events))?;
    let inputs = retained.assessment_inputs(&p, &events)?;
    assert_eq!(inputs.len(), 308);
    for input in inputs {
        let bytes = encode(&input)?;
        StreamAssessmentInput::restore(&bytes, &digest(&bytes))?;
    }
    let mut forged: Value = decode(&bytes)?;
    forged["limits"] = json!({"max_events":256,"max_matches":256});
    let bytes = encode(&forged)?;
    assert!(RetainedStreamReceipt::admit(&bytes, &digest(&bytes)).is_err());
    Ok(())
}

#[cfg(feature = "sql")]
#[test]
fn sql_retained_events_obey_host_limits_and_preserve_identity_checks() -> Result<(), Error> {
    let mut doc = json!({"format":"detectr.sql-events/1","source_sha256":"a".repeat(64),
        "tenant":"acme","dataset":"events","events":(0..308).map(|i| json!({"id":format!("e-{i}"),
            "event_time_micros":i,"fields":{}})).collect::<Vec<_>>()});
    let bytes = encode(&doc)?;
    assert!(detectr::RetainedSqlEvents::admit(&bytes, &digest(&bytes)).is_err());
    doc["limits"] = json!({"max_events":512,"max_matches":512});
    let bytes = encode(&doc)?;
    detectr::RetainedSqlEvents::admit(&bytes, &digest(&bytes))?;
    doc["events"][307]["id"] = json!("e-0");
    let bytes = encode(&doc)?;
    assert!(detectr::RetainedSqlEvents::admit(&bytes, &digest(&bytes)).is_err());
    Ok(())
}

#[cfg(feature = "sql")]
#[test]
fn sql_task_limits_are_retained_before_dispatch_without_changing_query_scope() -> Result<(), Error>
{
    let package = Package::admit(&encode(
        &json!({"format":"detectr.package/1","id":"limits-sql",
        "revision":"1","mode":"sql","checks":[],"rules":"title: Selected\nid: selected\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n"}),
    )?)?;
    let source = json!({"version":1,"source":{"dataset":"events-v1","tenant":"acme",
        "tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
        "database":"default","table":"fixture","version":{"kind":"sealed_hot","table_uuid":"00000000-0000-0000-0000-000000000001"},
        "columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","E":"String"}}]},
        "window":{"from":1000000,"to":2000000,"history":0,"scan_from":1000000,"as_of":1999999}});
    let task = detectr::prepare_sql(&package, &source)?
        .pop()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    let query = task.query().sql().to_owned();
    let limits = detectr::TaskLimits::new(512, 1024)?;
    let task = task.with_limits(limits);
    assert_eq!(task.limits(), limits);
    assert_eq!(task.query().sql(), query);
    let (_, binding) = task.authorize(
        antalya_rs::Endpoint::parse("https://localhost:8443")?,
        antalya_rs::AuthorizationContext {
            receipt_id: "fixture-grant".into(),
            expected_principal: "fixture".into(),
        },
        "fixture-run",
    )?;
    let descriptor: Value = decode(&encode(&binding.descriptor())?)?;
    assert_eq!(
        descriptor["limits"],
        json!({"max_events":512,"max_matches":1024})
    );
    assert_eq!(descriptor["source_sha256"], digest(&encode(&source)?));
    Ok(())
}
