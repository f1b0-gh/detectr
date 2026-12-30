use detectr::contracts::TimeError;
use detectr::{
    Batch, Error, Package, RetainedStreamEvents, RetainedStreamReceipt, StreamCheckpoint,
    StreamTask, evaluate, run_stream,
};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};

const DETECTION: &str = "title: Base\nid: base\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n";
const CORRELATION: &str = "---\ntitle: Count\nid: count\ncorrelation:\n  type: event_count\n  rules: [base]\n  group-by: [host]\n  timespan: 10s\n  condition: {gte: 2}\n";

fn package(stream: bool) -> Result<Package, Error> {
    let (format, rules) = if stream {
        ("detectr.package/2", format!("{DETECTION}{CORRELATION}"))
    } else {
        ("detectr.package/1", DETECTION.to_owned())
    };
    let checks = if stream {
        json!([])
    } else {
        json!([{"rule_id":"base","role":"asset_criticality","source":"cmdb","subject_field":"host","max_age":30}])
    };
    Package::admit(&encode(&json!({
        "format":format,"id":"counts","revision":"v1","mode":"streaming","checks":checks,"rules":rules
    }))?)
}

fn event(id: &str, at: u64) -> Value {
    json!({"id":id,"at":at,"logsource":{"product":"network","category":"connection"},"fields":{"E":"a","host":"asset"}})
}

fn task(events: Vec<Value>, watermark: u64, evaluated_at: u64) -> Result<StreamTask, Error> {
    Ok(decode(&encode(&json!({
        "format":"detectr.stream-task/2","stream_id":"logs-1","from_offset":0,
        "predecessor_sha256":null,"watermark":watermark,
        "batch":{"format":"detectr.batch/2","tenant":"acme","evaluated_at":evaluated_at,"events":events}
    }))?)?)
}

#[test]
fn stateless_native_matching_retains_nanoseconds_until_evidence_requests() -> Result<(), Error> {
    let package = package(false)?;
    let mut batch: Batch = task(vec![event("e1", 10_000_000_000)], 0, 11_000_000_000)?.batch;
    let receipt = evaluate(&package, &batch)?;
    assert_eq!(receipt.matches.len(), 1);
    assert_eq!(receipt.batch_sha256, digest(&encode(&batch)?));
    let assessment = detectr::assess(&package, &batch, &receipt.matches[0], &[])?;
    assert_eq!(assessment.requests.len(), 1);
    assert_eq!(assessment.requests[0].event_at, 10);
    assert_eq!(assessment.requests[0].evaluated_at, 11);
    batch.events[0].at += 1;
    batch.evaluated_at = batch.events[0].at;
    let exact = evaluate(&package, &batch)?;
    assert_ne!(exact.batch_sha256, receipt.batch_sha256);
    let input = detectr::MatchAssessmentInput::prepare(&package, &batch, &exact.matches[0])?;
    let bytes = encode(&input)?;
    let document: Value = decode(&bytes)?;
    assert_eq!(document["event"]["at"], 10_000_000_001_u64);
    assert_eq!(document["evaluated_at"], 10_000_000_001_u64);
    let restored = detectr::MatchAssessmentInput::restore(&bytes, &digest(&bytes))?;
    let requests = restored.assess(&package, &[])?.requests;
    assert_eq!((requests[0].event_at, requests[0].evaluated_at), (10, 10));
    let bytes = encode(&exact)?;
    let rows = detectr::finding_publications(&bytes, &digest(&bytes), &batch)?;
    assert_eq!(rows[0]["observed_at"], "1970-01-01T00:00:10.000000001Z");
    assert!(detectr::assess(&package, &batch, &receipt.matches[0], &[]).is_err());
    batch.evaluated_at = 10_000_000_000;
    assert!(matches!(
        evaluate(&package, &batch),
        Err(Error::Time(TimeError::Future))
    ));
    batch.events[0].at = 10_000_000_000;
    batch.events[0]
        .fields
        .insert("detectr.timestamp_ns".into(), json!(9_999_999_999u64));
    assert!(evaluate(&package, &batch).is_err());
    Ok(())
}

#[test]
fn strict_stream_refuses_fractional_event_time_watermark_and_cutoff() -> Result<(), Error> {
    let package = package(true)?;
    for task in [
        task(
            vec![event("e1", 10_000_000_001)],
            11_000_000_000,
            11_000_000_000,
        )?,
        task(
            vec![event("e1", 10_000_000_000)],
            10_000_000_001,
            11_000_000_000,
        )?,
        task(
            vec![event("e1", 10_000_000_000)],
            10_000_000_000,
            11_000_000_001,
        )?,
    ] {
        assert!(matches!(
            run_stream(&package, &task, None),
            Err(Error::Time(TimeError::PrecisionLoss))
        ));
    }
    Ok(())
}

#[test]
fn strict_stream_accepts_exact_engine_times_and_resumes_from_its_checkpoint() -> Result<(), Error> {
    let package = package(true)?;
    let first_task = task(
        vec![event("e1", 10_000_000_000)],
        10_000_000_000,
        20_000_000_000,
    )?;
    let first = run_stream(&package, &first_task, None)?;
    assert!(first.receipt.matches.is_empty());
    assert_eq!(first.receipt.task_sha256, digest(&encode(&first_task)?));
    let bytes = encode(&first.checkpoint)?;
    let checkpoint = StreamCheckpoint::restore(&bytes, &first.receipt.checkpoint_sha256)?;
    let mut next = task(
        vec![event("e2", 20_000_000_000)],
        20_000_000_000,
        20_000_000_000,
    )?;
    next.from_offset = 1;
    next.predecessor_sha256 = Some(checkpoint.pin().into());
    let second = run_stream(&package, &next, Some(&checkpoint))?;
    assert_eq!(second.receipt.matches.len(), 1);
    let hit = &second.receipt.matches[0];
    assert_eq!((hit.rule_id.as_str(), hit.at), ("count", 20));
    assert_eq!(second.receipt.watermark, 20);
    assert_eq!(second.receipt.evaluated_at, 20);
    assert_eq!(
        encode(&second)?,
        encode(&run_stream(&package, &next, Some(&checkpoint))?)?
    );
    let receipt_bytes = encode(&second.receipt)?;
    let receipt = RetainedStreamReceipt::admit(&receipt_bytes, &digest(&receipt_bytes))?;
    let events_bytes = encode(
        &json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"logs-1",
        "events":[event("e1", 10),event("e2", 20)]}),
    )?;
    let events = RetainedStreamEvents::admit(&events_bytes, &digest(&events_bytes))?;
    assert_eq!(receipt.assessment_inputs(&package, &events)?.len(), 1);
    next.batch.events[0].at = 9_000_000_000;
    assert!(run_stream(&package, &next, Some(&checkpoint)).is_err());
    assert_eq!(encode(&checkpoint)?, bytes);
    Ok(())
}

#[test]
fn strict_stream_checks_order_at_an_exact_watermark() -> Result<(), Error> {
    let package = package(true)?;
    let mut task = task(
        vec![event("b", 10_000_000_000), event("a", 10_000_000_000)],
        10_000_000_000,
        10_000_000_000,
    )?;
    assert!(matches!(
        run_stream(&package, &task, None),
        Err(Error::Contract(detectr::Violation::Event))
    ));
    task.batch.events.reverse();
    assert_eq!(run_stream(&package, &task, None)?.receipt.matches.len(), 1);
    Ok(())
}

#[test]
fn strict_checkpoint_refuses_watermark_outside_its_nanosecond_domain() -> Result<(), Error> {
    let package = package(true)?;
    let task = task(vec![], 0, 0)?;
    let result = run_stream(&package, &task, None)?;
    let mut checkpoint: Value = decode(&encode(&result.checkpoint)?)?;
    checkpoint["watermark"] = json!(9_223_372_037u64);
    let bytes = encode(&checkpoint)?;
    assert!(matches!(
        StreamCheckpoint::restore(&bytes, &digest(&bytes)),
        Err(Error::Contract(detectr::Violation::Source))
    ));
    Ok(())
}

#[test]
fn legacy_checkpoint_replay_keeps_seconds_and_cannot_change_precision_profile() -> Result<(), Error>
{
    let package = package(true)?;
    let legacy_task = |id, at| -> Result<StreamTask, Error> {
        let mut task = task(vec![event(id, at)], at, at)?;
        task.format = "detectr.stream-task/1".into();
        task.batch.format = "detectr.batch/1".into();
        Ok(task)
    };
    let first = run_stream(&package, &legacy_task("e1", 10)?, None)?;
    let bytes = encode(&first.checkpoint)?;
    assert_eq!(
        decode::<Value>(&bytes)?["state_profile"],
        "detectr.stream/1-rsigma-snapshot/8"
    );
    let checkpoint = StreamCheckpoint::restore(&bytes, &first.receipt.checkpoint_sha256)?;
    let mut next = legacy_task("e2", 20)?;
    next.from_offset = 1;
    next.predecessor_sha256 = Some(checkpoint.pin().into());
    assert_eq!(
        run_stream(&package, &next, Some(&checkpoint))?
            .receipt
            .matches
            .len(),
        1
    );
    next.format = "detectr.stream-task/2".into();
    next.batch.format = "detectr.batch/2".into();
    next.batch.events[0].at = 20_000_000_000;
    next.batch.evaluated_at = 20_000_000_000;
    next.watermark = 20_000_000_000;
    assert!(matches!(
        run_stream(&package, &next, Some(&checkpoint)),
        Err(Error::Contract(detectr::Violation::Source))
    ));
    Ok(())
}
