use detectr::{
    Error, Package, RetainedStreamEvents, RetainedStreamReceipt, Status, StreamAssessmentInput,
    StreamTask, assess_stream, run_stream,
};
use enrichr::{Fact, Record, Resolution, Snapshot, decode, digest, encode, resolve};
use serde_json::{Value, json};

fn package_doc() -> Value {
    json!({"format":"detectr.package/2","id":"network","revision":"1","mode":"streaming",
        "rules":"title: Connection\nid: base\nlogsource: {product: network, category: connection}\ndetection: {sel: {action: blocked}, condition: sel}\n---\ntitle: Repeated\nid: count\ncorrelation:\n  type: event_count\n  rules: [base]\n  group-by: [host]\n  timespan: 10s\n  condition: {gte: 2}\n",
        "checks":[{"rule_id":"count","role":"asset_criticality","source":"cmdb","subject_field":"host","max_age":50}]})
}
fn event(id: &str, at: u64) -> Value {
    json!({"id":id,"at":at,"logsource":{"product":"network","category":"connection"},"fields":{"action":"blocked","host":"asset"}})
}
fn task(events: Vec<Value>, offset: u64, predecessor: Option<&str>) -> Result<StreamTask, Error> {
    Ok(decode(&encode(
        &json!({"format":"detectr.stream-task/1","stream_id":"network-1","from_offset":offset,"predecessor_sha256":predecessor,"watermark":11,"batch":{"format":"detectr.batch/1","tenant":"acme","evaluated_at":20,"events":events}}),
    )?)?)
}
fn fixture() -> Result<(Package, Vec<u8>, Value), Error> {
    let p = Package::admit(&encode(&package_doc())?)?;
    let mut first = task(vec![event("e1", 10)], 0, None)?;
    first.watermark = 10;
    let first = run_stream(&p, &first, None)?;
    let second = run_stream(
        &p,
        &task(vec![event("e2", 11)], 1, Some(first.checkpoint.pin()))?,
        Some(&first.checkpoint),
    )?;
    let events = json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"network-1","events":[event("e1",10),event("e2",11)]});
    Ok((p, encode(&second.receipt)?, events))
}
fn bind(p: &Package, receipt: &[u8], events: &Value) -> Result<Vec<StreamAssessmentInput>, Error> {
    let r = RetainedStreamReceipt::admit(receipt, &digest(receipt))?;
    let bytes = encode(events)?;
    r.assessment_inputs(p, &RetainedStreamEvents::admit(&bytes, &digest(&bytes))?)
}
fn resolution(q: &enrichr::Request) -> Result<Resolution, Error> {
    Ok(resolve(
        q,
        &Snapshot {
            format: "enrichr.snapshot/1".into(),
            source: q.source.clone(),
            revision: "1".into(),
            records: vec![Record {
                id: format!("fact-{}", q.event_at),
                tenant: q.tenant.clone(),
                subject: q.subject.clone(),
                role: q.role,
                value: Fact::Criticality(3),
                observed_at: 10,
                retrieved_at: 10,
                applies_from: 0,
                applies_until: 30,
                expires_at: 40,
            }],
        },
    )?)
}

#[test]
fn correlation_assessment_preserves_both_events_and_original_cutoff() -> Result<(), Error> {
    let (p, receipt, events) = fixture()?;
    let inputs = bind(&p, &receipt, &events)?;
    assert_eq!(inputs.len(), 1);
    let first = assess_stream(&p, &inputs[0], &[])?;
    assert_eq!(first.status, Status::NeedsEvidence);
    assert_eq!(
        first
            .requests
            .iter()
            .map(|q| q.event_at)
            .collect::<Vec<_>>(),
        vec![10, 11]
    );
    assert!(first.requests.iter().all(|q| q.evaluated_at == 20));
    let receipt_value: Value = decode(&receipt)?;
    assert_eq!(
        first.observation.matched.id,
        receipt_value["matches"][0]["id"]
    );
    assert_eq!(first.observation.receipt_sha256, digest(&receipt));
    let evidence = first
        .requests
        .iter()
        .map(resolution)
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = encode(&inputs[0])?;
    let restored = StreamAssessmentInput::restore(&bytes, &digest(&bytes))?;
    let result = assess_stream(&p, &restored, &evidence)?;
    assert_eq!(result.status, Status::Escalate);
    assert!(result.requests.is_empty());
    assert_eq!(result.evidence.len(), 2);
    assert_eq!(
        encode(&result)?,
        encode(&assess_stream(&p, &inputs[0], &evidence)?)?
    );
    Ok(())
}

#[test]
fn binding_refuses_missing_or_substituted_events_and_scope() -> Result<(), Error> {
    let (p, receipt, events) = fixture()?;
    for (pointer, replacement) in [
        ("/tenant", json!("other")),
        ("/stream_id", json!("other")),
        ("/events/0/at", json!(9)),
        ("/events/1/fields/host", json!("substituted")),
        ("/events", json!([event("e2", 11)])),
        ("/events/1/id", json!("e1")),
    ] {
        let mut wrong = events.clone();
        *wrong
            .pointer_mut(pointer)
            .ok_or(Error::Contract(detectr::Violation::Event))? = replacement;
        assert!(bind(&p, &receipt, &wrong).is_err(), "{pointer}");
    }
    assert!(RetainedStreamReceipt::admit(&receipt, &"0".repeat(64)).is_err());
    let bytes = encode(&events)?;
    assert!(RetainedStreamEvents::admit(&bytes, &"0".repeat(64)).is_err());
    let mut different = package_doc();
    different["revision"] = json!("2");
    assert!(bind(&Package::admit(&encode(&different)?)?, &receipt, &events).is_err());
    Ok(())
}

#[test]
fn evidence_is_scoped_to_every_original_event_and_uncertainty_survives() -> Result<(), Error> {
    let (p, receipt, events) = fixture()?;
    let inputs = bind(&p, &receipt, &events)?;
    let initial = assess_stream(&p, &inputs[0], &[])?;
    let one = resolution(&initial.requests[0])?;
    let partial = assess_stream(&p, &inputs[0], std::slice::from_ref(&one))?;
    assert_eq!(partial.status, Status::NeedsEvidence);
    assert_eq!(partial.requests[0].event_at, 11);
    assert!(assess_stream(&p, &inputs[0], &[one.clone(), one.clone()]).is_err());
    let mut wrong = one.clone();
    wrong.request.event_at = 9;
    assert!(assess_stream(&p, &inputs[0], &[wrong]).is_err());
    let mut second = resolution(&initial.requests[1])?;
    second.status = enrichr::Status::NotFound;
    second.records.clear();
    second.refresh_at = None;
    assert_eq!(
        assess_stream(&p, &inputs[0], &[one, second])?.status,
        Status::Inconclusive
    );
    let bytes = encode(&inputs[0])?;
    let mut altered: Value = decode(&bytes)?;
    altered["evaluated_at"] = json!(21);
    assert!(StreamAssessmentInput::restore(&encode(&altered)?, &digest(&bytes)).is_err());
    Ok(())
}

#[test]
fn missing_subjects_are_labelled_with_the_referenced_event() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["checks"][0]["subject_field"] = json!("asset.id");
    let p = Package::admit(&encode(&doc)?)?;
    let result = run_stream(
        &p,
        &task(vec![event("e1", 10), event("e2", 11)], 0, None)?,
        None,
    )?;
    let events = json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"network-1","events":[event("e1",10),event("e2",11)]});
    let inputs = bind(&p, &encode(&result.receipt)?, &events)?;
    let assessed = assess_stream(&p, &inputs[0], &[])?;
    assert_eq!(assessed.status, Status::Inconclusive);
    assert_eq!(assessed.missing_subjects.len(), 2);
    assert_eq!(assessed.missing_subjects[0].event_id, "e1");
    assert_eq!(assessed.missing_subjects[1].event_id, "e2");
    Ok(())
}

#[test]
fn identical_requests_deduplicate_without_losing_reference_multiplicity() -> Result<(), Error> {
    let mut doc = package_doc();
    let yaml = doc["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    doc["rules"] = json!(format!(
        "{}---\ntitle: Another\nid: another\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{action: blocked}}, condition: sel}}\n",
        yaml.replace("rules: [base]", "rules: [base, another]")
    ));
    let p = Package::admit(&encode(&doc)?)?;
    let result = run_stream(&p, &task(vec![event("e1", 10)], 0, None)?, None)?;
    let events = json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"network-1","events":[event("e1",10)]});
    let inputs = bind(&p, &encode(&result.receipt)?, &events)?;
    assert_eq!(inputs.len(), 1);
    let assessed = assess_stream(&p, &inputs[0], &[])?;
    assert_eq!(assessed.requests.len(), 1);
    assert_eq!(
        assessed
            .observation
            .matched
            .correlation
            .as_ref()
            .ok_or(Error::Contract(detectr::Violation::Evidence))?
            .matching_events
            .len(),
        2
    );
    Ok(())
}

#[test]
fn zero_receipt_binds_without_inventing_assessments() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc())?)?;
    let result = run_stream(&p, &task(vec![event("e1", 10)], 0, None)?, None)?;
    let events = json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"network-1","events":[]});
    assert!(bind(&p, &encode(&result.receipt)?, &events)?.is_empty());
    Ok(())
}

#[test]
fn aggregate_request_limit_is_exact_and_does_not_affect_checkpoint_progress() -> Result<(), Error> {
    for count in [256usize, 257] {
        let mut doc = package_doc();
        doc["checks"][0]["subject_field"] = json!("asset.id");
        doc["rules"] = json!(
            doc["rules"]
                .as_str()
                .ok_or(Error::Contract(detectr::Violation::Rules))?
                .replace("gte: 2", &format!("gte: {count}"))
        );
        let p = Package::admit(&encode(&doc)?)?;
        let events: Vec<_> = (0..count)
            .map(|i| {
                let mut e = event(&format!("e{i:04}"), if i + 1 == count { 11 } else { 10 });
                e["fields"]["asset.id"] = json!(format!("asset-{i}"));
                e
            })
            .collect();
        let mut first = task(events[..count - 1].to_vec(), 0, None)?;
        first.watermark = 10;
        let first = run_stream(&p, &first, None)?;
        let last = run_stream(
            &p,
            &task(
                vec![events[count - 1].clone()],
                (count - 1) as u64,
                Some(first.checkpoint.pin()),
            )?,
            Some(&first.checkpoint),
        )?;
        let checkpoint = encode(&last.checkpoint)?;
        let projection = json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"network-1","events":events});
        let inputs = bind(&p, &encode(&last.receipt)?, &projection)?;
        assert_eq!(inputs.len(), 1);
        let assessed = assess_stream(&p, &inputs[0], &[]);
        if count == 256 {
            assert_eq!(assessed?.requests.len(), 256);
        } else {
            assert!(assessed.is_err());
        }
        assert_eq!(checkpoint, encode(&last.checkpoint)?);
    }
    Ok(())
}

#[test]
fn stale_conflicting_and_forged_replies_do_not_become_success() -> Result<(), Error> {
    let (p, receipt, events) = fixture()?;
    let inputs = bind(&p, &receipt, &events)?;
    let first = assess_stream(&p, &inputs[0], &[])?;
    let good = resolution(&first.requests[0])?;
    let mut record = resolution(&first.requests[1])?.records.remove(0);
    record.expires_at = 15;
    let mut snapshot = Snapshot {
        format: "enrichr.snapshot/1".into(),
        source: "cmdb".into(),
        revision: "2".into(),
        records: vec![record],
    };
    let stale = resolve(&first.requests[1], &snapshot)?;
    assert_eq!(stale.status, enrichr::Status::Stale);
    assert_eq!(
        assess_stream(&p, &inputs[0], &[good.clone(), stale])?.status,
        Status::Inconclusive
    );
    snapshot.records[0].expires_at = 40;
    let mut conflict = snapshot.records[0].clone();
    conflict.id = "conflict".into();
    conflict.value = Fact::Criticality(5);
    snapshot.records.push(conflict);
    let mut conflicted = resolve(&first.requests[1], &snapshot)?;
    assert_eq!(conflicted.status, enrichr::Status::Conflict);
    assert_eq!(
        assess_stream(&p, &inputs[0], &[good.clone(), conflicted.clone()])?.status,
        Status::Inconclusive
    );
    conflicted.status = enrichr::Status::Available;
    assert!(assess_stream(&p, &inputs[0], &[good, conflicted]).is_err());
    Ok(())
}

#[test]
fn standalone_detections_use_the_same_bridge() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["rules"] = json!(
        doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?
            .split("---")
            .next()
            .ok_or(Error::Contract(detectr::Violation::Rules))?
    );
    doc["checks"][0]["rule_id"] = json!("base");
    let p = Package::admit(&encode(&doc)?)?;
    let result = run_stream(&p, &task(vec![event("e1", 10)], 0, None)?, None)?;
    let events = json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"network-1","events":[event("e1",10)]});
    let inputs = bind(&p, &encode(&result.receipt)?, &events)?;
    let assessed = assess_stream(&p, &inputs[0], &[])?;
    assert!(assessed.observation.matched.correlation.is_none());
    assert_eq!(assessed.requests.len(), 1);
    Ok(())
}

#[test]
fn aggregate_prepared_inputs_accept_the_exact_byte_limit() -> Result<(), Error> {
    let (p, receipt, mut events) = fixture()?;
    for i in 0..8 {
        events["events"][0]["fields"][format!("padding{i}")] = json!("");
    }
    let initial = bind(&p, &receipt, &events)?;
    let mut remaining = enrichr::MAX_BYTES - encode(&initial)?.len();
    for i in 0..8 {
        let length = remaining.min(262_144);
        events["events"][0]["fields"][format!("padding{i}")] = json!("x".repeat(length));
        remaining -= length;
    }
    assert_eq!(remaining, 0);
    let inputs = bind(&p, &receipt, &events)?;
    assert_eq!(encode(&inputs)?.len(), enrichr::MAX_BYTES);
    let bytes = encode(&inputs[0])?;
    StreamAssessmentInput::restore(&bytes, &digest(&bytes))?;
    events["events"][0]["fields"]["extra"] = json!("x");
    assert!(bind(&p, &receipt, &events).is_err());
    Ok(())
}

#[test]
fn oversized_restore_is_rejected_before_digest_work() {
    let oversized = vec![b' '; enrichr::MAX_BYTES + 1];
    assert!(matches!(
        StreamAssessmentInput::restore(&oversized, "bad-pin"),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
}

#[test]
fn available_evidence_can_expire_before_its_selected_record() -> Result<(), Error> {
    let (p, receipt, events) = fixture()?;
    let inputs = bind(&p, &receipt, &events)?;
    let initial = assess_stream(&p, &inputs[0], &[])?;
    let other = resolution(&initial.requests[1])?;
    let q = &initial.requests[0];
    let a = resolution(q)?.records.remove(0);
    let b = Record {
        id: "later".into(),
        retrieved_at: 25,
        ..a.clone()
    };
    let snapshot = Snapshot {
        format: "enrichr.snapshot/1".into(),
        source: q.source.clone(),
        revision: "2".into(),
        records: vec![a, b],
    };
    let mut answer = resolve(q, &snapshot)?;
    assert_eq!(answer.refresh_at, Some(25));
    assess_stream(&p, &inputs[0], &[answer.clone(), other.clone()])?;
    for invalid in [Some(q.evaluated_at), Some(41), None] {
        answer.refresh_at = invalid;
        assert!(assess_stream(&p, &inputs[0], &[answer.clone(), other.clone()]).is_err());
    }
    Ok(())
}

#[test]
fn nanosecond_receipt_restores_exact_contributors_and_floors_only_enrichr_requests()
-> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc())?)?;
    let times = [10_999_999_999_u64, 11_000_000_000];
    let events = vec![event("e1", times[0]), event("e2", times[1])];
    let mut task = task(events.clone(), 0, None)?;
    task.format = "detectr.stream-task/3".into();
    task.batch.format = "detectr.batch/2".into();
    task.batch.evaluated_at = 20_999_999_999;
    task.watermark = times[1];
    let result = run_stream(&p, &task, None)?;
    let bytes = encode(&result.receipt)?;
    let mut projection = json!({"format":"detectr.stream-events/2","stream_id":"network-1","tenant":"acme","events":events});
    let inputs = bind(&p, &bytes, &projection)?;
    assert_eq!(inputs.len(), 1);
    let doc = encode(&inputs[0])?;
    let mut invalid: Value = decode(&doc)?;
    invalid["evaluated_at"] = json!(times[1] - 1);
    let invalid = encode(&invalid)?;
    assert!(StreamAssessmentInput::restore(&invalid, &digest(&invalid)).is_err());
    let restored = StreamAssessmentInput::restore(&doc, &digest(&doc))?;
    let assessed = assess_stream(&p, &restored, &[])?;
    assert_eq!(assessed.observation.event_time_nanos, Some(times[1]));
    assert_eq!(
        assessed.observation.matched.id,
        result.receipt.matches[0].id
    );
    let correlation = assessed
        .observation
        .matched
        .correlation
        .as_ref()
        .ok_or(Error::Contract(detectr::Violation::Evidence))?;
    assert_eq!(
        correlation
            .matching_events
            .iter()
            .map(|e| e.at)
            .collect::<Vec<_>>(),
        times
    );
    assert_eq!(
        assessed
            .requests
            .iter()
            .map(|r| (r.event_at, r.evaluated_at))
            .collect::<Vec<_>>(),
        [(10, 20), (11, 20)]
    );
    projection["events"][0]["at"] = json!(times[0] - 1);
    assert!(bind(&p, &bytes, &projection).is_err());
    projection["format"] = json!("detectr.stream-events/1");
    assert!(bind(&p, &bytes, &projection).is_err());
    Ok(())
}

#[test]
fn one_nanosecond_past_the_loss_window_restores_assessment() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"] = json!({"max_groups":1,"on_capacity":"evict_oldest"});
    let p = Package::admit(&encode(&doc)?)?;
    let mut first = event("a", 1);
    first["fields"]["host"] = json!("old");
    let mut initial = task(vec![first, event("b", 2)], 0, None)?;
    initial.format = StreamTask::NANOSECOND_FORMAT.into();
    initial.batch.format = "detectr.batch/2".into();
    initial.batch.evaluated_at = 11;
    let burst = run_stream(&p, &initial, None)?;
    let mut idle = task(vec![], 2, Some(burst.checkpoint.pin()))?;
    idle.format = initial.format.clone();
    idle.batch.format = initial.batch.format.clone();
    idle.watermark = 10_000_000_002;
    idle.batch.evaluated_at = idle.watermark;
    let boundary = run_stream(&p, &idle, Some(&burst.checkpoint))?;
    assert!(boundary.receipt.degraded.is_some());
    let events = vec![
        event("c", idle.watermark + 1),
        event("d", idle.watermark + 2),
    ];
    let mut next = task(events.clone(), 2, Some(boundary.checkpoint.pin()))?;
    next.format = initial.format;
    next.batch.format = initial.batch.format;
    next.watermark = idle.watermark + 2;
    next.batch.evaluated_at = next.watermark;
    let recovered = run_stream(&p, &next, Some(&boundary.checkpoint))?;
    assert_eq!(recovered.receipt.format, "detectr.stream-receipt/2");
    let projection = json!({"format":"detectr.stream-events/2","stream_id":"network-1","tenant":"acme","events":events});
    let inputs = bind(&p, &encode(&recovered.receipt)?, &projection)?;
    assert_eq!(inputs.len(), 1);
    assert_eq!(assess_stream(&p, &inputs[0], &[])?.requests.len(), 1);
    Ok(())
}

#[test]
fn loss_only_withholds_the_affected_rule_from_assessment_and_decision() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["checks"] = json!([]);
    let extra = r#"---
title: Other inputs
id: noisy-base
logsource: {product: network, category: connection}
detection: {sel: {action: noise}, condition: sel}
---
title: Other count
id: noisy
correlation:
  type: event_count
  rules: [noisy-base]
  group-by: [host]
  timespan: 4s
  condition: {gte: 2}
"#;
    let rules = doc["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    doc["rules"] = json!(format!("{rules}{extra}"));
    doc["stream"] =
        json!({"on_capacity":"evict_oldest","max_entries_per_group":2,"suppress_seconds":2});
    let package = Package::admit(&encode(&doc)?)?;
    let mut noise = [event("a", 5), event("b", 6), event("c", 7)];
    for row in &mut noise {
        row["fields"]["action"] = json!("noise");
    }
    let clean = [event("d", 10), event("e", 11)];
    let events = noise.into_iter().chain(clean.clone()).collect();
    let result = run_stream(&package, &task(events, 0, None)?, None)?;
    assert_eq!(result.receipt.matches.len(), 2);
    assert_eq!(
        result.receipt.degraded_rules.iter().collect::<Vec<_>>(),
        ["noisy"]
    );
    let receipt = encode(&result.receipt)?;
    let projection = json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"network-1","events":clean});
    let inputs = bind(&package, &receipt, &projection)?;
    assert_eq!(inputs.len(), 1);
    let assessment = assess_stream(&package, &inputs[0], &[])?;
    assert_eq!(assessment.observation.matched.rule_id, "count");
    assert_eq!(assessment.observation.receipt_sha256, digest(&receipt));
    let bytes = encode(&json!({
        "format":"detectr.decision-policy/1","id":"route","revision":"1","package_sha256":package.pin(),
        "rule_id":"count","profile":"escalate_only",
        "review":{"status":"reviewed","reviewer":"owner","reference":"review","reviewed_at":1,"valid_until":200}
    }))?;
    let policy = detectr::DecisionPolicy::admit(&package, &bytes, &digest(&bytes))?;
    let decision = detectr::decide_stream(&package, &inputs[0], &policy, &[])?;
    assert_eq!(
        decision.disposition(),
        detectr::DecisionDisposition::Escalate
    );
    for ids in [
        json!([]),
        json!(["base"]),
        json!(["unknown"]),
        json!(["noisy", "count"]),
    ] {
        let mut bad: Value = decode(&receipt)?;
        bad["degraded_rules"] = ids;
        assert!(bind(&package, &encode(&bad)?, &projection).is_err());
    }
    let cp = &result.checkpoint;
    let mut next = task(vec![], 5, Some(cp.pin()))?;
    next.watermark = 12;
    let recovered = run_stream(&package, &next, Some(cp))?;
    assert!(recovered.receipt.degraded.is_none());
    Ok(())
}
