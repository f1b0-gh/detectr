use detectr::{Batch, Error, Package, StreamCheckpoint, StreamTask, evaluate, run_stream};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};

#[test]
fn cli_emits_a_zero_match_checkpoint_for_the_first_step() -> Result<(), Box<dyn std::error::Error>>
{
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_detectr"))
        .arg("stream")
        .arg(root.join("examples/stream-package.json"))
        .arg(root.join("examples/stream-task.json"))
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["receipt"]["processed"], 1);
    assert_eq!(result["receipt"]["matches"], json!([]));
    assert_eq!(result["checkpoint"]["next_offset"], 1);
    Ok(())
}

fn package_doc() -> Value {
    json!({"format":"detectr.package/2","id":"counts","revision":"v1","mode":"streaming","checks":[],
      "stream":{"max_groups":4,"max_entries":32,"suppress_seconds":0,"reset_on_match":false},
      "rules":"title: Base\nid: base\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n---\ntitle: Count\nid: count\ncorrelation:\n  type: event_count\n  rules: [base]\n  group-by: [host]\n  timespan: 10s\n  condition: {gte: 2}\n"})
}
fn package(doc: &Value) -> Result<Package, Error> {
    Package::admit(&encode(doc)?)
}
fn event(id: &str, at: u64, host: &str) -> Value {
    json!({"id":id,"at":at,"logsource":{"product":"network","category":"connection"},"fields":{"E":"a","host":host}})
}
fn task(
    events: Vec<Value>,
    from: u64,
    watermark: u64,
    previous: Option<&StreamCheckpoint>,
) -> Result<StreamTask, Error> {
    Ok(decode(&encode(
        &json!({"format":"detectr.stream-task/1","stream_id":"logs-1","from_offset":from,
        "predecessor_sha256":previous.map(StreamCheckpoint::pin),"watermark":watermark,
        "batch":{"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,"events":events}}),
    )?)?)
}
fn restore(checkpoint: &StreamCheckpoint) -> Result<StreamCheckpoint, Error> {
    let bytes = encode(checkpoint)?;
    StreamCheckpoint::restore(&bytes, &digest(&bytes))
}

#[test]
fn count_continues_across_accepted_checkpoints_and_retries_are_identical() -> Result<(), Error> {
    let p = package(&package_doc())?;
    let first = run_stream(
        &p,
        &task(vec![event("e1", 10, "asset")], 0, 10, None)?,
        None,
    )?;
    assert_eq!(first.receipt.processed, 1);
    assert!(first.receipt.matches.is_empty());
    let predecessor = restore(&first.checkpoint)?;
    let next = task(vec![event("e2", 11, "asset")], 1, 11, Some(&predecessor))?;
    let second = run_stream(&p, &next, Some(&predecessor))?;
    assert_eq!(second.receipt.matches.len(), 1);
    assert_eq!(second.receipt.matches[0].rule_id, "count");
    let correlation = second.receipt.matches[0]
        .correlation
        .as_ref()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    assert_eq!(correlation.aggregate, 2.0);
    assert_eq!(
        correlation
            .matching_events
            .iter()
            .map(|e| e.event_id.as_str())
            .collect::<Vec<_>>(),
        vec!["e1", "e2"]
    );
    assert_eq!(
        encode(&second)?,
        encode(&run_stream(&p, &next, Some(&predecessor))?)?
    );
    let together = run_stream(
        &p,
        &task(
            vec![event("e1", 10, "asset"), event("e2", 11, "asset")],
            0,
            11,
            None,
        )?,
        None,
    )?;
    assert_eq!(
        encode(&second.receipt.matches)?,
        encode(&together.receipt.matches)?
    );
    assert_eq!(encode(&second.checkpoint)?, encode(&together.checkpoint)?);
    assert_eq!(second.receipt.to_offset, 2);
    assert!(evaluate(&p, &next.batch).is_err());
    Ok(())
}

#[test]
fn checkpoint_scope_and_exact_predecessor_are_required() -> Result<(), Error> {
    let p = package(&package_doc())?;
    let first = run_stream(
        &p,
        &task(vec![event("e1", 10, "asset")], 0, 10, None)?,
        None,
    )?;
    let bytes = encode(&first.checkpoint)?;
    assert!(StreamCheckpoint::restore(&bytes, &"0".repeat(64)).is_err());
    let cp = restore(&first.checkpoint)?;
    let next = task(vec![event("e2", 11, "asset")], 1, 11, Some(&cp))?;
    assert!(run_stream(&p, &next, None).is_err());
    let mut bad = next.clone();
    bad.from_offset = 0;
    assert!(run_stream(&p, &bad, Some(&cp)).is_err());
    bad = next.clone();
    bad.predecessor_sha256 = Some("f".repeat(64));
    assert!(run_stream(&p, &bad, Some(&cp)).is_err());
    bad = next.clone();
    bad.batch.tenant = "other".into();
    assert!(run_stream(&p, &bad, Some(&cp)).is_err());
    bad = next.clone();
    bad.stream_id = "other".into();
    assert!(run_stream(&p, &bad, Some(&cp)).is_err());
    let mut changed = package_doc();
    changed["revision"] = json!("v2");
    assert!(run_stream(&package(&changed)?, &next, Some(&cp)).is_err());
    assert_eq!(encode(&first.checkpoint)?, bytes);
    Ok(())
}

#[test]
fn ordered_events_and_watermarks_refuse_late_work_without_advancing() -> Result<(), Error> {
    let p = package(&package_doc())?;
    let first = run_stream(
        &p,
        &task(vec![event("e1", 10, "asset")], 0, 12, None)?,
        None,
    )?;
    let cp = restore(&first.checkpoint)?;
    for events in [
        vec![event("e2", 11, "asset")],
        vec![event("e2", 13, "asset"), event("e3", 12, "asset")],
        vec![event("e2", 12, "asset"), event("e2", 13, "asset")],
    ] {
        assert!(run_stream(&p, &task(events, 1, 13, Some(&cp))?, Some(&cp)).is_err());
    }
    let empty = run_stream(&p, &task(vec![], 1, 30, Some(&cp))?, Some(&cp))?;
    assert_eq!(empty.receipt.processed, 0);
    assert_eq!(empty.receipt.to_offset, 1);
    assert!(empty.receipt.matches.is_empty());
    let next = restore(&empty.checkpoint)?;
    assert!(run_stream(&p, &task(vec![], 1, 30, Some(&next))?, Some(&next)).is_err());
    let after = run_stream(
        &p,
        &task(vec![event("e2", 30, "asset")], 1, 30, Some(&next))?,
        Some(&next),
    )?;
    assert!(after.receipt.matches.is_empty());
    Ok(())
}

#[test]
fn legacy_packages_do_not_silently_gain_stateful_semantics() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["format"] = json!("detectr.package/1");
    assert!(package(&doc).is_err());
    doc = package_doc();
    doc["mode"] = json!("sql");
    assert!(package(&doc).is_err());
    let p = package(&package_doc())?;
    let batch: Batch = decode(&encode(
        &json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,"events":[]}),
    )?)?;
    assert!(evaluate(&p, &batch).is_err());
    Ok(())
}

#[test]
fn suppression_and_reset_survive_restoration() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"]["suppress_seconds"] = json!(5);
    let p = package(&doc)?;
    let first = run_stream(
        &p,
        &task(
            vec![event("e1", 10, "asset"), event("e2", 11, "asset")],
            0,
            11,
            None,
        )?,
        None,
    )?;
    assert_eq!(first.receipt.matches.len(), 1);
    let cp = restore(&first.checkpoint)?;
    let suppressed = run_stream(
        &p,
        &task(vec![event("e3", 12, "asset")], 2, 12, Some(&cp))?,
        Some(&cp),
    )?;
    assert!(suppressed.receipt.matches.is_empty());
    let cp = restore(&suppressed.checkpoint)?;
    assert_eq!(
        run_stream(
            &p,
            &task(vec![event("e4", 16, "asset")], 3, 16, Some(&cp))?,
            Some(&cp)
        )?
        .receipt
        .matches
        .len(),
        1
    );
    doc["stream"]["suppress_seconds"] = json!(0);
    doc["stream"]["reset_on_match"] = json!(true);
    let p = package(&doc)?;
    let first = run_stream(
        &p,
        &task(
            vec![event("e1", 10, "asset"), event("e2", 11, "asset")],
            0,
            11,
            None,
        )?,
        None,
    )?;
    let cp = restore(&first.checkpoint)?;
    let next = run_stream(
        &p,
        &task(
            vec![event("e3", 12, "asset"), event("e4", 13, "asset")],
            2,
            13,
            Some(&cp),
        )?,
        Some(&cp),
    )?;
    assert_eq!(next.receipt.matches.len(), 1);
    let c = next.receipt.matches[0]
        .correlation
        .as_ref()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    assert_eq!(
        c.matching_events
            .iter()
            .map(|r| r.event_id.as_str())
            .collect::<Vec<_>>(),
        vec!["e3", "e4"]
    );
    Ok(())
}

#[test]
fn suppression_lifetime_is_independent_of_window_expiry_and_reset() -> Result<(), Error> {
    for reset in [false, true] {
        let mut doc = package_doc();
        doc["stream"]["suppress_seconds"] = json!(20);
        doc["stream"]["reset_on_match"] = json!(reset);
        let p = package(&doc)?;
        let first = run_stream(
            &p,
            &task(
                vec![event("e1", 10, "asset"), event("e2", 11, "asset")],
                0,
                11,
                None,
            )?,
            None,
        )?;
        assert_eq!(first.receipt.matches.len(), 1);
        let cp = restore(&first.checkpoint)?;
        let next = run_stream(
            &p,
            &task(
                vec![event("e3", 22, "asset"), event("e4", 23, "asset")],
                2,
                23,
                Some(&cp),
            )?,
            Some(&cp),
        )?;
        assert!(next.receipt.matches.is_empty());
        let cp = restore(&next.checkpoint)?;
        assert_eq!(
            run_stream(
                &p,
                &task(vec![event("e5", 31, "asset")], 4, 31, Some(&cp))?,
                Some(&cp)
            )?
            .receipt
            .matches
            .len(),
            1
        );
    }
    Ok(())
}

#[test]
fn limits_reject_the_whole_step_and_leave_the_predecessor_reusable() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"]["max_entries"] = json!(2);
    let p = package(&doc)?;
    let first = run_stream(
        &p,
        &task(
            vec![event("e1", 10, "asset"), event("e2", 11, "asset")],
            0,
            11,
            None,
        )?,
        None,
    )?;
    let cp = restore(&first.checkpoint)?;
    let before = encode(&cp)?;
    assert!(
        run_stream(
            &p,
            &task(vec![event("e3", 12, "asset")], 2, 12, Some(&cp))?,
            Some(&cp)
        )
        .is_err()
    );
    assert_eq!(encode(&cp)?, before);
    let expired = run_stream(
        &p,
        &task(vec![event("e3", 30, "asset")], 2, 30, Some(&cp))?,
        Some(&cp),
    )?;
    assert!(expired.receipt.matches.is_empty());
    doc["stream"]["max_groups"] = json!(1);
    let p = package(&doc)?;
    assert!(
        run_stream(
            &p,
            &task(
                vec![event("e1", 10, "a"), event("e2", 11, "b")],
                0,
                11,
                None
            )?,
            None
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn correlation_references_use_envelope_identity_and_the_engine_window_boundary() -> Result<(), Error>
{
    let p = package(&package_doc())?;
    let mut e = event("trusted", 10, "asset");
    e["fields"]["id"] = json!("spoofed");
    let first = run_stream(&p, &task(vec![e], 0, 10, None)?, None)?;
    let cp = restore(&first.checkpoint)?;
    let boundary = run_stream(
        &p,
        &task(vec![event("second", 20, "asset")], 1, 20, Some(&cp))?,
        Some(&cp),
    )?;
    assert_eq!(boundary.receipt.matches.len(), 1);
    let c = boundary.receipt.matches[0]
        .correlation
        .as_ref()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    assert_eq!(c.matching_events[0].event_id, "trusted");
    let expired = run_stream(
        &p,
        &task(vec![event("second", 21, "asset")], 1, 21, Some(&cp))?,
        Some(&cp),
    )?;
    assert!(expired.receipt.matches.is_empty());
    Ok(())
}

#[test]
fn unsupported_stateful_features_are_refused_at_admission() -> Result<(), Error> {
    for (original, replacement) in [
        ("type: event_count", "window: tumbling\n  type: event_count"),
        ("rules: [base]", "rules: [count]"),
    ] {
        let mut doc = package_doc();
        doc["rules"] = json!(
            doc["rules"]
                .as_str()
                .ok_or(Error::Contract(detectr::Violation::Rules))?
                .replace(original, replacement)
        );
        assert!(package(&doc).is_err());
    }
    let mut doc = package_doc();
    doc["stream"]["max_entries"] = json!(4097);
    assert!(package(&doc).is_err());
    doc = package_doc();
    doc["checks"] = json!([{"rule_id":"unknown","role":"asset_criticality","source":"cmdb","subject_field":"host","max_age":5}]);
    assert!(package(&doc).is_err());
    Ok(())
}

#[test]
fn numeric_and_distinct_value_windows_restore_their_actual_state() -> Result<(), Error> {
    for (kind, threshold, expected) in [
        ("value_count", 2, 2.0),
        ("value_sum", 8, 8.0),
        ("value_avg", 4, 4.0),
        ("value_median", 4, 4.0),
        ("value_percentile", 4, 4.0),
    ] {
        let mut doc = package_doc();
        let yaml = doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?
            .replace("type: event_count", &format!("type: {kind}"))
            .replace(
                "condition: {gte: 2}",
                &format!("condition: {{field: v, gte: {threshold}}}"),
            );
        doc["rules"] = json!(yaml);
        let p = package(&doc)?;
        let mut e1 = event("e1", 10, "asset");
        e1["fields"]["v"] = json!(3);
        let mut e2 = event("e2", 11, "asset");
        e2["fields"]["v"] = json!(5);
        let first = run_stream(&p, &task(vec![e1.clone()], 0, 10, None)?, None)?;
        assert!(first.receipt.matches.is_empty(), "{kind}");
        let cp = restore(&first.checkpoint)?;
        let second = run_stream(&p, &task(vec![e2.clone()], 1, 11, Some(&cp))?, Some(&cp))?;
        assert_eq!(second.receipt.matches.len(), 1, "{kind}");
        let body = second.receipt.matches[0]
            .correlation
            .as_ref()
            .ok_or(Error::Contract(detectr::Violation::Rules))?;
        assert_eq!(body.aggregate, expected, "{kind}");
        let combined = run_stream(&p, &task(vec![e1, e2], 0, 11, None)?, None)?;
        assert_eq!(
            encode(&second.checkpoint)?,
            encode(&combined.checkpoint)?,
            "{kind}"
        );
    }
    Ok(())
}

#[test]
fn invalid_snapshot_shapes_cannot_silently_change_or_discard_state() -> Result<(), Error> {
    let p = package(&package_doc())?;
    let first = run_stream(
        &p,
        &task(vec![event("e1", 10, "asset")], 0, 10, None)?,
        None,
    )?;
    let original: Value = decode(&encode(&first.checkpoint)?)?;
    for (pointer, replacement) in [
        (
            "/state_profile",
            json!("detectr.stream/1-rsigma-snapshot/3"),
        ),
        ("/state/version", json!(3)),
        (
            "/state/definitions/source/identity/namespace",
            json!("other"),
        ),
        ("/state/definitions/producer/external/revision", json!("0")),
        ("/state/version", json!(2)),
        (
            "/state/windows/count/0/1",
            json!({"ValueCount":{"entries":[[10,"x"]]}}),
        ),
        (
            "/state/windows/count/0/1/EventCount/timestamps",
            json!([1000]),
        ),
        ("/state/event_ref_buffers/count/0/1/max_events", json!(1)),
        ("/state/event_ref_buffers", json!({})),
        ("/state/windows", json!({})),
        ("/last_event", json!([9, "e0"])),
        ("/last_event", json!([10, "e0"])),
    ] {
        let mut invalid = original.clone();
        *invalid
            .pointer_mut(pointer)
            .ok_or(Error::Contract(detectr::Violation::Source))? = replacement;
        let bytes = encode(&invalid)?;
        let restored = StreamCheckpoint::restore(&bytes, &digest(&bytes));
        if let Ok(cp) = restored {
            assert!(
                run_stream(
                    &p,
                    &task(vec![event("e2", 11, "asset")], 1, 11, Some(&cp))?,
                    Some(&cp)
                )
                .is_err(),
                "{pointer}"
            );
        }
    }
    for duplicate in [false, true] {
        let mut invalid = original.clone();
        if duplicate {
            let group = invalid["state"]["windows"]["count"][0].clone();
            invalid["state"]["windows"]["count"]
                .as_array_mut()
                .ok_or(Error::Contract(detectr::Violation::Source))?
                .push(group);
        } else {
            invalid["state"]["windows"]["unknown"] = invalid["state"]["windows"]["count"].clone();
        }
        let bytes = encode(&invalid)?;
        if let Ok(cp) = StreamCheckpoint::restore(&bytes, &digest(&bytes)) {
            assert!(
                run_stream(
                    &p,
                    &task(vec![event("e2", 11, "asset")], 1, 11, Some(&cp))?,
                    Some(&cp)
                )
                .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn temporal_state_preserves_rule_order_across_steps() -> Result<(), Error> {
    for kind in ["temporal", "temporal_ordered"] {
        let mut doc = package_doc();
        let base = doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?
            .split("---")
            .next()
            .ok_or(Error::Contract(detectr::Violation::Rules))?;
        doc["rules"] = json!(format!(
            "{base}---\ntitle: Second\nid: second\nlogsource: {{product: network, category: connection}}\ndetection: {{sel: {{E: b}}, condition: sel}}\n---\ntitle: Sequence\nid: sequence\ncorrelation:\n  type: {kind}\n  rules: [base, second]\n  group-by: [host]\n  timespan: 10s\n"
        ));
        let p = package(&doc)?;
        let first = run_stream(
            &p,
            &task(vec![event("e1", 10, "asset")], 0, 10, None)?,
            None,
        )?;
        let cp = restore(&first.checkpoint)?;
        let mut e2 = event("e2", 11, "asset");
        e2["fields"]["E"] = json!("b");
        let second = run_stream(&p, &task(vec![e2], 1, 11, Some(&cp))?, Some(&cp))?;
        assert_eq!(second.receipt.matches.len(), 1, "{kind}");
        let mut b = event("e1", 10, "asset");
        b["fields"]["E"] = json!("b");
        let reversed = run_stream(
            &p,
            &task(vec![b, event("e2", 11, "asset")], 0, 11, None)?,
            None,
        )?;
        assert_eq!(
            reversed.receipt.matches.len(),
            usize::from(kind == "temporal")
        );
    }
    Ok(())
}

#[test]
fn checkpoint_evidence_cannot_extend_beyond_the_processed_cursor() -> Result<(), Error> {
    let p = package(&package_doc())?;
    let first = run_stream(
        &p,
        &task(vec![event("e1", 10, "asset")], 0, 15, None)?,
        None,
    )?;
    let mut value: Value = decode(&encode(&first.checkpoint)?)?;
    value["last_event"] = json!([9, "e0"]);
    let bytes = encode(&value)?;
    let cp = StreamCheckpoint::restore(&bytes, &digest(&bytes))?;
    assert!(
        run_stream(
            &p,
            &task(vec![event("e2", 16, "asset")], 1, 16, Some(&cp))?,
            Some(&cp)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn numeric_references_without_values_remain_valid_across_checkpoints() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["rules"] = json!(
        doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?
            .replace("type: event_count", "type: value_sum")
            .replace("condition: {gte: 2}", "condition: {field: v, gte: 5}")
    );
    let p = package(&doc)?;
    let first = run_stream(
        &p,
        &task(vec![event("e1", 10, "asset")], 0, 10, None)?,
        None,
    )?;
    let cp = restore(&first.checkpoint)?;
    let mut second_event = event("e2", 11, "asset");
    second_event["fields"]["v"] = json!(5);
    let second = run_stream(&p, &task(vec![second_event], 1, 11, Some(&cp))?, Some(&cp))?;
    assert_eq!(second.receipt.matches.len(), 1);
    let body = second.receipt.matches[0]
        .correlation
        .as_ref()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    assert_eq!(body.aggregate, 5.0);
    assert_eq!(body.matching_events.len(), 2);
    Ok(())
}

fn precise_event(
    id: &str,
    at: u64,
    offset: u64,
    previous: Option<&StreamCheckpoint>,
) -> Result<StreamTask, Error> {
    let mut task = task(vec![event(id, at, "asset")], offset, at, previous)?;
    task.format = "detectr.stream-task/3".into();
    task.batch.format = "detectr.batch/2".into();
    task.batch.evaluated_at = at;
    Ok(task)
}

#[test]
fn fractional_window_restores_and_expires_one_nanosecond_after_boundary() -> Result<(), Error> {
    let package = package(&package_doc())?;
    let start = 1_876_543_219;
    let first = run_stream(&package, &precise_event("z", start, 0, None)?, None)?;
    let prior = restore(&first.checkpoint)?;
    let end = start + 10_000_000_000;
    let at_boundary = run_stream(
        &package,
        &precise_event("a", end, 1, Some(&prior))?,
        Some(&prior),
    )?;
    let corr = at_boundary
        .receipt
        .matches
        .iter()
        .find_map(|m| m.correlation.as_ref())
        .ok_or(Error::Contract(detectr::Violation::Evidence))?;
    assert_eq!(corr.timespan_seconds, 10);
    assert_eq!(
        corr.matching_events
            .iter()
            .map(|e| e.at)
            .collect::<Vec<_>>(),
        [start, end]
    );
    assert_eq!(at_boundary.receipt.format, "detectr.stream-receipt/2");
    let expired = run_stream(
        &package,
        &precise_event("a", end + 1, 1, Some(&prior))?,
        Some(&prior),
    )?;
    assert!(
        expired
            .receipt
            .matches
            .iter()
            .all(|m| m.correlation.is_none())
    );
    Ok(())
}

#[test]
fn fractional_suppression_restores_through_the_native_timestamp_limit() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"]["suppress_seconds"] = json!(1);
    let p = package(&doc)?;
    let end = (i64::MAX / 2) as u64;
    assert!(
        matches!(run_stream(&p, &precise_event("too-late", end+1, 0, None)?, None),
        Err(Error::Time(detectr::contracts::TimeError::NativeRange {nanos, max_nanos})) if nanos == end+1 && max_nanos == end)
    );
    let initial = run_stream(
        &p,
        &precise_event("one", end - 1_000_000_001, 0, None)?,
        None,
    )?;
    let second = run_stream(
        &p,
        &precise_event("two", end - 1_000_000_000, 1, Some(&initial.checkpoint))?,
        Some(&initial.checkpoint),
    )?;
    assert_eq!(second.receipt.matches.len(), 1);
    let prior = restore(&second.checkpoint)?;
    let third = run_stream(
        &p,
        &precise_event("three", end - 1, 2, Some(&prior))?,
        Some(&prior),
    )?;
    assert!(third.receipt.matches.is_empty());
    let fourth = run_stream(
        &p,
        &precise_event("four", end, 3, Some(&third.checkpoint))?,
        Some(&third.checkpoint),
    )?;
    assert_eq!(fourth.receipt.matches.len(), 1);
    Ok(())
}

#[test]
fn prepared_steps_use_only_the_supplied_accepted_predecessor() -> Result<(), Error> {
    let package = package(&package_doc())?;
    let mut evaluator = detectr::StreamEvaluator::new(&package);
    let first = task(vec![event("e1", 10, "host")], 0, 10, None)?;
    let initial = run_stream(&package, &first, None)?;
    assert_eq!(encode(&initial)?, encode(&evaluator.run(&first, None)?)?);
    let accepted = restore(&initial.checkpoint)?;
    let second = task(vec![event("e2", 11, "host")], 1, 11, Some(&accepted))?;
    let expected = encode(&run_stream(&package, &second, Some(&accepted))?)?;
    for _ in 0..2 {
        assert_eq!(expected, encode(&evaluator.run(&second, Some(&accepted))?)?);
    }
    let mut wrong = second.clone();
    wrong.from_offset = 2;
    assert!(matches!(
        evaluator.run(&wrong, Some(&accepted)),
        Err(Error::Contract(detectr::Violation::Source))
    ));
    assert_eq!(expected, encode(&evaluator.run(&second, Some(&accepted))?)?);
    let late = task(vec![event("late", 9, "host")], 1, 11, Some(&accepted))?;
    assert!(matches!(
        evaluator.run(&late, Some(&accepted)),
        Err(Error::Contract(detectr::Violation::Event))
    ));
    let mut other = first.clone();
    other.stream_id = "other".into();
    other.batch.tenant = "another".into();
    let elsewhere = evaluator.run(&other, None)?;
    assert_eq!(
        encode(&run_stream(&package, &other, None)?)?,
        encode(&elsewhere)?
    );
    assert_eq!(expected, encode(&evaluator.run(&second, Some(&accepted))?)?);
    assert_eq!(encode(&initial)?, encode(&evaluator.run(&first, None)?)?);
    Ok(())
}

#[test]
fn the_257th_group_requires_explicit_degradation_and_keeps_recent_history() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"]["max_groups"] = json!(256);
    doc["stream"]["max_entries"] = json!(4096);
    let first = task(
        (0..256)
            .map(|i| event(&format!("e{i:03}"), 10, &format!("h{i:03}")))
            .collect(),
        0,
        10,
        None,
    )?;
    let strict = package(&doc)?;
    let full = run_stream(&strict, &first, None)?;
    let next = task(
        vec![event("e256", 11, "h256")],
        256,
        11,
        Some(&full.checkpoint),
    )?;
    assert!(matches!(
        run_stream(&strict, &next, Some(&full.checkpoint)),
        Err(Error::Contract(detectr::Violation::Limit))
    ));

    doc["stream"]["on_capacity"] = json!("evict_oldest");
    let p = package(&doc)?;
    let full = run_stream(&p, &first, None)?;
    let cp = restore(&full.checkpoint)?;
    let next = task(vec![event("e256", 11, "h256")], 256, 11, Some(&cp))?;
    let limited = run_stream(&p, &next, Some(&cp))?;
    assert_eq!(
        encode(&limited)?,
        encode(&run_stream(&p, &next, Some(&cp))?)?
    );
    let v: Value = decode(&encode(&limited)?)?;
    assert_eq!(v["receipt"]["format"], "detectr.stream-receipt/5");
    assert_eq!(v["checkpoint"]["format"], "detectr.stream-checkpoint/4");
    assert_eq!(
        v["checkpoint"]["degraded_rules"]["count"]["last_eviction_at"],
        11
    );
    assert_eq!(
        v["receipt"]["degraded"],
        json!({"first_eviction_offset":256,"evicted_groups":1})
    );
    assert_eq!(v["checkpoint"]["degraded"], v["receipt"]["degraded"]);
    assert_eq!(v["receipt"]["to_offset"], 257);
    assert_eq!(
        v["checkpoint"]["state"]["windows"]["count"]
            .as_array()
            .map(Vec::len),
        Some(256)
    );
    let bytes = encode(&limited.receipt)?;
    assert!(detectr::RetainedStreamReceipt::admit(&bytes, &digest(&bytes)).is_err());

    let cp = restore(&limited.checkpoint)?;
    let later = task(
        vec![event("e257", 12, "h255"), event("e258", 12, "h000")],
        257,
        12,
        Some(&cp),
    )?;
    let result = run_stream(&p, &later, Some(&cp))?;
    assert_eq!(result.receipt.matches.len(), 1);
    assert_eq!(result.receipt.matches[0].trigger_event_id, "e257");
    let v: Value = decode(&encode(&result)?)?;
    assert_eq!(v["receipt"]["degraded"]["evicted_groups"], 2);
    let cp = restore(&result.checkpoint)?;
    let empty = run_stream(&p, &task(vec![], 259, 40, Some(&cp))?, Some(&cp))?;
    let v: Value = decode(&encode(&empty)?)?;
    assert_eq!(v["receipt"]["format"], "detectr.stream-receipt/1");
    assert_eq!(v["checkpoint"]["format"], "detectr.stream-checkpoint/1");
    assert!(v["checkpoint"].get("degraded").is_none());
    assert!(v["receipt"].get("degraded").is_none());
    Ok(())
}

#[test]
fn nanosecond_eviction_survives_restart_without_reusing_a_complete_receipt() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"] = json!({"max_groups":1,"on_capacity":"evict_oldest"});
    let p = package(&doc)?;
    let mut evaluator = detectr::StreamEvaluator::new(&p);
    let start = 1_876_543_219;
    let first = evaluator.run(&precise_event("a", start, 0, None)?, None)?;
    assert_eq!(first.receipt.format, "detectr.stream-receipt/2");
    let cp = restore(&first.checkpoint)?;
    let mut second = precise_event("b", start + 1, 1, Some(&cp))?;
    second.batch.events[0]
        .fields
        .insert("host".into(), json!("other"));
    let limited = evaluator.run(&second, Some(&cp))?;
    assert_eq!(limited.receipt.format, "detectr.stream-receipt/6");
    assert_eq!(limited.receipt.watermark, start + 1);
    let bytes = encode(&limited.receipt)?;
    assert!(detectr::RetainedStreamReceipt::admit(&bytes, &digest(&bytes)).is_err());
    let cp = restore(&limited.checkpoint)?;
    let mut third = precise_event("c", start + 2, 2, Some(&cp))?;
    third.batch.events[0]
        .fields
        .insert("host".into(), json!("other"));
    let resumed = run_stream(&p, &third, Some(&cp))?;
    assert_eq!(
        encode(&resumed)?,
        encode(&evaluator.run(&third, Some(&cp))?)?
    );
    assert_eq!(resumed.receipt.matches[0].at, start + 2);
    assert_eq!(
        resumed.receipt.degraded,
        Some(detectr::StreamDegradation {
            first_eviction_offset: 1,
            evicted_groups: 1,
        })
    );
    Ok(())
}

#[test]
fn eviction_is_deterministic_across_rebatching_and_clears_suppression() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"] = json!({"max_groups":1,"max_entries":4,"on_capacity":"evict_oldest","suppress_seconds":30,"reset_on_match":true});
    let p = package(&doc)?;
    let events = vec![
        event("a", 1, "a"),
        event("b", 2, "a"),
        event("c", 3, "b"),
        event("d", 4, "a"),
        event("e", 5, "a"),
    ];
    let all = run_stream(&p, &task(events.clone(), 0, 5, None)?, None)?;
    assert_eq!(all.receipt.matches.len(), 2);
    let mut cp = None;
    for (offset, e) in events.into_iter().enumerate() {
        let single = task(vec![e], offset as u64, offset as u64 + 1, cp.as_ref())?;
        cp = Some(restore(&run_stream(&p, &single, cp.as_ref())?.checkpoint)?);
    }
    assert_eq!(encode(&cp)?, encode(&all.checkpoint)?);
    let mut corrupt: Value = decode(&encode(&all.checkpoint)?)?;
    corrupt["degraded"]["evicted_groups"] = json!(0);
    let bytes = encode(&corrupt)?;
    assert!(StreamCheckpoint::restore(&bytes, &digest(&bytes)).is_err());
    Ok(())
}

#[test]
fn eviction_handles_entry_pressure_without_truncating_the_emitted_match() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"] = json!({"max_groups":4,"max_entries":2,"on_capacity":"evict_oldest"});
    let p = package(&doc)?;
    let result = run_stream(
        &p,
        &task(
            vec![event("a", 1, "a"), event("b", 2, "a"), event("c", 3, "a")],
            0,
            3,
            None,
        )?,
        None,
    )?;
    let v: Value = decode(&encode(&result)?)?;
    assert_eq!(v["receipt"]["degraded"]["evicted_groups"], 1);
    assert_eq!(
        v["receipt"]["matches"][1]["correlation"]["matching_events"]
            .as_array()
            .map(Vec::len),
        Some(3)
    );
    let cp = restore(&result.checkpoint)?;
    let next = run_stream(
        &p,
        &task(vec![event("d", 4, "a")], 3, 4, Some(&cp))?,
        Some(&cp),
    )?;
    let v: Value = decode(&encode(&next.receipt)?)?;
    assert_eq!(
        v["matches"][0]["correlation"]["matching_events"],
        json!([
            {"event_id":"b","at":2}, {"event_id":"c","at":3}, {"event_id":"d","at":4}
        ])
    );
    assert_eq!(v["degraded"]["evicted_groups"], 2);
    Ok(())
}

#[test]
fn entry_pressure_preserves_quiet_groups_and_enforces_the_local_cap() -> Result<(), Error> {
    for limits in [
        json!({"max_entries":3, "on_capacity":"evict_oldest"}),
        json!({"max_entries":8, "max_entries_per_group":2, "on_capacity":"evict_oldest"}),
    ] {
        let mut doc = package_doc();
        doc["stream"] = limits;
        let p = package(&doc)?;
        let first = run_stream(
            &p,
            &task(
                vec![
                    event("a", 1, "quiet"),
                    event("b", 2, "busy"),
                    event("c", 3, "busy"),
                    event("d", 4, "busy"),
                ],
                0,
                4,
                None,
            )?,
            None,
        )?;
        let loss = first
            .receipt
            .degraded
            .ok_or(Error::Contract(detectr::Violation::Source))?;
        assert_eq!((loss.first_eviction_offset, loss.evicted_groups), (3, 1));
        let cp = restore(&first.checkpoint)?;
        let resumed = run_stream(
            &p,
            &task(
                vec![event("e", 5, "quiet"), event("f", 6, "busy")],
                4,
                6,
                Some(&cp),
            )?,
            Some(&cp),
        )?;
        assert_eq!(resumed.receipt.matches.len(), 2);
        assert_eq!(resumed.receipt.matches[0].trigger_event_id, "e");
        assert_eq!(resumed.receipt.matches[1].trigger_event_id, "f");
    }
    Ok(())
}

#[test]
fn group_cap_is_checked_on_admission_strict_steps_and_restore() -> Result<(), Error> {
    let mut doc = package_doc();
    for invalid in [0, 33] {
        doc["stream"]["max_entries_per_group"] = json!(invalid);
        assert!(package(&doc).is_err());
    }
    doc["stream"]["max_entries_per_group"] = json!(1);
    assert!(matches!(
        package(&doc),
        Err(Error::CountCapacity { limit: 1, .. })
    ));
    doc["rules"] = count_rule("event_count", "gte: 1")?["rules"].clone();
    let first = task(vec![event("a", 1, "x"), event("b", 2, "x")], 0, 2, None)?;
    let strict = package(&doc)?;
    assert!(matches!(
        run_stream(&strict, &first, None),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    doc["stream"]["on_capacity"] = json!("evict_oldest");
    let limited = package(&doc)?;
    doc["stream"]["max_entries_per_group"] = json!(2);
    let full = run_stream(&package(&doc)?, &first, None)?;
    let mut forged: Value = decode(&encode(&full.checkpoint)?)?;
    forged["package_sha256"] = json!(limited.pin());
    let bytes = encode(&forged)?;
    let cp = StreamCheckpoint::restore(&bytes, &digest(&bytes))?;
    assert!(matches!(
        run_stream(&limited, &task(vec![], 2, 3, Some(&cp))?, Some(&cp)),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    Ok(())
}

#[test]
fn recovery_waits_for_the_latest_eviction_and_never_cleans_a_mixed_receipt() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"] = json!({"max_groups":1,"on_capacity":"evict_oldest"});
    let p = package(&doc)?;
    let burst = run_stream(
        &p,
        &task(
            vec![event("a", 1, "x"), event("b", 2, "y"), event("c", 5, "z")],
            0,
            5,
            None,
        )?,
        None,
    )?;
    let cp = restore(&burst.checkpoint)?;
    let crossing = run_stream(
        &p,
        &task(
            vec![event("d", 15, "z"), event("e", 16, "z")],
            3,
            16,
            Some(&cp),
        )?,
        Some(&cp),
    )?;
    assert!(crossing.receipt.degraded.is_some());
    let bytes = encode(&crossing.receipt)?;
    assert!(detectr::RetainedStreamReceipt::admit(&bytes, &digest(&bytes)).is_err());
    let split = run_stream(
        &p,
        &task(vec![event("d", 15, "z")], 3, 15, Some(&cp))?,
        Some(&cp),
    )?;
    assert!(split.receipt.degraded.is_some());
    let prior = restore(&split.checkpoint)?;
    let recovered = run_stream(
        &p,
        &task(vec![event("e", 16, "z")], 4, 16, Some(&prior))?,
        Some(&prior),
    )?;
    assert!(recovered.receipt.degraded.is_none());
    assert_eq!(
        encode(&crossing.checkpoint)?,
        encode(&recovered.checkpoint)?
    );
    let bytes = encode(&recovered.receipt)?;
    let receipt = detectr::RetainedStreamReceipt::admit(&bytes, &digest(&bytes))?;
    let retained = encode(&json!({
        "format":"detectr.stream-events/1","tenant":"acme","stream_id":"logs-1",
        "events":[event("d",15,"z"),event("e",16,"z")]
    }))?;
    let inputs = receipt.assessment_inputs(
        &p,
        &detectr::RetainedStreamEvents::admit(&retained, &digest(&retained))?,
    )?;
    assert_eq!(inputs.len(), 1);
    let policy = encode(&json!({
        "format":"detectr.decision-policy/1","id":"route","revision":"1","package_sha256":p.pin(),
        "rule_id":"count","profile":"escalate_only",
        "review":{"status":"reviewed","reviewer":"owner","reference":"review","reviewed_at":1,"valid_until":200}
    }))?;
    let policy = detectr::DecisionPolicy::admit(&p, &policy, &digest(&policy))?;
    let decision = detectr::decide_stream(&p, &inputs[0], &policy, &[])?;
    assert_eq!(
        decision.disposition(),
        detectr::DecisionDisposition::Escalate
    );
    let cp = restore(&crossing.checkpoint)?;
    let next = run_stream(
        &p,
        &task(vec![event("f", 17, "z")], 5, 17, Some(&cp))?,
        Some(&cp),
    )?;
    assert!(next.receipt.degraded.is_none());
    assert_eq!(next.receipt.matches.len(), 1);
    Ok(())
}

#[test]
fn suppression_and_reset_recover_after_a_sufficient_gap_in_rule_inputs() -> Result<(), Error> {
    for (suppress, reset, recovery) in [(0, true, 23), (3, false, 15), (20, true, 32)] {
        let mut doc = package_doc();
        doc["stream"] = json!({"max_groups":1,"on_capacity":"evict_oldest","suppress_seconds":suppress,"reset_on_match":reset});
        let p = package(&doc)?;
        let burst = run_stream(
            &p,
            &task(
                vec![event("a", 1, "x"), event("b", 2, "y"), event("c", 12, "y")],
                0,
                12,
                None,
            )?,
            None,
        )?;
        let cp = restore(&burst.checkpoint)?;
        let mut irrelevant = event("d", recovery - 1, "z");
        irrelevant["fields"]["E"] = json!("unrelated");
        let later = run_stream(
            &p,
            &task(vec![irrelevant], 3, recovery - 1, Some(&cp))?,
            Some(&cp),
        )?;
        assert!(later.receipt.degraded.is_some());
        let cp = restore(&later.checkpoint)?;
        let clean = run_stream(&p, &task(vec![], 4, recovery, Some(&cp))?, Some(&cp))?;
        assert!(clean.receipt.degraded.is_none());
        assert_eq!(clean.receipt.format, "detectr.stream-receipt/1");
    }
    Ok(())
}

#[test]
fn legacy_checkpoint_recovers_conservatively_and_rejects_an_invalid_clock() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["stream"] = json!({"max_groups":1,"on_capacity":"evict_oldest"});
    let p = package(&doc)?;
    let result = run_stream(
        &p,
        &task(
            vec![event("a", 1, "x"), event("b", 2, "y"), event("c", 4, "y")],
            0,
            4,
            None,
        )?,
        None,
    )?;
    let mut json: Value = decode(&encode(&result.checkpoint)?)?;
    assert_eq!(json["degraded_rules"]["count"]["last_eviction_at"], 2);
    json["degraded_rules"]["count"]["last_eviction_at"] = json!(5);
    let bytes = encode(&json)?;
    assert!(StreamCheckpoint::restore(&bytes, &digest(&bytes)).is_err());
    json.as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .remove("degraded_rules");
    let bytes = encode(&json)?;
    assert!(StreamCheckpoint::restore(&bytes, &digest(&bytes)).is_err());
    json["format"] = json!("detectr.stream-checkpoint/3");
    json["last_eviction_at"] = json!(2);
    let bytes = encode(&json)?;
    let legacy = StreamCheckpoint::restore(&bytes, &digest(&bytes))?;
    let recovered = run_stream(&p, &task(vec![], 3, 13, Some(&legacy))?, Some(&legacy))?;
    assert!(recovered.receipt.degraded.is_none());
    json.as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .remove("last_eviction_at");
    json["format"] = json!("detectr.stream-checkpoint/2");
    let bytes = encode(&json)?;
    let legacy = StreamCheckpoint::restore(&bytes, &digest(&bytes))?;
    let boundary = run_stream(&p, &task(vec![], 3, 14, Some(&legacy))?, Some(&legacy))?;
    assert!(boundary.receipt.degraded.is_some());
    let cp = restore(&boundary.checkpoint)?;
    let recovered = run_stream(&p, &task(vec![], 3, 15, Some(&cp))?, Some(&cp))?;
    assert!(recovered.receipt.degraded.is_none());
    Ok(())
}

#[test]
fn reference_pressure_counts_missing_numeric_values() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["rules"] = json!(
        doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?
            .replace("type: event_count", "type: value_sum")
            .replace("condition: {gte: 2}", "condition: {field: v, gte: 5}")
    );
    doc["stream"] = json!({"max_entries":3, "on_capacity":"evict_oldest"});
    let p = package(&doc)?;
    let mut quiet = event("a", 1, "quiet");
    quiet["fields"]["v"] = json!(3);
    let burst = run_stream(
        &p,
        &task(
            vec![
                quiet,
                event("b", 2, "busy"),
                event("c", 3, "busy"),
                event("d", 4, "busy"),
            ],
            0,
            4,
            None,
        )?,
        None,
    )?;
    let cp = restore(&burst.checkpoint)?;
    let mut close = event("e", 5, "quiet");
    close["fields"]["v"] = json!(2);
    let resumed = run_stream(&p, &task(vec![close], 4, 5, Some(&cp))?, Some(&cp))?;
    assert_eq!(resumed.receipt.matches.len(), 1);
    assert_eq!(resumed.receipt.matches[0].trigger_event_id, "e");
    Ok(())
}

fn count_rule(kind: &str, condition: &str) -> Result<Value, Error> {
    let mut doc = package_doc();
    doc["rules"] = json!(
        doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?
            .replace("type: event_count", &format!("type: {kind}"))
            .replace(
                "condition: {gte: 2}",
                &format!("condition: {{{condition}}}")
            )
    );
    doc["stream"] = json!({"on_capacity":"evict_oldest"});
    Ok(doc)
}

#[test]
fn impossible_count_rules_are_rejected_before_streaming() -> Result<(), Error> {
    for (kind, condition) in [
        ("event_count", "gte: 2000"),
        ("event_count", "gt: 1024"),
        ("value_count", "field: user, eq: 1025"),
    ] {
        let doc = count_rule(kind, condition)?;
        assert!(matches!(
            package(&doc),
            Err(Error::CountCapacity { limit: 1024, .. })
        ));
    }
    package(&count_rule("event_count", "gte: 1024")?)?;
    package(&count_rule("value_sum", "field: bytes, gte: 2000")?)?;
    Ok(())
}

#[test]
fn distinct_flood_keeps_latest_witness_per_username_across_restarts() -> Result<(), Error> {
    let p = package(&count_rule("value_count", "field: user, gte: 50")?)?;
    let mut cp = None;
    for start in (0..1050).step_by(200) {
        let end = (start + 200).min(1050);
        let events = (start..end)
            .map(|i| {
                let user = if i < 40 {
                    i
                } else if i < 1040 {
                    0
                } else {
                    i - 1000
                };
                let mut row = event(&format!("e{i:04}"), 10, "192.0.2.1");
                row["fields"]["user"] = json!(format!("user-{user}"));
                row
            })
            .collect();
        let result = run_stream(&p, &task(events, start, 10, cp.as_ref())?, cp.as_ref())?;
        assert!(result.receipt.degraded.is_none());
        if end == 1050 {
            assert_eq!(result.receipt.matches.len(), 1);
            let hit = &result.receipt.matches[0];
            assert_eq!(hit.trigger_event_id, "e1049");
            let body = hit
                .correlation
                .as_ref()
                .ok_or(Error::Contract(detectr::Violation::Evidence))?;
            assert_eq!(body.aggregate, 50.0);
            assert_eq!(body.matching_events.len(), 50);
            assert_eq!(body.matching_events[0].event_id, "e0001");
            assert_eq!(body.matching_events[39].event_id, "e1039");
        } else {
            assert!(result.receipt.matches.is_empty());
        }
        cp = Some(restore(&result.checkpoint)?);
    }
    Ok(())
}

#[test]
fn entry_trimming_keeps_suppression_and_exact_tied_numeric_inputs() -> Result<(), Error> {
    let mut doc = count_rule("value_sum", "field: n, gte: 3")?;
    doc["stream"] =
        json!({"on_capacity":"evict_oldest","max_entries_per_group":2,"suppress_seconds":5});
    let p = package(&doc)?;
    let numeric = |id, at, n| {
        let mut row = event(id, at, "asset");
        row["fields"]["n"] = json!(n);
        row
    };
    let first = run_stream(
        &p,
        &task(
            vec![
                event("a", 1, "asset"),
                numeric("b", 1, 1),
                numeric("c", 1, 2),
                numeric("d", 2, 4),
            ],
            0,
            2,
            None,
        )?,
        None,
    )?;
    assert_eq!(first.receipt.matches.len(), 1);
    let cp = restore(&first.checkpoint)?;
    let next = run_stream(
        &p,
        &task(vec![numeric("e", 6, 8)], 4, 6, Some(&cp))?,
        Some(&cp),
    )?;
    let receipt: Value = decode(&encode(&next.receipt)?)?;
    assert_eq!(receipt["matches"][0]["correlation"]["aggregate"], 14.0);
    assert_eq!(
        receipt["matches"][0]["correlation"]["matching_events"],
        json!([
            {"event_id":"c","at":1}, {"event_id":"d","at":2}, {"event_id":"e","at":6}
        ])
    );
    Ok(())
}

#[test]
fn a_distinct_value_expires_from_its_last_use_only() -> Result<(), Error> {
    let mut doc = count_rule("value_count", "field: user, gte: 2")?;
    doc["stream"]["max_entries_per_group"] = json!(2);
    let p = package(&doc)?;
    let user = |id, at, name| {
        let mut row = event(id, at, "asset");
        row["fields"]["user"] = json!(name);
        row
    };
    let first = run_stream(
        &p,
        &task(
            vec![user("a", 1, "A"), user("b", 2, "A"), event("c", 2, "asset")],
            0,
            2,
            None,
        )?,
        None,
    )?;
    assert!(first.receipt.degraded.is_none());
    let cp = restore(&first.checkpoint)?;
    let next = run_stream(
        &p,
        &task(
            vec![user("d", 12, "B"), user("e", 13, "B")],
            3,
            13,
            Some(&cp),
        )?,
        Some(&cp),
    )?;
    assert_eq!(next.receipt.matches.len(), 1);
    assert!(next.receipt.degraded.is_none());
    let receipt: Value = decode(&encode(&next.receipt)?)?;
    assert_eq!(
        receipt["matches"][0]["correlation"]["matching_events"],
        json!([
            {"event_id":"b","at":2}, {"event_id":"d","at":12}
        ])
    );
    Ok(())
}
