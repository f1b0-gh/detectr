use detectr::{Error, Package, StreamTask, run_stream};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};

fn stream_package() -> Value {
    json!({"format":"detectr.package/2","id":"counts","revision":"1","mode":"streaming","checks":[],
        "stream":{"max_groups":4,"max_entries":32,"suppress_seconds":0,"reset_on_match":false},
        "rules":"title: Base\nid: base\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n---\ntitle: Count\nid: count\ncorrelation:\n  type: event_count\n  rules: [base]\n  group-by: [host]\n  timespan: 10s\n  condition: {gte: 2}\n"})
}
fn task(id: &str, at: u64, offset: u64, predecessor: Option<&str>) -> Value {
    json!({"format":"detectr.stream-task/1","stream_id":"logs","from_offset":offset,"predecessor_sha256":predecessor,"watermark":at,
        "batch":{"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,
        "events":[{"id":id,"at":at,"logsource":{"product":"network","category":"connection"},"fields":{"E":"a","host":"asset"}}]}})
}
fn stream_case() -> Result<Value, Error> {
    let package = stream_package();
    let first = task("e1", 10, 0, None);
    // Capture only the fixture checkpoint identity here. The expected emission
    // counts, original event references and replay equality are authored below.
    let p = Package::admit(&encode(&package)?)?;
    let first_task: StreamTask = decode(&encode(&first)?)?;
    let checkpoint = run_stream(&p, &first_task, None)?.checkpoint;
    let next = task("e2", 11, 1, Some(checkpoint.pin()));
    Ok(
        json!({"format":"detectr.stream-spec-case/1","implementation_sha256":"a".repeat(64),"package":package,
        "steps":[{"checkpoint_from":null,"task":first},{"checkpoint_from":0,"task":next},{"checkpoint_from":0,"task":next}]}),
    )
}

#[test]
fn stream_scenario_restores_pinned_state_and_keeps_retry_identical() -> Result<(), Error> {
    let observation = detectr::observe_stream_specification(&encode(&stream_case()?)?)?;
    assert_eq!(observation.steps.len(), 3);
    assert!(observation.steps[0].receipt.matches.is_empty());
    let matched = &observation.steps[1].receipt.matches;
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].rule_id, "count");
    let correlation = matched[0]
        .correlation
        .as_ref()
        .ok_or(Error::Contract(detectr::Violation::Event))?;
    assert_eq!(
        correlation
            .matching_events
            .iter()
            .map(|e| (e.event_id.as_str(), e.at))
            .collect::<Vec<_>>(),
        [("e1", 10), ("e2", 11)]
    );
    assert_eq!(
        encode(&observation.steps[1])?,
        encode(&observation.steps[2])?
    );
    Ok(())
}

#[test]
fn stream_scenario_refuses_wrong_future_or_missing_predecessors() -> Result<(), Error> {
    for (field, replacement) in [
        ("/steps/1/task/predecessor_sha256", json!("0".repeat(64))),
        ("/steps/1/checkpoint_from", json!(1)),
        ("/steps/1/checkpoint_from", json!(null)),
        ("/steps/0/checkpoint_from", json!(0)),
    ] {
        let mut input = stream_case()?;
        *input
            .pointer_mut(field)
            .ok_or(Error::Contract(detectr::Violation::Arguments))? = replacement;
        assert!(
            detectr::observe_stream_specification(&encode(&input)?).is_err(),
            "{field}"
        );
    }
    Ok(())
}

fn ioc_case() -> Result<Value, Error> {
    let initial = json!({"format":"detectr.ioc-snapshot/2","tenant":"acme","source":"feed","revision":"r1",
        "coverage":"complete","retrieved_at":95,"expires_at":130,"indicators":[
        {"id":"bad-ip","kind":"ip","value":"192.0.2.5","observed_at":90,"applies_from":80,"applies_until":120,"expires_at":125}]});
    let mut revoked = initial.clone();
    revoked["revision"] = json!("r2");
    revoked["retrieved_at"] = json!(99);
    revoked["indicators"][0]["revoked_at"] = json!(98);
    let batch = json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,"events":[
        {"id":"log-1","at":90,"logsource":{"product":"network","category":"connection"},"fields":{"destination.ip":"192.0.2.5"}}]});
    let mut later = batch.clone();
    later["evaluated_at"] = json!(110);
    Ok(
        json!({"format":"detectr.ioc-spec-case/1","implementation_sha256":"a".repeat(64),
        "package":{"format":"detectr.ioc-package/1","id":"cti","revision":"1","mode":"streaming","source":"feed",
        "bindings":[{"kind":"ip","field":"destination.ip","max_age":20}]},
        "snapshots":[{"document":initial,"accepted_sha256":digest(&encode(&initial)?)},{"document":revoked,"accepted_sha256":digest(&encode(&revoked)?)}],
        "steps":[{"snapshot":0,"batch":batch},{"snapshot":1,"batch":batch},{"snapshot":0,"batch":batch},{"snapshot":0,"batch":later}]}),
    )
}

#[test]
fn ioc_scenario_keeps_history_retractions_and_per_indicator_expiry_separate() -> Result<(), Error> {
    let observation = detectr::observe_ioc_specification(&encode(&ioc_case()?)?)?;
    assert_eq!(observation.steps.len(), 4);
    assert_eq!(observation.steps[0].receipt.alerts.len(), 1);
    assert!(observation.steps[1].receipt.alerts.is_empty());
    assert_eq!(observation.steps[1].receipt.revoked_indicators, ["bad-ip"]);
    assert_eq!(
        encode(&observation.steps[0])?,
        encode(&observation.steps[2])?
    );
    assert!(observation.steps[3].receipt.alerts.is_empty());
    assert_eq!(observation.steps[3].receipt.expired_indicators, ["bad-ip"]);
    assert!(!observation.steps[3].receipt.coverage_complete);
    Ok(())
}

#[test]
fn ioc_scenario_does_not_accept_a_replaced_feed_or_unknown_selection() -> Result<(), Error> {
    for (field, replacement) in [
        ("/snapshots/0/accepted_sha256", json!("0".repeat(64))),
        ("/snapshots/1/document/revision", json!("substituted")),
        ("/steps/0/snapshot", json!(2)),
    ] {
        let mut input = ioc_case()?;
        *input
            .pointer_mut(field)
            .ok_or(Error::Contract(detectr::Violation::Arguments))? = replacement;
        assert!(
            detectr::observe_ioc_specification(&encode(&input)?).is_err(),
            "{field}"
        );
    }
    Ok(())
}

fn ordered_stream_case(package: Value, times: &[u64]) -> Result<Value, Error> {
    let admitted = Package::admit(&encode(&package)?)?;
    let mut checkpoint = None;
    let mut steps = Vec::new();
    for (index, at) in times.iter().enumerate() {
        let task = task(
            &format!("e{index}"),
            *at,
            index as u64,
            checkpoint.as_ref().map(detectr::StreamCheckpoint::pin),
        );
        let result = run_stream(&admitted, &decode(&encode(&task)?)?, checkpoint.as_ref())?;
        steps.push(json!({"checkpoint_from":index.checked_sub(1),"task":task}));
        checkpoint = Some(result.checkpoint);
    }
    Ok(
        json!({"format":"detectr.stream-spec-case/1","implementation_sha256":"a".repeat(64),"package":package,"steps":steps}),
    )
}

#[test]
fn stream_scenarios_cover_suppression_reset_and_window_boundaries() -> Result<(), Error> {
    let mut package = stream_package();
    package["stream"]["suppress_seconds"] = json!(5);
    let input = ordered_stream_case(package, &[10, 11, 12, 16])?;
    let observed = detectr::observe_stream_specification(&encode(&input)?)?;
    assert_eq!(
        observed
            .steps
            .iter()
            .map(|s| s.receipt.matches.len())
            .collect::<Vec<_>>(),
        [0, 1, 0, 1]
    );
    let mut package = stream_package();
    package["stream"]["reset_on_match"] = json!(true);
    let input = ordered_stream_case(package, &[10, 11, 12, 13])?;
    let observed = detectr::observe_stream_specification(&encode(&input)?)?;
    assert_eq!(
        observed
            .steps
            .iter()
            .map(|s| s.receipt.matches.len())
            .collect::<Vec<_>>(),
        [0, 1, 0, 1]
    );
    let correlation = observed.steps[3].receipt.matches[0]
        .correlation
        .as_ref()
        .ok_or(Error::Contract(detectr::Violation::Event))?;
    assert_eq!(
        correlation
            .matching_events
            .iter()
            .map(|e| e.event_id.as_str())
            .collect::<Vec<_>>(),
        ["e2", "e3"]
    );
    for (time, expected) in [(19, 1), (20, 1), (21, 0)] {
        let input = ordered_stream_case(stream_package(), &[10, time])?;
        let observed = detectr::observe_stream_specification(&encode(&input)?)?;
        assert_eq!(observed.steps[1].receipt.matches.len(), expected, "{time}");
    }
    Ok(())
}

#[test]
fn ioc_scenario_preserves_partial_and_missing_field_coverage() -> Result<(), Error> {
    let mut input = ioc_case()?;
    input["snapshots"][0]["document"]["coverage"] = json!("partial");
    input["snapshots"][0]["accepted_sha256"] =
        json!(digest(&encode(&input["snapshots"][0]["document"])?));
    input["steps"][2]["batch"]["events"][0]["fields"] = json!({});
    let observed = detectr::observe_ioc_specification(&encode(&input)?)?;
    assert_eq!(observed.steps[0].receipt.alerts.len(), 1);
    assert!(!observed.steps[0].receipt.coverage_complete);
    assert!(observed.steps[2].receipt.alerts.is_empty());
    assert_eq!(observed.steps[2].receipt.missing_field_values, 1);
    assert!(!observed.steps[2].receipt.coverage_complete);
    let dispatched = detectr::observe_specification_case(&encode(&input)?)?;
    assert_eq!(dispatched["format"], "detectr.ioc-spec-observation/1");
    Ok(())
}

#[test]
fn scenarios_bound_steps_and_aggregate_events_and_dispatch_explicitly() -> Result<(), Error> {
    let stream = stream_case()?;
    assert_eq!(
        detectr::observe_specification_case(&encode(&stream)?)?["format"],
        "detectr.stream-spec-observation/1"
    );
    for count in [0, 17] {
        let mut input = ioc_case()?;
        input["steps"] = json!(vec![input["steps"][0].clone(); count]);
        assert!(detectr::observe_ioc_specification(&encode(&input)?).is_err());
        let mut input = stream.clone();
        input["steps"] = json!(vec![input["steps"][0].clone(); count]);
        assert!(detectr::observe_stream_specification(&encode(&input)?).is_err());
    }
    let mut input = ioc_case()?;
    let event = input["steps"][0]["batch"]["events"][0].clone();
    let events: Vec<_> = (0..16)
        .map(|i| {
            let mut e = event.clone();
            e["id"] = json!(format!("e{i}"));
            e
        })
        .collect();
    input["steps"][0]["batch"]["events"] = json!(events);
    input["steps"] = json!(vec![input["steps"][0].clone(); 4]);
    assert!(detectr::observe_ioc_specification(&encode(&input)?).is_ok());
    input["steps"] = json!(vec![input["steps"][0].clone(); 5]);
    assert!(detectr::observe_ioc_specification(&encode(&input)?).is_err());
    Ok(())
}
