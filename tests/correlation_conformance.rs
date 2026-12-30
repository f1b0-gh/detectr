use detectr::{
    Batch, Error, Event, LogSource, Package, StreamCheckpoint, StreamMatch, StreamTask, Violation,
    run_stream,
};
use enrichr::encode;
use serde_json::{Map, json};
use std::collections::BTreeSet;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const START_RULE: &str = "title: Start\nid: start\nlogsource: {product: network, category: connection}\ndetection: {selection: {kind: start}, condition: selection}\n";
const FINISH_RULE: &str = "---\ntitle: Finish\nid: finish\nlogsource: {product: network, category: connection}\ndetection: {selection: {kind: finish}, condition: selection}\n";

fn package(kind: &str, condition: &str, suppress_seconds: u64, reset: bool) -> Result<Vec<u8>> {
    let mut rules = START_RULE.to_owned();
    let rule_refs = if kind.starts_with("temporal") {
        rules.push_str(FINISH_RULE);
        "[start, finish]"
    } else {
        "[start]"
    };
    rules.push_str(&format!("---\ntitle: Correlation\nid: correlation\ncorrelation:\n  type: {kind}\n  rules: {rule_refs}\n  group-by: [host]\n  timespan: 10s\n{condition}"));
    Ok(encode(&json!({
        "format":"detectr.package/2","id":"native-qualification","revision":"1","mode":"streaming","checks":[],"rules":rules,
        "stream":{"max_groups":4,"max_entries":32,"suppress_seconds":suppress_seconds,"reset_on_match":reset}
    }))?)
}

fn event(id: &str, at: u64, kind: &str, value: Option<u64>) -> Event {
    let mut fields = Map::from_iter([
        ("host".into(), json!("asset")),
        ("kind".into(), json!(kind)),
    ]);
    if let Some(value) = value {
        fields.insert("value".into(), json!(value));
    }
    Event {
        id: id.into(),
        at,
        logsource: LogSource {
            product: "network".into(),
            category: "connection".into(),
            service: None,
        },
        fields,
    }
}

fn task(
    events: &[Event],
    offset: u64,
    checkpoint: Option<&StreamCheckpoint>,
) -> Result<StreamTask> {
    Ok(StreamTask {
        format: "detectr.stream-task/1".into(),
        stream_id: "qualification".into(),
        from_offset: offset,
        predecessor_sha256: checkpoint.map(|value| value.pin().to_owned()),
        watermark: events.last().ok_or("empty fixture step")?.at,
        batch: Batch {
            format: "detectr.batch/1".into(),
            tenant: "example".into(),
            evaluated_at: 30,
            events: events.to_vec(),
            limits: detectr::TaskLimits::default(),
        },
    })
}

struct Emission<'a> {
    trigger: (&'a str, u64),
    aggregate: f64,
    refs: &'a [(&'a str, u64)],
}

fn assert_emissions(actual: &[StreamMatch], expected: &[Emission<'_>], kind: &str) -> Result {
    assert_eq!(actual.len(), expected.len(), "{kind}");
    let mut occurrence_ids = BTreeSet::new();
    for (hit, expected) in actual.iter().zip(expected) {
        assert!(detectr::contracts::is_sha256(&hit.id) && occurrence_ids.insert(&hit.id));
        assert_eq!(hit.rule_id, "correlation", "{kind}");
        assert_eq!(hit.emission, 0, "{kind}");
        assert_eq!(
            (hit.trigger_event_id.as_str(), hit.at),
            expected.trigger,
            "{kind}"
        );
        let body = hit.correlation.as_ref().ok_or("missing correlation")?;
        assert_eq!(serde_json::to_value(body.correlation_type)?, kind);
        assert_eq!(
            body.aggregate, expected.aggregate,
            "{kind} {}",
            hit.trigger_event_id
        );
        assert_eq!(body.group, [("host".to_owned(), "asset".to_owned())]);
        assert_eq!(body.timespan_seconds, 10);
        let refs = body
            .matching_events
            .iter()
            .map(|entry| (entry.event_id.as_str(), entry.at))
            .collect::<Vec<_>>();
        assert_eq!(refs, expected.refs, "{kind} {}", hit.trigger_event_id);
    }
    Ok(())
}

fn verify_replay(
    package_bytes: &[u8],
    events: &[Event],
    expected: &[Emission<'_>],
    kind: &str,
) -> Result {
    let original = Package::admit(package_bytes)?;
    let together = run_stream(&original, &task(events, 0, None)?, None)?;
    assert_emissions(&together.receipt.matches, expected, kind)?;

    let mut from = 0;
    let mut checkpoint = None;
    let mut accumulated = Vec::new();
    for event in events {
        let restarted = Package::admit(package_bytes)?;
        let task = task(std::slice::from_ref(event), from, checkpoint.as_ref())?;
        let resumed = run_stream(&restarted, &task, checkpoint.as_ref())?;
        let bytes = encode(&resumed.checkpoint)?;
        checkpoint = Some(StreamCheckpoint::restore(
            &bytes,
            &resumed.receipt.checkpoint_sha256,
        )?);
        from = resumed.receipt.to_offset;
        accumulated.extend(resumed.receipt.matches);
    }
    assert_eq!(
        encode(&accumulated)?,
        encode(&together.receipt.matches)?,
        "{kind} rebatching"
    );
    assert_eq!(
        encode(&checkpoint.ok_or("missing checkpoint")?)?,
        encode(&together.checkpoint)?,
        "{kind} final state"
    );
    Ok(())
}

#[test]
fn aggregation_keeps_references_for_missing_values_and_eviction_changes_membership() -> Result {
    let mut ungrouped = event("ungrouped", 15, "start", Some(100));
    ungrouped.fields.remove("host");
    let events = [
        event("first", 10, "start", Some(2)),
        event("missing", 11, "start", None),
        event("duplicate", 12, "start", Some(2)),
        event("high", 14, "start", Some(10)),
        ungrouped,
        event("edge", 20, "start", Some(6)),
        event("after", 21, "start", Some(6)),
    ];
    let first_four = [
        ("first", 10),
        ("missing", 11),
        ("duplicate", 12),
        ("high", 14),
    ];
    let at_edge = [
        ("first", 10),
        ("missing", 11),
        ("duplicate", 12),
        ("high", 14),
        ("edge", 20),
    ];
    let after_edge = [
        ("missing", 11),
        ("duplicate", 12),
        ("high", 14),
        ("edge", 20),
        ("after", 21),
    ];
    // At second 20 the values are [2, 2, 6, 10], including the exact lower bound.
    // At second 21 they are [2, 6, 6, 10]. Missing and ungrouped values contribute no number.
    for (kind, condition, edge, after) in [
        ("event_count", "  condition: {gte: 4}\n", 5.0, 5.0),
        (
            "value_count",
            "  condition: {field: value, gte: 3}\n",
            3.0,
            3.0,
        ),
        (
            "value_sum",
            "  condition: {field: value, gte: 20}\n",
            20.0,
            24.0,
        ),
        (
            "value_avg",
            "  condition: {field: value, gte: 5}\n",
            5.0,
            6.0,
        ),
        (
            "value_median",
            "  condition: {field: value, gte: 4}\n",
            4.0,
            6.0,
        ),
        (
            "value_percentile",
            "  condition: {field: value, percentile: 75, gte: 7}\n",
            7.0,
            7.0,
        ),
    ] {
        let mut expected = Vec::new();
        if kind == "event_count" {
            expected.push(Emission {
                trigger: ("high", 14),
                aggregate: 4.0,
                refs: &first_four,
            });
        }
        expected.extend([
            Emission {
                trigger: ("edge", 20),
                aggregate: edge,
                refs: &at_edge,
            },
            Emission {
                trigger: ("after", 21),
                aggregate: after,
                refs: &after_edge,
            },
        ]);
        verify_replay(
            &package(kind, condition, 0, false)?,
            &events,
            &expected,
            kind,
        )?;
    }
    Ok(())
}

#[test]
fn reversed_arrival_qualifies_only_the_unordered_operator() -> Result {
    let events = [
        event("reverse-finish", 10, "finish", None),
        event("start", 11, "start", None),
        event("forward-finish", 20, "finish", None),
        event("expired", 22, "finish", None),
    ];
    let reversed_refs = [("reverse-finish", 10), ("start", 11)];
    let forward_refs = [
        ("reverse-finish", 10),
        ("start", 11),
        ("forward-finish", 20),
    ];
    let expected = [
        Emission {
            trigger: ("start", 11),
            aggregate: 2.0,
            refs: &reversed_refs,
        },
        Emission {
            trigger: ("forward-finish", 20),
            aggregate: 2.0,
            refs: &forward_refs,
        },
    ];
    verify_replay(
        &package("temporal", "", 0, false)?,
        &events,
        &expected,
        "temporal",
    )?;
    verify_replay(
        &package("temporal_ordered", "", 0, false)?,
        &events,
        &expected[1..],
        "temporal_ordered",
    )
}

#[test]
fn suppressed_matches_keep_accumulating_after_reset_and_late_work_cannot_change_state() -> Result {
    let kind = "event_count";
    let package = package(kind, "  condition: {gte: 2}\n", 5, true)?;
    let events = [
        event("first", 10, "start", None),
        event("reset", 11, "start", None),
        event("during-a", 12, "start", None),
        event("during-b", 13, "start", None),
        event("deadline", 16, "start", None),
        event("after-reset", 17, "start", None),
    ];
    let expected = [
        Emission {
            trigger: ("reset", 11),
            aggregate: 2.0,
            refs: &[("first", 10), ("reset", 11)],
        },
        Emission {
            trigger: ("deadline", 16),
            aggregate: 3.0,
            refs: &[("during-a", 12), ("during-b", 13), ("deadline", 16)],
        },
    ];
    verify_replay(&package, &events, &expected, kind)?;

    let package = Package::admit(&package)?;
    let first = run_stream(&package, &task(&events[..4], 0, None)?, None)?;
    let bytes = encode(&first.checkpoint)?;
    let checkpoint = StreamCheckpoint::restore(&bytes, &first.receipt.checkpoint_sha256)?;
    let mut late = task(&[event("late", 12, "start", None)], 4, Some(&checkpoint))?;
    late.watermark = 13;
    assert!(matches!(
        run_stream(&package, &late, Some(&checkpoint)),
        Err(Error::Contract(Violation::Event))
    ));
    assert_eq!(encode(&checkpoint)?, bytes);
    let next = run_stream(
        &package,
        &task(&events[4..], 4, Some(&checkpoint))?,
        Some(&checkpoint),
    )?;
    assert_emissions(&next.receipt.matches, &expected[1..], kind)
}

#[test]
fn temporal_pressure_removes_the_oldest_contribution_even_on_tied_timestamps() -> Result {
    let events = [
        event("a", 10, "start", None),
        event("b", 10, "start", None),
        event("c", 10, "start", None),
        event("d", 11, "finish", None),
    ];
    for kind in ["temporal", "temporal_ordered"] {
        let mut doc: serde_json::Value = serde_json::from_slice(&package(kind, "", 0, false)?)?;
        doc["stream"] = json!({"on_capacity":"evict_oldest","max_entries_per_group":1});
        assert!(matches!(
            Package::admit(&encode(&doc)?),
            Err(Error::CountCapacity { .. })
        ));
        doc["stream"]["max_entries_per_group"] = json!(2);
        verify_replay(
            &encode(&doc)?,
            &events,
            &[Emission {
                trigger: ("d", 11),
                aggregate: 2.0,
                refs: &[("b", 10), ("c", 10), ("d", 11)],
            }],
            kind,
        )?;
    }
    Ok(())
}
