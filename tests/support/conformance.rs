//! Explicit expected business results, shared by native and real SQL qualification.
use detectr::{Error, Package, StreamTask, Violation, run_stream};
use enrichr::{decode, encode};
use serde_json::{Value, json};

const DISTINCT_RULES: &str = include_str!("../fixtures/conformance/distinct-rules.yml");

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RuleProfile {
    Detection,
    EventCount,
    DistinctExecutables,
}

impl RuleProfile {
    pub fn rule_id(self) -> &'static str {
        match self {
            Self::Detection => "tool",
            Self::EventCount => "repeated",
            Self::DistinctExecutables => "distinct-executables",
        }
    }

    pub fn expected_count(self, case: &Value) -> Option<u64> {
        match self {
            Self::Detection => None,
            Self::EventCount => case["correlations"].as_u64(),
            Self::DistinctExecutables => case["distinct_executables"]["count"].as_u64(),
        }
    }
}
pub fn corpus() -> Result<Value, Error> {
    Ok(decode(include_bytes!(
        "../fixtures/conformance/cases.json"
    ))?)
}
pub fn package(mode: &str, profile: RuleProfile) -> Result<Package, Error> {
    let mut rules = include_str!("../fixtures/conformance/rules.yml").to_owned();
    match profile {
        RuleProfile::Detection => {}
        RuleProfile::EventCount => rules.push_str("---\ntitle: Repeated tool\nid: repeated\ngenerate: true\ncorrelation:\n  type: event_count\n  rules: [tool]\n  group-by: [process.executable]\n  timespan: 5s\n  window: sliding\n  condition: {gte: 2}\n"),
        RuleProfile::DistinctExecutables => rules = DISTINCT_RULES.to_owned(),
    }
    let mut doc = json!({"format":"detectr.package/2","id":"conformance","revision":"1","mode":mode,"rules":rules,"checks":[]});
    if mode == "streaming" {
        doc["stream"] =
            json!({"max_groups":8,"max_entries":32,"suppress_seconds":0,"reset_on_match":false});
    }
    Package::admit(&encode(&doc)?)
}
fn task(
    rows: &Value,
    predecessor: Option<&detectr::StreamCheckpoint>,
    from: u64,
    watermark: u64,
) -> Result<StreamTask, Error> {
    let rows = rows.as_array().ok_or(Error::Contract(Violation::Batch))?;
    let mut events = Vec::new();
    for r in rows {
        let micros = r["at_us"]
            .as_i64()
            .ok_or(Error::Contract(Violation::Event))?;
        let at = detectr::contracts::UnixMicros::new(micros)
            .floor_seconds()
            .map_err(|_| Error::Contract(Violation::Event))?
            .get();
        events.push(json!({"id":r["id"],"at":at,"logsource":{"product":"windows","category":"process_creation"},"fields":{"process.executable":r["executable"]}}));
    }
    Ok(decode(&encode(
        &json!({"format":"detectr.stream-task/1","stream_id":"conformance","from_offset":from,"predecessor_sha256":predecessor.map(detectr::StreamCheckpoint::pin),"watermark":watermark,
        "batch":{"format":"detectr.batch/1","tenant":"dmz","evaluated_at":20,"events":events}}),
    )?)?)
}
pub fn verify_streaming() -> Result<Value, Box<dyn std::error::Error>> {
    let corpus = corpus()?;
    let cases = corpus["cases"].as_array().ok_or("missing cases")?;
    let mut reports = Vec::new();
    for case in cases {
        let package = package("streaming", RuleProfile::Detection)?;
        let watermark = if case["late"].is_array() { 12 } else { 15 };
        let task = task(&case["rows"], None, 0, watermark)?;
        let result = run_stream(&package, &task, None);
        if case["stream"] == "event" {
            assert!(
                matches!(result, Err(Error::Contract(Violation::Event))),
                "{}",
                case["id"]
            );
            let mut report = json!({"case":case["id"],"refusal":"contract.event"});
            if let Some(expected) = case["strict_stream_refusal"].as_str() {
                let mut strict = task;
                strict.format = "detectr.stream-task/2".into();
                strict.watermark *= 1_000_000_000;
                strict.batch.format = "detectr.batch/2".into();
                strict.batch.evaluated_at *= 1_000_000_000;
                let rows = case["rows"].as_array().ok_or("missing precise rows")?;
                for (event, row) in strict.batch.events.iter_mut().zip(rows) {
                    event.at = row["at_us"]
                        .as_u64()
                        .and_then(|time| time.checked_mul(1_000))
                        .ok_or("invalid precise event instant")?;
                }
                let error = run_stream(&package, &strict, None)
                    .err()
                    .ok_or("strict stream admitted fractional input")?;
                let code = error.diagnostic().code;
                assert_eq!(code, expected, "{}", case["id"]);
                report["strict_refusal"] = json!(code);
            }
            reports.push(report);
            continue;
        }
        let result = result?;
        let mut ids = result
            .receipt
            .matches
            .iter()
            .map(|m| m.trigger_event_id.as_str())
            .collect::<Vec<_>>();
        ids.sort();
        assert_eq!(json!(ids), case["stream"], "{}", case["id"]);
        assert_eq!(
            encode(&result)?,
            encode(&run_stream(&package, &task, None)?)?,
            "stable replay"
        );
        let restored = restore(&result.checkpoint)?;
        let fresh = self::package("streaming", RuleProfile::Detection)?;
        let resumed = self::task(&json!([]), Some(&restored), result.receipt.to_offset, 16)?;
        assert_eq!(
            encode(&run_stream(&package, &resumed, Some(&result.checkpoint))?)?,
            encode(&run_stream(&fresh, &resumed, Some(&restored))?)?,
            "restart continuation"
        );
        if case["late"].is_array() {
            let next = self::task(&case["late"], Some(&restored), result.receipt.to_offset, 15)?;
            assert!(matches!(
                run_stream(&fresh, &next, Some(&restored)),
                Err(Error::Contract(Violation::Event))
            ));
        }
        if let Some(expected) = RuleProfile::EventCount.expected_count(case) {
            let correlated = run_stream(
                &self::package("streaming", RuleProfile::EventCount)?,
                &task,
                None,
            )?;
            let restored = restore(&correlated.checkpoint)?;
            let next = self::task(
                &json!([{"id":"resume","at_us":16000000,"executable":"tool.exe"}]),
                Some(&restored),
                correlated.receipt.to_offset,
                16,
            )?;
            assert_eq!(
                encode(&run_stream(
                    &self::package("streaming", RuleProfile::EventCount)?,
                    &next,
                    Some(&correlated.checkpoint)
                )?)?,
                encode(&run_stream(
                    &self::package("streaming", RuleProfile::EventCount)?,
                    &next,
                    Some(&restored)
                )?)?,
                "restored correlation state"
            );
            assert_eq!(
                correlated
                    .receipt
                    .matches
                    .iter()
                    .filter(|m| m.rule_id == RuleProfile::EventCount.rule_id())
                    .count() as u64,
                expected,
                "{}",
                case["id"]
            );
        }
        let mut report = json!({"case":case["id"],"receipt":result.receipt,"replay_identical":true,"restart_identical":true});
        let distinct = RuleProfile::DistinctExecutables;
        if let Some(expected) = distinct.expected_count(case) {
            let result = run_stream(&self::package("streaming", distinct)?, &task, None)?;
            let triggers: Vec<_> = result
                .receipt
                .matches
                .iter()
                .map(|hit| {
                    assert_eq!(hit.rule_id, distinct.rule_id());
                    hit.trigger_event_id.as_str()
                })
                .collect();
            assert_eq!(triggers.len() as u64, expected, "{}", case["id"]);
            assert_eq!(
                json!(triggers),
                case["distinct_executables"]["native_triggers"]
            );
            report["distinct_executable_triggers"] = json!(triggers);
        }
        reports.push(report);
    }
    Ok(json!(reports))
}

pub fn verify_coverage() -> Result<Value, Box<dyn std::error::Error>> {
    use detectr::coverage::{CoverageRequirement, SourceCoverage, assess_coverage};
    let corpus = corpus()?;
    let requirement: CoverageRequirement = serde_json::from_value(
        json!({"tenant":"dmz","role":"process","source":"fixture","window":{"from":10000000,"to":15000000},"max_clock_error_us":1,"max_observation_age_us":1000000}),
    )?;
    let mut reports = Vec::new();
    for case in corpus["coverage"].as_array().ok_or("coverage cases")? {
        let source: SourceCoverage = serde_json::from_value(
            json!({"tenant":"dmz","source":"fixture","evidence_sha256":"a".repeat(64),"observed_at_us":16000000,"complete":if case["complete"]==true {json!({"from":5000000,"to":16000000})}else{Value::Null},"progress_us":16000000,"clock_error_us":case["clock_error_us"],"gaps":case["gaps"]}),
        )?;
        let report = assess_coverage(
            std::slice::from_ref(&requirement),
            std::slice::from_ref(&source),
            16000000,
        )?;
        assert_eq!(json!(report.roles[0].reasons), case["reasons"]);
        assert_eq!(report.sufficient(), case["id"] == "complete");
        assert_eq!(
            encode(&report)?,
            encode(&assess_coverage(
                std::slice::from_ref(&requirement),
                &[source],
                16000000
            )?)?
        );
        reports.push(json!({"case":case["id"],"report":report}));
    }
    Ok(json!(reports))
}

fn restore(checkpoint: &detectr::StreamCheckpoint) -> Result<detectr::StreamCheckpoint, Error> {
    let bytes = encode(checkpoint)?;
    detectr::StreamCheckpoint::restore(&bytes, &enrichr::digest(&bytes))
}
pub fn fixture_pins() -> Value {
    json!({"corpus_sha256":enrichr::digest(include_bytes!("../fixtures/conformance/cases.json")),
        "rules_sha256":enrichr::digest(include_bytes!("../fixtures/conformance/rules.yml")),
        "distinct_rules_sha256":enrichr::digest(DISTINCT_RULES.as_bytes())})
}
