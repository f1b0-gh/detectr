//! Replay a real Normalizr publication. This is not a live provider/custody test.
use detectr::{
    DecisionDisposition, DecisionPolicy, IocPackage, IocSnapshot, Package, ProjectionPlan,
    RetainedDecisionEvidence, RetainedNormalizedInput, StreamTask, assess, decide, evaluate,
    match_iocs, project_events, run_stream,
};
use enrichr::{Snapshot, decode, digest, encode};
use serde_json::{Value, json};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;
const BASE: u64 = 1_716_811_200;
const OBJECT: &str = "d1fb453a0e9482733bc2bb2a46554e0acaecb41bc4291032e176aa1bbae94a8f";
const RULES: &str = "title: Creation\nid: creation\nlogsource: {product: windows, category: process_creation}\ndetection: {sel: {process.executable: tool.exe}, condition: sel}\n---\ntitle: Access\nid: access\nlogsource: {product: windows, category: process_access}\ndetection: {sel: {event.code: '10', TargetImage: lsass.exe, GrantedAccess: 4112}, condition: sel}\n---\ntitle: Connection\nid: connection\nlogsource: {product: network, category: connection}\ndetection: {sel: {destination.ip: 10.0.0.2, destination.port: 443}, condition: sel}\n";
fn identities<T: Ord>(values: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut values: Vec<_> = values.into_iter().collect();
    values.sort();
    values
}

#[test]
fn identity_oracle_preserves_duplicate_emissions() {
    assert_ne!(identities(["a", "a", "b"]), identities(["a", "b"]));
}

fn id(ordinal: usize) -> String {
    format!("{OBJECT}:{ordinal}")
}
fn lines(bytes: &[u8]) -> TestResult<Vec<Value>> {
    bytes
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| Ok(decode(line)?))
        .collect()
}
fn projected() -> TestResult<detectr::ProjectedBatch> {
    let receipt_bytes = include_bytes!("fixtures/normalizr-v3/receipt.json");
    let events_bytes = include_bytes!("fixtures/normalizr-v3/events.ndjson");
    let outcomes_bytes = include_bytes!("fixtures/normalizr-v3/outcomes.ndjson");
    let layout_bytes = include_bytes!("fixtures/normalizr-v3/layout.json");
    let raw_bytes = include_bytes!("fixtures/normalizr-v3/input.ndjson");
    let pins: Value = decode(include_bytes!("fixtures/normalizr-v3/pins.json"))?;
    for (name, bytes) in [
        ("receipt.json", receipt_bytes.as_slice()),
        ("events.ndjson", events_bytes.as_slice()),
        ("outcomes.ndjson", outcomes_bytes.as_slice()),
        ("layout.json", layout_bytes.as_slice()),
        ("input.ndjson", raw_bytes.as_slice()),
    ] {
        assert_eq!(pins[name], digest(bytes), "{name}");
    }
    let receipt: Value = decode(receipt_bytes)?;
    let layout: Value = decode(layout_bytes)?;
    assert_eq!(receipt["id"], OBJECT);
    for (name, bytes) in [
        ("output_sha256", events_bytes.as_slice()),
        ("outcomes_sha256", outcomes_bytes.as_slice()),
        ("layout_sha256", layout_bytes.as_slice()),
        ("input_sha256", raw_bytes.as_slice()),
    ] {
        assert_eq!(receipt[name], digest(bytes));
    }
    assert_eq!(receipt["schema_id"], layout["schema_id"]);
    assert_eq!(receipt["schema_sha256"], layout["schema_sha256"]);
    let events = lines(events_bytes)?;
    let outcomes = lines(outcomes_bytes)?;
    assert_eq!((events.len(), outcomes.len()), (9, 9));
    assert_eq!(receipt["records"], 9);
    assert_eq!(receipt["accepted"], 9);
    let mut rows = Vec::new();
    for (ordinal, (outcome, payload)) in outcomes.iter().zip(&events).enumerate() {
        assert_eq!(outcome["ordinal"], ordinal);
        assert_eq!(outcome["occurrence"], id(ordinal));
        assert_eq!(outcome["status"], "accepted");
        assert_eq!(outcome["issues"], json!([]));
        assert_eq!(outcome["fields"], *payload);
        rows.push(json!({"ordinal":ordinal,"profile":outcome["profile"],"payload":payload}));
    }
    let input = json!({"format":"detectr.normalized-input/1","tenant":"fixture","accepted_offset":0,"rows":rows,
        "source":{"object_id":OBJECT,"receipt_sha256":digest(receipt_bytes),"output_sha256":receipt["output_sha256"],"outcomes_sha256":receipt["outcomes_sha256"],"layout_sha256":receipt["layout_sha256"],"schema_id":receipt["schema_id"],"schema_sha256":receipt["schema_sha256"],"records":receipt["records"],"accepted":receipt["accepted"]}});
    let bytes = encode(&input)?;
    let retained = RetainedNormalizedInput::admit(&bytes, &digest(&bytes))?;
    let plan = ProjectionPlan::admit(include_bytes!("fixtures/normalizr-v3/projection.json"))?;
    Ok(project_events(&plan, &retained, BASE + 30)?)
}
fn package_doc() -> Value {
    json!({"format":"detectr.package/1","id":"normalized-fixture","revision":"1","mode":"streaming","rules":RULES,"checks":[
        {"rule_id":"access","role":"process_provenance","source":"process","subject_field":"process.entity_id","max_age":60},
        {"rule_id":"access","role":"asset_criticality","source":"asset","subject_field":"host.name","max_age":60},
        {"rule_id":"access","role":"hash_reputation","source":"binary","subject_from":{"kind":"process_sha256","source":"process"},"max_age":60},
        {"rule_id":"access","role":"activity_authorization","source":"activity","subject_field":"detectr.occurrence_id","max_age":60}]})
}
#[test]
fn actual_normalizr_shapes_feed_sigma_without_type_or_identity_loss() -> TestResult<()> {
    let output = projected()?;
    assert_eq!(output.batch.events.len(), 9);
    assert_eq!(output.receipt.rounded_events, 3);
    let access = &output.batch.events[2];
    assert_eq!(access.id, id(2));
    assert_eq!(access.fields["GrantedAccess"], 4112);
    assert_eq!(
        access.fields["process.entity_id"],
        "abcdef01-0000-0000-0000-000000000001"
    );
    assert_eq!(
        access.fields["detectr.timestamp_ns"],
        1_716_811_200_123_456_700i64
    );
    assert_eq!(
        output.batch.events[7].fields["detectr.timestamp_ns"],
        1_716_811_211_123_456_789i64
    );
    let p = Package::admit(&encode(&package_doc())?)?;
    let receipt = evaluate(&p, &output.batch)?;
    assert_eq!(receipt.processed, 9);
    let pairs = identities(
        receipt
            .matches
            .iter()
            .map(|m| (m.rule_id.as_str(), m.event_id.clone())),
    );
    assert_eq!(
        pairs,
        identities([
            ("creation", id(0)),
            ("connection", id(1)),
            ("access", id(2)),
            ("connection", id(7))
        ])
    );
    let creation = receipt
        .matches
        .iter()
        .find(|m| m.rule_id == "creation")
        .ok_or("creation missing")?;
    assert!(
        assess(&p, &output.batch, creation, &[])?
            .requests
            .is_empty()
    );
    let mut absent = package_doc();
    absent["rules"] = json!(
        RULES
            .replace("tool.exe", "absent.exe")
            .replace("lsass.exe", "absent.exe")
            .replace("10.0.0.2", "192.0.2.9")
    );
    let zero = evaluate(&Package::admit(&encode(&absent)?)?, &output.batch)?;
    assert_eq!(zero.processed, 9);
    assert!(zero.matches.is_empty());
    Ok(())
}
#[test]
fn normalized_ip_hits_alert_directly_and_retractions_do_not_rewrite_replay() -> TestResult<()> {
    let output = projected()?;
    let p = IocPackage::admit(&encode(
        &json!({"format":"detectr.ioc-package/2","id":"cti","revision":"1","mode":"streaming","source":"fixture-threats","bindings":[{"kind":"ip","field":"destination.ip","max_age":60}]}),
    )?)?;
    let mut feed = json!({"format":"detectr.ioc-snapshot/2","tenant":"fixture","source":"fixture-threats","revision":"1","retrieved_at":BASE,"expires_at":BASE+60,"coverage":"complete","indicators":[{"id":"fixture-ip","kind":"ip","value":"10.0.0.2","observed_at":BASE,"applies_from":BASE,"applies_until":BASE+60,"expires_at":BASE+60}]});
    let old: IocSnapshot = decode(&encode(&feed)?)?;
    let initial = match_iocs(&p, &old, &output.batch)?;
    assert_eq!(initial.processed, 9);
    assert_eq!(initial.missing_field_values, 6);
    assert!(!initial.coverage_complete);
    assert_eq!(
        identities(initial.alerts.iter().map(|a| a.event_id.clone())),
        identities([id(1), id(7), id(8)])
    );
    feed["revision"] = json!("2");
    feed["retrieved_at"] = json!(BASE + 31);
    feed["indicators"][0]["revoked_at"] = json!(BASE + 31);
    let new: IocSnapshot = decode(&encode(&feed)?)?;
    let mut later = output.batch.clone();
    later.evaluated_at = BASE + 35;
    let revoked = match_iocs(&p, &new, &later)?;
    assert!(revoked.alerts.is_empty());
    assert_eq!(revoked.revoked_indicators, vec!["fixture-ip"]);
    assert_eq!(
        encode(&initial)?,
        encode(&match_iocs(&p, &old, &output.batch)?)?
    );
    Ok(())
}
#[test]
fn projected_network_profiles_share_an_explicit_streaming_correlation() -> TestResult<()> {
    let output = projected()?;
    let mut doc = package_doc();
    doc["format"] = json!("detectr.package/2");
    doc["rules"] = json!(format!(
        "{RULES}---\ntitle: Repeated destination\nid: repeated\ncorrelation:\n  type: event_count\n  rules: [connection]\n  group-by: [destination.ip]\n  timespan: 20s\n  condition: {{gte: 2}}\n"
    ));
    let p = Package::admit(&encode(&doc)?)?;
    let task = StreamTask {
        format: "detectr.stream-task/1".into(),
        stream_id: "normalized-fixture".into(),
        from_offset: 0,
        predecessor_sha256: None,
        watermark: BASE + 11,
        batch: output.batch,
    };
    let first = run_stream(&p, &task, None)?;
    let correlation = first
        .receipt
        .matches
        .iter()
        .find(|m| m.rule_id == "repeated")
        .ok_or("missing correlation")?;
    assert_eq!(correlation.trigger_event_id, id(7));
    let body = correlation
        .correlation
        .as_ref()
        .ok_or("missing correlation body")?;
    assert_eq!(
        identities(
            body.matching_events
                .iter()
                .map(|e| (e.event_id.clone(), e.at))
        ),
        identities([(id(1), BASE), (id(7), BASE + 11)])
    );
    assert_eq!(
        body.group,
        vec![("destination.ip".into(), "10.0.0.2".into())]
    );
    // Referenced connection detections are correlation-only by default in RSigma.
    assert_eq!(
        identities(
            first
                .receipt
                .matches
                .iter()
                .map(|m| (m.rule_id.as_str(), m.trigger_event_id.clone()))
        ),
        identities([("creation", id(0)), ("access", id(2)), ("repeated", id(7))])
    );
    assert_eq!(
        encode(&first.receipt)?,
        encode(&run_stream(&p, &task, None)?.receipt)?
    );
    let successor = StreamTask {
        format: "detectr.stream-task/1".into(),
        stream_id: task.stream_id.clone(),
        from_offset: 9,
        predecessor_sha256: Some(first.checkpoint.pin().into()),
        watermark: BASE + 12,
        batch: detectr::Batch {
            format: "detectr.batch/1".into(),
            tenant: "fixture".into(),
            evaluated_at: BASE + 30,
            events: vec![],
            limits: detectr::TaskLimits::default(),
        },
    };
    assert!(
        run_stream(&p, &successor, Some(&first.checkpoint))?
            .receipt
            .matches
            .is_empty()
    );
    Ok(())
}
#[test]
fn normalized_process_access_requests_targeted_proof_and_binds_occurrence_authorization()
-> TestResult<()> {
    let output = projected()?;
    let p = Package::admit(&encode(&package_doc())?)?;
    let receipt = evaluate(&p, &output.batch)?;
    let observation = receipt
        .matches
        .iter()
        .find(|m| m.rule_id == "access")
        .ok_or("access missing")?;
    let policy = json!({"format":"detectr.decision-policy/1","id":"fixture-review","revision":"1","package_sha256":p.pin(),"rule_id":"access","profile":"approved_diagnostic_process_v1","review":{"status":"reviewed","reviewer":"fixture-owner","reference":"synthetic-review","reviewed_at":BASE,"valid_until":BASE+60}});
    let bytes = encode(&policy)?;
    let policy = DecisionPolicy::admit(&p, &bytes, &digest(&bytes))?;
    let initial = decide(&p, &output.batch, observation, &policy, &[])?;
    let value: Value = decode(&encode(&initial)?)?;
    assert_eq!(value["requests"].as_array().map(Vec::len), Some(3));
    let definitions = [
        (
            "process",
            "process_provenance",
            json!({"kind":"process","value":"abcdef01-0000-0000-0000-000000000001"}),
            json!({"kind":"provenance","value":format!("sha256:{}","a".repeat(64))}),
        ),
        (
            "asset",
            "asset_criticality",
            json!({"kind":"asset","value":"ws"}),
            json!({"kind":"criticality","value":3}),
        ),
        (
            "activity",
            "activity_authorization",
            json!({"kind":"activity","value":id(2)}),
            json!({"kind":"authorization","value":true}),
        ),
        (
            "binary",
            "hash_reputation",
            json!({"kind":"hash","value":"a".repeat(64)}),
            json!({"kind":"classification","value":"approved_diagnostic_binary"}),
        ),
    ];
    let mut sources = Vec::new();
    for (name, role, subject, value) in definitions {
        let snapshot: Snapshot = decode(&encode(
            &json!({"format":"enrichr.snapshot/1","source":name,"revision":"synthetic-1","records":[{"id":format!("{name}-proof"),"tenant":"fixture","role":role,"subject":subject,"value":value,"observed_at":BASE,"retrieved_at":BASE,"applies_from":BASE,"applies_until":BASE+60,"expires_at":BASE+60}]}),
        )?)?;
        let bytes = encode(&snapshot)?;
        sources.push(RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))?);
        if name == "activity" {
            let next = decide(&p, &output.batch, observation, &policy, &sources)?;
            let v: Value = decode(&encode(&next)?)?;
            assert_eq!(v["requests"].as_array().map(Vec::len), Some(1));
            assert_eq!(v["requests"][0]["subject"]["value"], "a".repeat(64));
        }
    }
    let final_decision = decide(&p, &output.batch, observation, &policy, &sources)?;
    assert_eq!(final_decision.disposition(), DecisionDisposition::Dismiss);
    let v: Value = decode(&encode(&final_decision)?)?;
    assert_eq!(v["event_ids"], json!([id(2)]));
    assert_eq!(v["obligations"].as_array().map(Vec::len), Some(4));
    assert!(!output.batch.events[2].fields.contains_key("hash"));
    Ok(())
}
