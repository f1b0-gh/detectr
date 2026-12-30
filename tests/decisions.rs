use detectr::{
    Batch, DecisionDisposition, DecisionPolicy, Error, Package, RetainedDecisionEvidence, decide,
    evaluate,
};
use enrichr::{Fact, Record, Role, Snapshot, Subject, decode, digest, encode};
use serde_json::{Value, json};

fn package_doc() -> Value {
    let checks = [
        ("process_provenance", "process", "process.id"),
        ("asset_criticality", "asset", "host.id"),
        ("hash_reputation", "binary", "hash"),
        ("activity_authorization", "activity", "activity.id"),
    ];
    json!({"format":"detectr.package/1","id":"diagnostic","revision":"1","mode":"streaming",
        "rules":"title: LSASS access\nid: lsass\nlogsource: {product: windows, category: process_access}\ndetection: {sel: {TargetImage|endswith: '\\lsass.exe'}, condition: sel}\n",
        "checks":checks.iter().map(|(role,source,field)|json!({"rule_id":"lsass","role":role,"source":source,"subject_field":field,"max_age":30})).collect::<Vec<_>>()})
}
fn batch() -> Result<Batch, Error> {
    Ok(decode(&encode(
        &json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":20,"events":[{
            "id":"e1","at":15,"logsource":{"product":"windows","category":"process_access"},
            "fields":{"TargetImage":"C:\\Windows\\System32\\lsass.exe","process.id":"process-1","host.id":"asset-1","hash":"a".repeat(64),"activity.id":"e1"}
        }]}),
    )?)?)
}
fn policy_doc(p: &Package) -> Value {
    json!({"format":"detectr.decision-policy/1","id":"reviewed-diagnostic","revision":"1","package_sha256":p.pin(),"rule_id":"lsass","profile":"approved_diagnostic_v1",
        "review":{"status":"reviewed","reviewer":"service-owner","reference":"review-1","reviewed_at":10,"valid_until":30}})
}
fn policy(p: &Package, v: &Value) -> Result<DecisionPolicy, Error> {
    let bytes = encode(v)?;
    DecisionPolicy::admit(p, &bytes, &digest(&bytes))
}
fn snapshots() -> Vec<Snapshot> {
    [
        (
            "process",
            Role::ProcessProvenance,
            Subject::Process("process-1".into()),
            Fact::Provenance(format!("sha256:{}", "a".repeat(64))),
        ),
        (
            "asset",
            Role::AssetCriticality,
            Subject::Asset("asset-1".into()),
            Fact::Criticality(3),
        ),
        (
            "binary",
            Role::HashReputation,
            Subject::Hash("a".repeat(64)),
            Fact::Classification("approved_diagnostic_binary".into()),
        ),
        (
            "activity",
            Role::ActivityAuthorization,
            Subject::Activity("e1".into()),
            Fact::Authorization(true),
        ),
    ]
    .into_iter()
    .map(|(source, role, subject, value)| Snapshot {
        format: "enrichr.snapshot/1".into(),
        source: source.into(),
        revision: "r1".into(),
        records: vec![Record {
            id: format!("{source}-record"),
            tenant: "acme".into(),
            subject,
            role,
            value,
            observed_at: 10,
            retrieved_at: 12,
            applies_from: 0,
            applies_until: 25,
            expires_at: 40,
        }],
    })
    .collect()
}
fn retained(snapshots: &[Snapshot]) -> Result<Vec<RetainedDecisionEvidence>, Error> {
    snapshots
        .iter()
        .map(|s| {
            let bytes = encode(s)?;
            RetainedDecisionEvidence::admit(&bytes, &digest(&bytes))
        })
        .collect()
}
fn fixture() -> Result<(Package, Batch, DecisionPolicy), Error> {
    let p = Package::admit(&encode(&package_doc())?)?;
    let policy = policy(&p, &policy_doc(&p))?;
    Ok((p, batch()?, policy))
}

#[test]
fn admitted_match_decision_preserves_original_binding_and_evidence() -> Result<(), Error> {
    let (p, b, policy) = fixture()?;
    let matches = evaluate(&p, &b)?;
    let input = detectr::MatchAssessmentInput::prepare(&p, &b, &matches.matches[0])?;
    let sources = retained(&snapshots())?;
    assert_eq!(
        encode(&decide(&p, &b, &matches.matches[0], &policy, &sources)?)?,
        encode(&detectr::decide_match(&p, &input, &policy, &sources)?)?
    );
    let document: Value = decode(&encode(&detectr::decide_match(
        &p, &input, &policy, &sources,
    )?)?)?;
    assert_eq!(
        document["input_sha256"],
        digest(&encode(&(&b, &matches.matches[0]))?)
    );
    Ok(())
}

#[test]
fn reviewed_diagnostic_requires_four_cited_scoped_obligations() -> Result<(), Error> {
    let (p, b, policy) = fixture()?;
    let matches = evaluate(&p, &b)?;
    assert_eq!(matches.matches.len(), 1);
    let result = decide(
        &p,
        &b,
        &matches.matches[0],
        &policy,
        &retained(&snapshots())?,
    )?;
    assert_eq!(result.disposition(), DecisionDisposition::Dismiss);
    let bytes = encode(&result)?;
    let v: Value = decode(&bytes)?;
    assert_eq!(v["obligations"].as_array().map(Vec::len), Some(4));
    assert!(
        v["obligations"]
            .as_array()
            .ok_or(Error::Contract(detectr::Violation::Evidence))?
            .iter()
            .all(|o| o["status"] == "satisfied"
                && o["citations"].as_array().is_some_and(|c| c.len() == 1))
    );
    result.verify_proposal(&bytes)?;
    let mut forged = v.clone();
    forged["obligations"][0]["citations"][0]["record_id"] = json!("other-record");
    assert!(result.verify_proposal(&encode(&forged)?).is_err());
    forged = v;
    forged["policy_sha256"] = json!("0".repeat(64));
    assert!(result.verify_proposal(&encode(&forged)?).is_err());
    Ok(())
}

#[test]
fn reputation_and_unbound_process_or_activity_never_dismiss() -> Result<(), Error> {
    let (p, b, policy) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    for (index, value) in [
        (0, Fact::Provenance("resolved".into())),
        (0, Fact::Provenance(format!("sha256:{}", "b".repeat(64)))),
        (1, Fact::Criticality(5)),
        (2, Fact::Classification("benign".into())),
        (3, Fact::Authorization(false)),
    ] {
        let mut sources = snapshots();
        sources[index].records[0].value = value;
        let result = decide(&p, &b, obs, &policy, &retained(&sources)?)?;
        assert_eq!(result.disposition(), DecisionDisposition::Escalate);
    }
    let mut other = b.clone();
    other.events[0]
        .fields
        .insert("activity.id".into(), json!("different-activity"));
    let obs = &evaluate(&p, &other)?.matches[0];
    let mut sources = snapshots();
    sources[3].records[0].subject = Subject::Activity("different-activity".into());
    assert_eq!(
        decide(&p, &other, obs, &policy, &retained(&sources)?)?.disposition(),
        DecisionDisposition::Escalate
    );
    Ok(())
}

#[test]
fn missing_sources_request_only_relevant_gaps_and_contradictions_stop_requests() -> Result<(), Error>
{
    let (p, b, policy) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let sources = snapshots();
    let result = decide(&p, &b, obs, &policy, &retained(&sources[..2])?)?;
    assert_eq!(result.disposition(), DecisionDisposition::NeedsEvidence);
    let value: Value = decode(&encode(&result)?)?;
    assert_eq!(value["requests"].as_array().map(Vec::len), Some(2));
    let mut contradicted = sources[..1].to_vec();
    contradicted[0].records[0].value = Fact::Provenance("untrusted".into());
    let result = decide(&p, &b, obs, &policy, &retained(&contradicted)?)?;
    assert_eq!(result.disposition(), DecisionDisposition::Escalate);
    assert_eq!(decode::<Value>(&encode(&result)?)?["requests"], json!([]));
    Ok(())
}

#[test]
fn draft_future_and_exactly_expired_reviews_cannot_authorize_or_trigger_lookups()
-> Result<(), Error> {
    let (p, b, _) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    for (key, value) in [
        ("status", json!("draft")),
        ("reviewed_at", json!(21)),
        ("valid_until", json!(20)),
    ] {
        let mut doc = policy_doc(&p);
        doc["review"][key] = value;
        let result = decide(&p, &b, obs, &policy(&p, &doc)?, &[])?;
        assert_eq!(result.disposition(), DecisionDisposition::Inconclusive);
        let v: Value = decode(&encode(&result)?)?;
        assert_eq!(v["reason"], "review_required");
        assert_eq!(v["requests"], json!([]));
    }
    Ok(())
}

#[test]
fn retained_snapshot_resolving_exposes_conflicts_and_original_time_boundaries() -> Result<(), Error>
{
    let (p, b, policy) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    for variant in 0..5 {
        let mut sources = snapshots();
        match variant {
            0 => sources[0].records[0].expires_at = 20,
            1 => sources[0].records[0].retrieved_at = 21,
            2 => sources[0].records[0].applies_until = 15,
            3 => sources[0].records.clear(),
            _ => {
                let mut wrong = sources[0].records[0].clone();
                wrong.id = "conflict".into();
                wrong.value = Fact::Provenance("other".into());
                sources[0].records.push(wrong);
            }
        }
        assert_eq!(
            decide(&p, &b, obs, &policy, &retained(&sources)?)?.disposition(),
            DecisionDisposition::Inconclusive
        );
    }
    Ok(())
}

#[test]
fn reviewed_scope_and_snapshot_authority_pins_are_required() -> Result<(), Error> {
    let (p, b, approved) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let doc = encode(&policy_doc(&p))?;
    assert!(DecisionPolicy::admit(&p, &doc, &"0".repeat(64)).is_err());
    let mut wrong = policy_doc(&p);
    wrong["package_sha256"] = json!("f".repeat(64));
    assert!(policy(&p, &wrong).is_err());
    wrong = policy_doc(&p);
    wrong["rule_id"] = json!("unknown");
    assert!(policy(&p, &wrong).is_err());
    let bytes = encode(&snapshots()[0])?;
    assert!(RetainedDecisionEvidence::admit(&bytes, &"0".repeat(64)).is_err());
    let mut duplicates = snapshots();
    duplicates.push(duplicates[0].clone());
    assert!(decide(&p, &b, obs, &approved, &retained(&duplicates)?).is_err());
    let mut foreign = snapshots();
    foreign[0].source = "foreign".into();
    assert!(decide(&p, &b, obs, &approved, &retained(&foreign)?).is_err());
    Ok(())
}

#[test]
fn escalation_only_profile_has_no_enrichment_or_dismissal_route() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["checks"] = json!([]);
    let p = Package::admit(&encode(&doc)?)?;
    let mut pd = policy_doc(&p);
    pd["profile"] = json!("escalate_only");
    let policy = policy(&p, &pd)?;
    let b = batch()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let result = decide(&p, &b, obs, &policy, &[])?;
    assert_eq!(result.disposition(), DecisionDisposition::Escalate);
    let mut proposal: Value = decode(&encode(&result)?)?;
    proposal["disposition"] = json!("dismiss");
    assert!(result.verify_proposal(&encode(&proposal)?).is_err());
    let p = Package::admit(&encode(&package_doc())?)?;
    pd["package_sha256"] = json!(p.pin());
    assert!(policy_doc(&p).is_object());
    assert!(DecisionPolicy::admit(&p, &encode(&pd)?, &digest(&encode(&pd)?)).is_err());
    Ok(())
}

#[test]
fn expired_escalation_still_routes_the_match_but_unreviewed_policies_do_not() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["checks"] = json!([]);
    let p = Package::admit(&encode(&doc)?)?;
    let b = batch()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let mut pd = policy_doc(&p);
    pd["profile"] = json!("escalate_only");
    for deadline in [19, 20, 21] {
        pd["review"]["valid_until"] = json!(deadline);
        let result = decide(&p, &b, obs, &policy(&p, &pd)?, &[])?;
        assert_eq!(result.disposition(), DecisionDisposition::Escalate);
        let value: Value = decode(&encode(&result)?)?;
        assert_eq!(value["reason"], "escalation_only");
        assert_eq!(value["requests"], json!([]));
        assert_eq!(value["obligations"], json!([]));
    }
    for (field, value) in [("status", json!("draft")), ("reviewed_at", json!(21))] {
        pd["review"] = policy_doc(&p)["review"].clone();
        pd["review"][field] = value;
        let result = decide(&p, &b, obs, &policy(&p, &pd)?, &[])?;
        assert_eq!(result.disposition(), DecisionDisposition::Inconclusive);
    }
    Ok(())
}

#[test]
fn every_streaming_member_must_satisfy_the_diagnostic_policy() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["format"] = json!("detectr.package/2");
    let yaml = doc["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    doc["rules"] = json!(format!(
        "{yaml}---\ntitle: Repeated access\nid: count\ncorrelation:\n  type: event_count\n  rules: [lsass]\n  group-by: [host.id]\n  timespan: 10s\n  condition: {{gte: 2}}\n"
    ));
    for check in doc["checks"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
    {
        check["rule_id"] = json!("count");
    }
    let p = Package::admit(&encode(&doc)?)?;
    let mut pd = policy_doc(&p);
    pd["rule_id"] = json!("count");
    let policy = policy(&p, &pd)?;
    let mut b = batch()?;
    let mut second = b.events[0].clone();
    second.id = "e2".into();
    second.at = 16;
    second.fields.insert("activity.id".into(), json!("e2"));
    b.events.push(second);
    let task = detectr::StreamTask {
        format: "detectr.stream-task/1".into(),
        stream_id: "logs".into(),
        from_offset: 0,
        predecessor_sha256: None,
        watermark: 16,
        batch: b.clone(),
    };
    let result = detectr::run_stream(&p, &task, None)?;
    let receipt = encode(&result.receipt)?;
    let retained_receipt = detectr::RetainedStreamReceipt::admit(&receipt, &digest(&receipt))?;
    let events = encode(
        &json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"logs","events":b.events}),
    )?;
    let projection = detectr::RetainedStreamEvents::admit(&events, &digest(&events))?;
    let inputs = retained_receipt.assessment_inputs(&p, &projection)?;
    assert_eq!(inputs.len(), 1);
    let mut sources = snapshots();
    assert_eq!(
        detectr::decide_stream(&p, &inputs[0], &policy, &retained(&sources)?)?.disposition(),
        DecisionDisposition::Inconclusive
    );
    let mut activity = sources[3].records[0].clone();
    activity.id = "activity-2".into();
    activity.subject = Subject::Activity("e2".into());
    activity.value = Fact::Authorization(false);
    sources[3].records.push(activity);
    assert_eq!(
        detectr::decide_stream(&p, &inputs[0], &policy, &retained(&sources)?)?.disposition(),
        DecisionDisposition::Escalate
    );
    sources[3].records[1].value = Fact::Authorization(true);
    let decision = detectr::decide_stream(&p, &inputs[0], &policy, &retained(&sources)?)?;
    assert_eq!(decision.disposition(), DecisionDisposition::Dismiss);
    assert_eq!(
        decode::<Value>(&encode(&decision)?)?["obligations"]
            .as_array()
            .map(Vec::len),
        Some(8)
    );
    Ok(())
}

#[cfg(feature = "sql")]
#[test]
fn sql_decisions_preserve_exact_input_lineage_and_original_cutoff() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["mode"] = json!("sql");
    let p = Package::admit(&encode(&doc)?)?;
    let policy = policy(&p, &policy_doc(&p))?;
    let mut input = json!({"format":"detectr.sql-assessment-input/1","evaluated_at":20,"observation":{"id":"a".repeat(64),"package_sha256":p.pin(),"source_sha256":"b".repeat(64),"source_id":"c".repeat(64),"tenant":"acme","dataset":"events","rule_id":"lsass","event_id":"e1","event_time_micros":15_999_999,"sql_receipt_sha256":"d".repeat(64),"retained_events_sha256":"e".repeat(64)},"fields":batch()?.events[0].fields});
    let mut sources = snapshots();
    for s in &mut sources {
        s.records[0].applies_until = 16;
    }
    let bytes = encode(&input)?;
    let retained_input = detectr::SqlAssessmentInput::restore(&bytes, &digest(&bytes))?;
    let decision = detectr::decide_sql(&p, &retained_input, &policy, &retained(&sources)?)?;
    assert_eq!(decision.disposition(), DecisionDisposition::Dismiss);
    let out: Value = decode(&encode(&decision)?)?;
    assert_eq!(out["input_sha256"], digest(&encode(&retained_input)?));
    assert_eq!(out["evaluated_at"], 20);
    input["observation"]["event_time_micros"] = json!(16_000_000);
    let bytes = encode(&input)?;
    let expired = detectr::SqlAssessmentInput::restore(&bytes, &digest(&bytes))?;
    assert_eq!(
        detectr::decide_sql(&p, &expired, &policy, &retained(&sources)?)?.disposition(),
        DecisionDisposition::Inconclusive
    );
    Ok(())
}

#[test]
fn complete_profile_and_identity_fields_are_required() -> Result<(), Error> {
    let mut doc = package_doc();
    doc["checks"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
        .pop();
    let p = Package::admit(&encode(&doc)?)?;
    assert!(policy(&p, &policy_doc(&p)).is_err());
    let (p, mut b, approved) = fixture()?;
    b.events[0].fields.remove("hash");
    let obs = &evaluate(&p, &b)?.matches[0];
    let result = decide(&p, &b, obs, &approved, &retained(&snapshots())?)?;
    assert_eq!(result.disposition(), DecisionDisposition::Inconclusive);
    assert_eq!(decode::<Value>(&encode(&result)?)?["requests"], json!([]));
    Ok(())
}

#[test]
fn aggregate_snapshot_bytes_are_bounded_and_raw_custody_pins_are_preserved() -> Result<(), Error> {
    let (p, b, approved) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let originals = snapshots();
    let mut bytes: Vec<Vec<u8>> = originals.iter().map(encode).collect::<Result<_, _>>()?;
    for buffer in &mut bytes {
        buffer.resize(enrichr::MAX_BYTES / 4, b' ');
    }
    let sources = bytes
        .iter()
        .map(|v| RetainedDecisionEvidence::admit(v, &digest(v)))
        .collect::<Result<Vec<_>, _>>()?;
    let result = decide(&p, &b, obs, &approved, &sources)?;
    assert_eq!(result.disposition(), DecisionDisposition::Dismiss);
    let output: Value = decode(&encode(&result)?)?;
    let rawpin = &output["obligations"][0]["citations"][0]["accepted_snapshot_sha256"];
    assert!(bytes.iter().any(|v| json!(digest(v)) == *rawpin));
    bytes[0].push(b' ');
    let sources = bytes
        .iter()
        .map(|v| RetainedDecisionEvidence::admit(v, &digest(v)))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(matches!(
        decide(&p, &b, obs, &approved, &sources),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    assert!(RetainedDecisionEvidence::admit(&vec![b' '; enrichr::MAX_BYTES + 1], "wrong").is_err());
    Ok(())
}

#[test]
fn negative_lookups_preserve_the_exact_selected_snapshot() -> Result<(), Error> {
    let (p, b, policy) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let mut sources = snapshots();
    sources[0].records.clear();
    let first = decide(&p, &b, obs, &policy, &retained(&sources)?)?;
    sources[0].revision = "new-empty-version".into();
    let second = decide(&p, &b, obs, &policy, &retained(&sources)?)?;
    assert_eq!(first.disposition(), DecisionDisposition::Inconclusive);
    assert_eq!(second.disposition(), DecisionDisposition::Inconclusive);
    assert!(first.verify_proposal(&encode(&second)?).is_err());
    assert_ne!(encode(&first)?, encode(&second)?);
    Ok(())
}

#[test]
fn expired_review_stops_before_expanding_dense_evidence() -> Result<(), Error> {
    let (p, b, _) = fixture()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let mut sources = snapshots();
    let template = sources[0].records[0].clone();
    sources[0].records = (0..4096)
        .map(|i| {
            let mut r = template.clone();
            r.id = format!("proof-{i:04}-{}", "x".repeat(64));
            r
        })
        .collect();
    let sources = retained(&sources)?;
    let mut doc = policy_doc(&p);
    doc["review"]["valid_until"] = json!(20);
    let result = decide(&p, &b, obs, &policy(&p, &doc)?, &sources)?;
    assert_eq!(result.disposition(), DecisionDisposition::Inconclusive);
    let value: Value = decode(&encode(&result)?)?;
    assert_eq!(value["reason"], "review_required");
    assert_eq!(value["requests"], json!([]));
    Ok(())
}
