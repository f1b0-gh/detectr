use detectr::{Batch, Error, Package, assess, evaluate};
use enrichr::{Fact, Resolution, Role, Snapshot, Subject, decode, encode, resolve};
use serde_json::{Value, json};

fn package_doc() -> Result<Value, Error> {
    let mut value: Value = decode(include_bytes!("../examples/decision-package.json"))?;
    value["checks"][2]
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
        .remove("subject_field");
    value["checks"][2]["subject_from"] = json!({"kind":"process_sha256","source":"process"});
    Ok(value)
}
fn batch() -> Result<Batch, Error> {
    let mut batch: Batch = decode(include_bytes!("../examples/decision-batch.json"))?;
    batch.events[0].fields.remove("hash");
    Ok(batch)
}
fn snapshots() -> Result<Vec<Snapshot>, Error> {
    Ok(decode(include_bytes!(
        "../examples/decision-snapshots.json"
    ))?)
}
fn root_replies(p: &Package, b: &Batch, sources: &[Snapshot]) -> Result<Vec<Resolution>, Error> {
    let observation = &evaluate(p, b)?.matches[0];
    assess(p, b, observation, &[])?
        .requests
        .iter()
        .map(|q| {
            let source = sources
                .iter()
                .find(|s| s.source == q.source)
                .ok_or(Error::Contract(detectr::Violation::Source))?;
            Ok(resolve(q, source)?)
        })
        .collect()
}
#[test]
fn process_proof_unlocks_the_exact_binary_request() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    let b = batch()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let first = assess(&p, &b, obs, &[])?;
    assert_eq!(first.requests.len(), 3);
    assert!(
        !first
            .requests
            .iter()
            .any(|q| q.role == Role::HashReputation)
    );
    assert!(first.missing_subjects.is_empty());
    let sources = snapshots()?;
    let mut replies = root_replies(&p, &b, &sources)?;
    let next = assess(&p, &b, obs, &replies)?;
    assert_eq!(next.requests.len(), 1);
    let q = &next.requests[0];
    assert_eq!(q.subject, Subject::Hash("a".repeat(64)));
    assert_eq!(
        (q.source.as_str(), q.event_at, q.evaluated_at, q.max_age),
        ("binary", 15, 20, 30)
    );
    replies.push(resolve(q, &sources[2])?);
    let result = assess(&p, &b, obs, &replies)?;
    assert_eq!(result.status, detectr::Status::Escalate);
    assert!(result.requests.is_empty());
    // A child lookup is unsupported without its retained parent.
    replies.retain(|r| r.request.role != Role::ProcessProvenance);
    assert!(assess(&p, &b, obs, &replies).is_err());
    Ok(())
}
#[test]
fn selector_refuses_missing_ambiguous_cross_rule_and_cyclic_parents() -> Result<(), Error> {
    for (path, value) in [
        ("/checks/2/subject_from/source", json!("other")),
        ("/checks/2/subject_from/kind", json!("arbitrary")),
        ("/checks/2/role", json!("asset_criticality")),
        ("/checks/0/role", json!("hash_reputation")),
    ] {
        let mut value_doc = package_doc()?;
        *value_doc
            .pointer_mut(path)
            .ok_or(Error::Contract(detectr::Violation::Checks))? = value;
        assert!(Package::admit(&encode(&value_doc)?).is_err(), "{path}");
    }
    let mut both = package_doc()?;
    both["checks"][2]["subject_field"] = json!("hash");
    assert!(Package::admit(&encode(&both)?).is_err());
    let mut neither = package_doc()?;
    neither["checks"][2]
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
        .remove("subject_from");
    assert!(Package::admit(&encode(&neither)?).is_err());
    let mut duplicate = package_doc()?;
    let mut parent = duplicate["checks"][0].clone();
    parent["subject_field"] = json!("other.process");
    duplicate["checks"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
        .push(parent);
    assert!(Package::admit(&encode(&duplicate)?).is_err());
    Ok(())
}
#[test]
fn unusable_process_proof_never_falls_back_to_an_event_hash() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    let mut b = batch()?;
    b.events[0]
        .fields
        .insert("hash".into(), json!("a".repeat(64)));
    let obs = &evaluate(&p, &b)?.matches[0];
    for kind in [
        "empty",
        "expired",
        "future",
        "wrong_subject",
        "wrong_time",
        "conflict",
        "malformed",
    ] {
        let mut sources = snapshots()?;
        match kind {
            "empty" => sources[0].records.clear(),
            "expired" => sources[0].records[0].expires_at = 20,
            "future" => sources[0].records[0].retrieved_at = 21,
            "wrong_subject" => sources[0].records[0].subject = Subject::Process("other".into()),
            "wrong_time" => sources[0].records[0].applies_until = 15,
            "conflict" => {
                let mut r = sources[0].records[0].clone();
                r.id = "conflicting".into();
                r.value = Fact::Provenance(format!("sha256:{}", "b".repeat(64)));
                sources[0].records.push(r);
            }
            _ => sources[0].records[0].value = Fact::Provenance("resolved".into()),
        }
        let replies = root_replies(&p, &b, &sources)?;
        let result = assess(&p, &b, obs, &replies)?;
        assert_eq!(result.status, detectr::Status::Inconclusive, "{kind}");
        assert!(result.requests.is_empty(), "{kind}");
        assert!(!result.missing_subjects.is_empty(), "{kind}");
    }
    Ok(())
}
#[test]
fn forged_parent_or_child_cannot_supply_a_pivot() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    let b = batch()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let sources = snapshots()?;
    let replies = root_replies(&p, &b, &sources)?;
    let mut forged = replies.clone();
    forged[0].request.tenant = "other".into();
    assert!(assess(&p, &b, obs, &forged).is_err());
    forged = replies.clone();
    forged[0].records[0].retrieved_at = 21;
    assert!(assess(&p, &b, obs, &forged).is_err());
    let next = assess(&p, &b, obs, &replies)?;
    let mut child = resolve(&next.requests[0], &sources[2])?;
    child.request.subject = Subject::Hash("b".repeat(64));
    forged = replies;
    forged.push(child);
    assert!(assess(&p, &b, obs, &forged).is_err());
    Ok(())
}

fn decision_policy(p: &Package, profile: &str) -> Result<detectr::DecisionPolicy, Error> {
    let mut doc: Value = decode(include_bytes!("../examples/decision-policy.json"))?;
    doc["package_sha256"] = json!(p.pin());
    doc["profile"] = json!(profile);
    let bytes = encode(&doc)?;
    detectr::DecisionPolicy::admit(p, &bytes, &enrichr::digest(&bytes))
}
fn retained(sources: &[Snapshot]) -> Result<Vec<detectr::RetainedDecisionEvidence>, Error> {
    sources
        .iter()
        .map(|source| {
            let bytes = encode(source)?;
            detectr::RetainedDecisionEvidence::admit(&bytes, &enrichr::digest(&bytes))
        })
        .collect()
}
#[test]
fn guarded_pivot_resolves_two_levels_and_retains_both_citations() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    let b = batch()?;
    let policy = decision_policy(&p, "approved_diagnostic_process_v1")?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let first = detectr::decide(&p, &b, obs, &policy, &[])?;
    let v: Value = decode(&encode(&first)?)?;
    assert_eq!(v["requests"].as_array().map(Vec::len), Some(3));
    let sources = snapshots()?;
    let roots: Vec<_> = sources
        .iter()
        .filter(|s| s.source != "binary")
        .cloned()
        .collect();
    let second = detectr::decide(&p, &b, obs, &policy, &retained(&roots)?)?;
    let v: Value = decode(&encode(&second)?)?;
    assert_eq!(v["requests"].as_array().map(Vec::len), Some(1));
    assert_eq!(v["requests"][0]["subject"]["value"], "a".repeat(64));
    let final_decision = detectr::decide(&p, &b, obs, &policy, &retained(&sources)?)?;
    assert_eq!(
        final_decision.disposition(),
        detectr::DecisionDisposition::Dismiss
    );
    let v: Value = decode(&encode(&final_decision)?)?;
    assert_eq!(v["sources"].as_array().map(Vec::len), Some(4));
    assert_eq!(
        v["obligations"][0]["citations"][0]["record_id"],
        "process-record"
    );
    assert_eq!(
        v["obligations"][2]["citations"][0]["record_id"],
        "binary-record"
    );
    assert_eq!(
        v["obligations"][0]["expected"]["value"],
        format!("sha256:{}", "a".repeat(64))
    );
    assert_eq!(v["obligations"][2]["subject"]["value"], "a".repeat(64));
    final_decision.verify_proposal(&encode(&final_decision)?)?;
    assert_eq!(
        encode(&final_decision)?,
        encode(&detectr::decide(
            &p,
            &b,
            obs,
            &policy,
            &retained(&sources)?
        )?)?
    );
    Ok(())
}
#[test]
fn reviewed_profiles_require_explicit_subject_strategy() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    assert!(decision_policy(&p, "approved_diagnostic_v1").is_err());
    let field_bound = Package::admit(include_bytes!("../examples/decision-package.json"))?;
    assert!(decision_policy(&field_bound, "approved_diagnostic_process_v1").is_err());
    Ok(())
}
#[test]
fn guarded_pivot_never_borrows_an_unproved_binary_identity() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    let b = batch()?;
    let policy = decision_policy(&p, "approved_diagnostic_process_v1")?;
    let obs = &evaluate(&p, &b)?.matches[0];
    for kind in [
        "missing",
        "expired",
        "changed",
        "conflict",
        "malformed",
        "not_approved",
    ] {
        let mut sources = snapshots()?;
        match kind {
            "missing" => sources[0].records.clear(),
            "expired" => sources[0].records[0].expires_at = 20,
            "changed" => {
                sources[0].records[0].value = Fact::Provenance(format!("sha256:{}", "b".repeat(64)))
            }
            "conflict" => {
                let mut r = sources[0].records[0].clone();
                r.id = "other".into();
                r.value = Fact::Provenance(format!("sha256:{}", "b".repeat(64)));
                sources[0].records.push(r);
            }
            "malformed" => sources[0].records[0].value = Fact::Provenance("resolved".into()),
            _ => sources[2].records[0].value = Fact::Classification("benign".into()),
        }
        let result = detectr::decide(&p, &b, obs, &policy, &retained(&sources)?)?;
        assert_ne!(
            result.disposition(),
            detectr::DecisionDisposition::Dismiss,
            "{kind}"
        );
        assert!(
            decode::<Value>(&encode(&result)?)?["requests"]
                .as_array()
                .is_some_and(Vec::is_empty),
            "{kind}"
        );
    }
    Ok(())
}

#[cfg(feature = "sql")]
#[test]
fn sql_pivot_preserves_retained_scope_and_original_cutoff() -> Result<(), Error> {
    let mut doc = package_doc()?;
    doc["mode"] = json!("sql");
    let p = Package::admit(&encode(&doc)?)?;
    let b = batch()?;
    let value = json!({"format":"detectr.sql-assessment-input/1","evaluated_at":20,
        "observation":{"id":"a".repeat(64),"package_sha256":p.pin(),"source_sha256":"b".repeat(64),"source_id":"c".repeat(64),"tenant":"acme","dataset":"events/1","rule_id":"lsass","event_id":"e1","event_time_micros":15_123_456,"sql_receipt_sha256":"d".repeat(64),"retained_events_sha256":"e".repeat(64)},
        "fields":b.events[0].fields});
    let bytes = encode(&value)?;
    let input = detectr::SqlAssessmentInput::restore(&bytes, &enrichr::digest(&bytes))?;
    let first = detectr::assess_sql(&p, &input, &[])?;
    assert_eq!(first.requests.len(), 3);
    let sources = snapshots()?;
    let replies = first
        .requests
        .iter()
        .map(|q| {
            let source = sources
                .iter()
                .find(|s| s.source == q.source)
                .ok_or(Error::Contract(detectr::Violation::Source))?;
            Ok::<_, Error>(resolve(q, source)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let next = detectr::assess_sql(&p, &input, &replies)?;
    assert_eq!(next.requests.len(), 1);
    assert_eq!(
        (next.requests[0].event_at, next.requests[0].evaluated_at),
        (15, 20)
    );
    assert_eq!(next.observation.event_time_micros, 15_123_456);
    let policy = decision_policy(&p, "approved_diagnostic_process_v1")?;
    let decision = detectr::decide_sql(&p, &input, &policy, &retained(&sources)?)?;
    assert_eq!(
        decision.disposition(),
        detectr::DecisionDisposition::Dismiss
    );
    Ok(())
}

#[test]
fn correlations_derive_each_participating_events_hash_without_advancing_state() -> Result<(), Error>
{
    let mut doc = package_doc()?;
    doc["format"] = json!("detectr.package/2");
    let rules = doc["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    doc["rules"] = json!(format!(
        "{rules}---\ntitle: Repeated access\nid: count\ncorrelation:\n  type: event_count\n  rules: [lsass]\n  group-by: [host.id]\n  timespan: 10s\n  condition: {{gte: 2}}\n"
    ));
    for check in doc["checks"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
    {
        check["rule_id"] = json!("count");
    }
    let p = Package::admit(&encode(&doc)?)?;
    let mut b = batch()?;
    let mut second = b.events[0].clone();
    second.id = "e2".into();
    second.at = 16;
    second.fields.insert("activity.id".into(), json!("e2"));
    second
        .fields
        .insert("process.id".into(), json!("process-2"));
    b.events.push(second);
    let task: detectr::StreamTask = decode(&encode(
        &json!({"format":"detectr.stream-task/1","stream_id":"access","from_offset":0,"predecessor_sha256":null,"watermark":16,"batch":b}),
    )?)?;
    let run = detectr::run_stream(&p, &task, None)?;
    let checkpoint = run.checkpoint.pin().to_owned();
    let bytes = encode(&run.receipt)?;
    let receipt = detectr::RetainedStreamReceipt::admit(&bytes, &enrichr::digest(&bytes))?;
    let bytes = encode(
        &json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"access","events":b.events}),
    )?;
    let events = detectr::RetainedStreamEvents::admit(&bytes, &enrichr::digest(&bytes))?;
    let inputs = receipt.assessment_inputs(&p, &events)?;
    let input = inputs
        .iter()
        .find(|i| i.observation().matched.rule_id == "count")
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    let first = detectr::assess_stream(&p, input, &[])?;
    assert_eq!(first.requests.len(), 6);
    let mut sources = snapshots()?;
    let mut process = sources[0].records[0].clone();
    process.id = "process-record-e2".into();
    process.subject = Subject::Process("process-2".into());
    process.value = Fact::Provenance(format!("sha256:{}", "b".repeat(64)));
    sources[0].records.push(process);
    let mut binary = sources[2].records[0].clone();
    binary.id = "binary-record-e2".into();
    binary.subject = Subject::Hash("b".repeat(64));
    sources[2].records.push(binary);

    let mut activity = sources[3].records[0].clone();
    activity.id = "activity-record-e2".into();
    activity.subject = Subject::Activity("e2".into());
    sources[3].records.push(activity);
    let replies = first
        .requests
        .iter()
        .map(|q| {
            let source = sources
                .iter()
                .find(|s| s.source == q.source)
                .ok_or(Error::Contract(detectr::Violation::Source))?;
            Ok::<_, Error>(resolve(q, source)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let next = detectr::assess_stream(&p, input, &replies)?;
    assert_eq!(next.requests.len(), 2);
    assert_eq!(
        next.requests
            .iter()
            .map(|q| (q.event_at, q.subject.clone()))
            .collect::<Vec<_>>(),
        vec![
            (15, Subject::Hash("a".repeat(64))),
            (16, Subject::Hash("b".repeat(64)))
        ]
    );
    let mut substituted = replies.clone();
    let second_parent = substituted
        .iter_mut()
        .find(|r| r.request.subject == Subject::Process("process-2".into()))
        .ok_or(Error::Contract(detectr::Violation::Evidence))?;
    second_parent.records = vec![sources[0].records[0].clone()];
    assert!(detectr::assess_stream(&p, input, &substituted).is_err());
    let mut policy_doc: Value = decode(include_bytes!("../examples/decision-policy.json"))?;
    policy_doc["package_sha256"] = json!(p.pin());
    policy_doc["rule_id"] = json!("count");
    policy_doc["profile"] = json!("approved_diagnostic_process_v1");
    let bytes = encode(&policy_doc)?;
    let policy = detectr::DecisionPolicy::admit(&p, &bytes, &enrichr::digest(&bytes))?;
    let decision = detectr::decide_stream(&p, input, &policy, &retained(&sources)?)?;
    assert_eq!(
        decision.disposition(),
        detectr::DecisionDisposition::Dismiss
    );
    assert_eq!(
        decode::<Value>(&encode(&decision)?)?["obligations"]
            .as_array()
            .map(Vec::len),
        Some(8)
    );
    let value: Value = decode(&encode(&decision)?)?;
    let obligations = value["obligations"]
        .as_array()
        .ok_or(Error::Contract(detectr::Violation::Evidence))?;
    for (event_id, at, process_id, hash, process_record, binary_record) in [
        (
            "e1",
            15,
            "process-1",
            "a".repeat(64),
            "process-record",
            "binary-record",
        ),
        (
            "e2",
            16,
            "process-2",
            "b".repeat(64),
            "process-record-e2",
            "binary-record-e2",
        ),
    ] {
        for (role, source_index, record_id, subject) in [
            (
                Role::ProcessProvenance,
                0,
                process_record,
                Subject::Process(process_id.into()),
            ),
            (
                Role::HashReputation,
                2,
                binary_record,
                Subject::Hash(hash.clone()),
            ),
        ] {
            let role_value = serde_json::to_value(role).map_err(enrichr::Error::from)?;
            let obligation = obligations
                .iter()
                .find(|o| o["event_id"] == event_id && o["role"] == role_value)
                .ok_or(Error::Contract(detectr::Violation::Evidence))?;
            assert_eq!(obligation["event_at"], at);
            assert_eq!(obligation["subject"], decode::<Value>(&encode(&subject)?)?);
            assert_eq!(obligation["status"], "satisfied");
            let request = enrichr::Request {
                tenant: "acme".into(),
                subject,
                role,
                source: sources[source_index].source.clone(),
                event_at: at,
                evaluated_at: 20,
                max_age: 30,
            };
            assert_eq!(
                obligation["request_sha256"],
                enrichr::digest(&encode(&request)?)
            );
            let citations = obligation["citations"]
                .as_array()
                .ok_or(Error::Contract(detectr::Violation::Evidence))?;
            assert_eq!(citations.len(), 1);
            let cited = &citations[0];
            let record = sources[source_index]
                .records
                .iter()
                .find(|r| r.id == record_id)
                .ok_or(Error::Contract(detectr::Violation::Evidence))?;
            let source_pin = enrichr::digest(&encode(&sources[source_index])?);
            assert_eq!(cited["record_id"], record_id);
            assert_eq!(cited["record_sha256"], enrichr::digest(&encode(record)?));
            assert_eq!(cited["accepted_snapshot_sha256"], source_pin);
            assert_eq!(cited["snapshot_sha256"], source_pin);
            assert_eq!(cited["request_sha256"], enrichr::digest(&encode(&request)?));
            if role == Role::ProcessProvenance {
                assert_eq!(obligation["expected"]["value"], format!("sha256:{hash}"));
            }
        }
    }
    // Retaining only process-1's binary approval cannot clear process-2's access.
    sources[2]
        .records
        .retain(|r| r.subject == Subject::Hash("a".repeat(64)));
    let incomplete = detectr::decide_stream(&p, input, &policy, &retained(&sources)?)?;
    assert_eq!(
        incomplete.disposition(),
        detectr::DecisionDisposition::Inconclusive
    );
    let value: Value = decode(&encode(&incomplete)?)?;
    let binary_states: Vec<_> = value["obligations"]
        .as_array()
        .ok_or(Error::Contract(detectr::Violation::Evidence))?
        .iter()
        .filter(|o| o["role"] == "hash_reputation")
        .map(|o| (o["event_id"].clone(), o["status"].clone()))
        .collect();
    assert_eq!(
        binary_states,
        vec![
            (json!("e1"), json!("satisfied")),
            (json!("e2"), json!("unknown"))
        ]
    );
    assert_eq!(run.checkpoint.pin(), checkpoint);
    Ok(())
}

#[test]
fn child_uses_its_own_age_and_parent_refresh_cannot_renew_proof() -> Result<(), Error> {
    let mut doc = package_doc()?;
    doc["checks"][2]["max_age"] = json!(3);
    let p = Package::admit(&encode(&doc)?)?;
    let b = batch()?;
    let policy = decision_policy(&p, "approved_diagnostic_process_v1")?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let mut sources = snapshots()?;
    let replies = root_replies(&p, &b, &sources)?;
    assert_eq!(assess(&p, &b, obs, &replies)?.requests[0].max_age, 3);
    assert_eq!(
        detectr::decide(&p, &b, obs, &policy, &retained(&sources)?)?.disposition(),
        detectr::DecisionDisposition::Inconclusive
    );
    doc["checks"][0]["max_age"] = json!(10);
    let p = Package::admit(&encode(&doc)?)?;
    sources[0].records[0].retrieved_at = 20;
    let obs = &evaluate(&p, &b)?.matches[0];
    let replies = root_replies(&p, &b, &sources)?;
    assert!(assess(&p, &b, obs, &replies)?.requests.is_empty());
    assert_eq!(
        assess(&p, &b, obs, &replies)?.status,
        detectr::Status::Inconclusive
    );
    Ok(())
}

#[test]
fn review_and_contradiction_stop_further_acquisition() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    let b = batch()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    let mut sources = snapshots()?;
    sources.retain(|s| s.source != "binary");
    sources[1].records[0].value = Fact::Criticality(0);
    let policy = decision_policy(&p, "approved_diagnostic_process_v1")?;
    let decision = detectr::decide(&p, &b, obs, &policy, &retained(&sources)?)?;
    assert_eq!(
        decision.disposition(),
        detectr::DecisionDisposition::Escalate
    );
    assert!(
        decode::<Value>(&encode(&decision)?)?["requests"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    let mut doc: Value = decode(include_bytes!("../examples/decision-policy.json"))?;
    doc["package_sha256"] = json!(p.pin());
    doc["profile"] = json!("approved_diagnostic_process_v1");
    doc["review"]["valid_until"] = json!(20);
    let bytes = encode(&doc)?;
    let policy = detectr::DecisionPolicy::admit(&p, &bytes, &enrichr::digest(&bytes))?;
    let decision = detectr::decide(&p, &b, obs, &policy, &retained(&sources)?)?;
    let v: Value = decode(&encode(&decision)?)?;
    assert_eq!(v["reason"], "review_required");
    assert_eq!(v["requests"], json!([]));
    assert_eq!(v["obligations"], json!([]));
    Ok(())
}

#[test]
fn only_canonical_sha256_process_claims_unlock_a_child() -> Result<(), Error> {
    let p = Package::admit(&encode(&package_doc()?)?)?;
    let b = batch()?;
    let obs = &evaluate(&p, &b)?.matches[0];
    for value in [
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{} ", "a".repeat(64)),
        format!("SHA256:{}", "a".repeat(64)),
        format!("sha256:{}", "a".repeat(63)),
        "resolved".into(),
    ] {
        let mut sources = snapshots()?;
        sources[0].records[0].value = Fact::Provenance(value);
        let replies = root_replies(&p, &b, &sources)?;
        let result = assess(&p, &b, obs, &replies)?;
        assert_eq!(result.status, detectr::Status::Inconclusive);
        assert!(result.requests.is_empty());
    }
    Ok(())
}

#[test]
fn derived_requests_share_the_same_256_request_budget() -> Result<(), Error> {
    for count in [64, 65] {
        let mut doc = package_doc()?;
        doc["format"] = json!("detectr.package/2");
        let rules = doc["rules"]
            .as_str()
            .ok_or(Error::Contract(detectr::Violation::Rules))?;
        doc["rules"] = json!(format!(
            "{rules}---\ntitle: Access group\nid: count\ncorrelation:\n  type: event_count\n  rules: [lsass]\n  group-by: [host.id]\n  timespan: 100s\n  condition: {{gte: {count}}}\n"
        ));
        for check in doc["checks"]
            .as_array_mut()
            .ok_or(Error::Contract(detectr::Violation::Checks))?
        {
            check["rule_id"] = json!("count");
            check["max_age"] = json!(300);
        }
        let p = Package::admit(&encode(&doc)?)?;
        let mut b = batch()?;
        let template = b.events[0].clone();
        b.evaluated_at = 100;
        b.events = (1..=count)
            .map(|n| {
                let mut e = template.clone();
                e.id = format!("e{n:03}");
                e.at = n;
                e.fields.insert("activity.id".into(), json!(e.id));
                e
            })
            .collect();
        let task: detectr::StreamTask = decode(&encode(
            &json!({"format":"detectr.stream-task/1","stream_id":"access","from_offset":0,"predecessor_sha256":null,"watermark":count,"batch":b}),
        )?)?;
        let run = detectr::run_stream(&p, &task, None)?;
        let bytes = encode(&run.receipt)?;
        let receipt = detectr::RetainedStreamReceipt::admit(&bytes, &enrichr::digest(&bytes))?;
        let bytes = encode(
            &json!({"format":"detectr.stream-events/1","tenant":"acme","stream_id":"access","events":b.events}),
        )?;
        let events = detectr::RetainedStreamEvents::admit(&bytes, &enrichr::digest(&bytes))?;
        let inputs = receipt.assessment_inputs(&p, &events)?;
        let input = inputs
            .iter()
            .find(|i| i.observation().matched.rule_id == "count")
            .ok_or(Error::Contract(detectr::Violation::Rules))?;
        let mut sources = snapshots()?;
        for source in &mut sources {
            for record in &mut source.records {
                record.expires_at = 200;
                record.applies_until = 200;
            }
        }
        let activity = sources[3].records[0].clone();
        sources[3].records = b
            .events
            .iter()
            .map(|e| {
                let mut r = activity.clone();
                r.id = format!("activity-{}", e.id);
                r.subject = Subject::Activity(e.id.clone());
                r
            })
            .collect();
        let first = detectr::assess_stream(&p, input, &[])?;
        assert_eq!(first.requests.len(), 3 * count as usize);
        let replies = first
            .requests
            .iter()
            .map(|q| {
                let source = sources
                    .iter()
                    .find(|s| s.source == q.source)
                    .ok_or(Error::Contract(detectr::Violation::Source))?;
                Ok::<_, Error>(resolve(q, source)?)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut policy_doc: Value = decode(include_bytes!("../examples/decision-policy.json"))?;
        policy_doc["package_sha256"] = json!(p.pin());
        policy_doc["rule_id"] = json!("count");
        policy_doc["profile"] = json!("approved_diagnostic_process_v1");
        policy_doc["review"]["valid_until"] = json!(200);
        let bytes = encode(&policy_doc)?;
        let policy = detectr::DecisionPolicy::admit(&p, &bytes, &enrichr::digest(&bytes))?;
        if count == 64 {
            assert_eq!(
                detectr::assess_stream(&p, input, &replies)?.requests.len(),
                64
            );
            assert_eq!(
                detectr::decide_stream(&p, input, &policy, &retained(&sources)?)?.disposition(),
                detectr::DecisionDisposition::Dismiss
            );
        } else {
            assert!(matches!(
                detectr::assess_stream(&p, input, &replies),
                Err(Error::Contract(detectr::Violation::Limit))
            ));
            assert!(matches!(
                detectr::decide_stream(&p, input, &policy, &retained(&sources)?),
                Err(Error::Contract(detectr::Violation::Limit))
            ));
        }
    }
    Ok(())
}
