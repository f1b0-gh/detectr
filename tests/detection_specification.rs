use detectr::{Error, observe_detection_specification};
use enrichr::{digest, encode};
use serde_json::{Value, json};

fn matching_case() -> Value {
    json!({"format":"detectr.detection-spec-case/1", "implementation_sha256":"a".repeat(64),
        "package":{"format":"detectr.package/1","id":"matching","revision":"1","mode":"streaming","checks":[],
            "rules":"title: Executable\nid: executable\nlogsource: {product: windows, category: process_creation}\ndetection: {sel: {Image|endswith: '.exe'}, condition: sel}\n"},
        "batch":{"format":"detectr.batch/1","tenant":"acme","evaluated_at":20,"events":[
            {"id":"a","at":10,"logsource":{"product":"windows","category":"process_creation"},"fields":{"Image":"C:\\tool.exe"}},
            {"id":"b","at":11,"logsource":{"product":"windows","category":"process_creation"},"fields":{"Image":"C:\\other.exe"}},
            {"id":"c","at":12,"logsource":{"product":"windows","category":"process_creation"},"fields":{"Image":"C:\\readme.txt"}}
        ]},"guards":[]})
}

fn accepted(document: Value) -> Result<Value, Error> {
    Ok(json!({"accepted_sha256":digest(&encode(&document)?),"document":document}))
}

fn guarded_case() -> Result<Value, Error> {
    let package: Value =
        enrichr::decode(include_bytes!("../examples/guidance/lsass/package.json"))?;
    let mut policy: Value =
        enrichr::decode(include_bytes!("../examples/guidance/lsass/policy.json"))?;
    policy["package_sha256"] = json!(digest(&encode(&package)?));
    let snapshots: Vec<Value> =
        enrichr::decode(include_bytes!("../examples/decision-snapshots.json"))?;
    Ok(
        json!({"format":"detectr.detection-spec-case/1","implementation_sha256":"a".repeat(64),
        "package":package,
        "batch":enrichr::decode::<Value>(include_bytes!("../examples/process-pivot-batch.json"))?,
        "guards":[{"policy":accepted(policy)?,"snapshots":snapshots.into_iter().map(accepted).collect::<Result<Vec<_>,_>>()?}]}),
    )
}

#[test]
fn native_detection_profile_keeps_zero_and_multiple_matches() -> Result<(), Error> {
    let mut input = matching_case();
    let result = observe_detection_specification(&encode(&input)?)?;
    assert_eq!(result.receipt.processed, 3);
    assert_eq!(
        result
            .receipt
            .matches
            .iter()
            .map(|m| m.event_id.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert!(result.guards.is_empty());
    for event in input["batch"]["events"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Arguments))?
    {
        event["fields"] = json!({});
    }
    let result = observe_detection_specification(&encode(&input)?)?;
    assert_eq!(result.receipt.processed, 3);
    assert!(result.receipt.matches.is_empty());
    Ok(())
}

#[test]
fn detection_profile_returns_complete_guard_documents_and_rejects_citation_forgery()
-> Result<(), Error> {
    let input = guarded_case()?;
    let result = observe_detection_specification(&encode(&input)?)?;
    assert_eq!(result.guards.len(), 1);
    assert_eq!(result.guards[0].decisions.len(), 1);
    eprintln!(
        "complete_guard_observation_bytes={}",
        encode(&result)?.len()
    );
    let decision = &result.guards[0].decisions[0];
    let document: Value = enrichr::decode(&encode(decision)?)?;
    assert_eq!(document["disposition"], "dismiss");
    assert_eq!(document["obligations"].as_array().map(Vec::len), Some(4));
    assert_eq!(document["sources"].as_array().map(Vec::len), Some(4));
    for key in [
        "accepted_snapshot_sha256",
        "snapshot_sha256",
        "request_sha256",
        "record_sha256",
        "record_id",
        "fact",
    ] {
        let mut forged = document.clone();
        forged["obligations"][0]["citations"][0][key] = if key == "fact" {
            json!({"kind":"classification","value":"substituted"})
        } else {
            json!("substituted")
        };
        assert!(
            decision.verify_proposal(&encode(&forged)?).is_err(),
            "{key}"
        );
    }
    for key in ["event_id", "event_at", "subject", "source", "role"] {
        let mut forged = document.clone();
        forged["obligations"][0][key] = match key {
            "event_at" => json!(99),
            "subject" => json!({"kind":"process","value":"substituted"}),
            "role" => json!("hash_reputation"),
            _ => json!("substituted"),
        };
        assert!(
            decision.verify_proposal(&encode(&forged)?).is_err(),
            "{key}"
        );
    }
    decision.verify_proposal(&encode(&document)?)?;
    Ok(())
}

#[test]
fn retained_policy_and_snapshot_pins_are_checked_even_without_matches() -> Result<(), Error> {
    for no_match in [false, true] {
        for artifact in ["policy", "snapshot"] {
            let mut input = guarded_case()?;
            if no_match {
                input["batch"]["events"][0]["fields"]["TargetImage"] = json!("other.exe");
            }
            let target = if artifact == "policy" {
                &mut input["guards"][0]["policy"]
            } else {
                &mut input["guards"][0]["snapshots"][0]
            };
            target["accepted_sha256"] = json!("0".repeat(64));
            assert!(
                observe_detection_specification(&encode(&input)?).is_err(),
                "{artifact}, no_match={no_match}"
            );
        }
    }
    Ok(())
}

#[test]
fn profile_rejects_invalid_sigma_and_misleading_scope() -> Result<(), Error> {
    let mut input = matching_case();
    input["package"]["rules"] = json!("not a sigma rule");
    assert!(observe_detection_specification(&encode(&input)?).is_err());
    let mut input = matching_case();
    input["batch"]["events"][0]["logsource"]["product"] = json!("linux");
    let result = observe_detection_specification(&encode(&input)?)?;
    assert_eq!(
        result
            .receipt
            .matches
            .iter()
            .map(|m| m.event_id.as_str())
            .collect::<Vec<_>>(),
        ["b"]
    );
    Ok(())
}

#[test]
fn profile_keeps_source_times_and_all_citation_contributors() -> Result<(), Error> {
    let mut input = guarded_case()?;
    let snapshot = &mut input["guards"][0]["snapshots"][0];
    let mut record = snapshot["document"]["records"][0].clone();
    record["id"] = json!("second-process-record");
    snapshot["document"]["records"] = json!([snapshot["document"]["records"][0], record]);
    snapshot["accepted_sha256"] = json!(digest(&encode(&snapshot["document"])?));
    let snapshot = snapshot.clone();
    let result = observe_detection_specification(&encode(&input)?)?;
    let document: Value = enrichr::decode(&encode(&result.guards[0].decisions[0])?)?;
    let obligations = document["obligations"]
        .as_array()
        .ok_or(Error::Contract(detectr::Violation::Arguments))?;
    let process = obligations
        .iter()
        .find(|o| o["source"] == "process")
        .ok_or(Error::Contract(detectr::Violation::Arguments))?;
    assert_eq!(process["event_id"], "e1");
    assert_eq!(process["event_at"], 15);
    let citations = process["citations"]
        .as_array()
        .ok_or(Error::Contract(detectr::Violation::Arguments))?;
    assert_eq!(citations.len(), 2);
    for (citation, record) in citations.iter().zip(
        snapshot["document"]["records"]
            .as_array()
            .ok_or(Error::Contract(detectr::Violation::Arguments))?,
    ) {
        assert_eq!(
            citation["accepted_snapshot_sha256"],
            snapshot["accepted_sha256"]
        );
        assert_eq!(citation["record_id"], record["id"]);
        let typed_record: enrichr::Record = enrichr::decode(&encode(record)?)?;
        assert_eq!(citation["record_sha256"], digest(&encode(&typed_record)?));
        assert_eq!(citation["fact"], record["value"]);
    }
    // An independently accepted replacement at the exact expiry boundary must
    // change the result; merely relabelling cached evidence cannot keep dismissal.
    let snapshot = &mut input["guards"][0]["snapshots"][0];
    for record in snapshot["document"]["records"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Arguments))?
    {
        record["expires_at"] = json!(20);
    }
    snapshot["accepted_sha256"] = json!(digest(&encode(&snapshot["document"])?));
    let result = observe_detection_specification(&encode(&input)?)?;
    assert_ne!(
        result.guards[0].decisions[0].disposition(),
        detectr::DecisionDisposition::Dismiss
    );
    Ok(())
}

#[test]
fn profile_has_explicit_cardinality_and_byte_limits() -> Result<(), Error> {
    let mut input = matching_case();
    let mut events = Vec::new();
    for n in 0..16 {
        let mut event = input["batch"]["events"][0].clone();
        event["id"] = json!(format!("e{n}"));
        events.push(event);
    }
    input["batch"]["events"] = json!(events);
    assert_eq!(
        observe_detection_specification(&encode(&input)?)?
            .receipt
            .processed,
        16
    );
    let mut extra = events[0].clone();
    extra["id"] = json!("extra");
    events.push(extra);
    input["batch"]["events"] = json!(events);
    assert!(observe_detection_specification(&encode(&input)?).is_err());
    let mut bytes = encode(&matching_case())?;
    bytes.resize(65536, b' ');
    assert!(observe_detection_specification(&bytes).is_ok());
    bytes.push(b' ');
    assert!(observe_detection_specification(&bytes).is_err());
    let mut input = guarded_case()?;
    input["guards"] = json!([input["guards"][0], input["guards"][0]]);
    assert!(observe_detection_specification(&encode(&input)?).is_err());
    Ok(())
}

#[test]
fn explicit_profile_dispatch_does_not_change_existing_guard_observations() -> Result<(), Error> {
    let full = guarded_case()?;
    let result = detectr::observe_specification_case(&encode(&full)?)?;
    assert_eq!(result["format"], "detectr.detection-spec-observation/1");
    let old = json!({"format":"detectr.spec-case/1","implementation_sha256":"a".repeat(64),
        "package":full["package"],"batch":full["batch"],"policy":full["guards"][0]["policy"]["document"],
        "snapshots":enrichr::decode::<Value>(include_bytes!("../examples/decision-snapshots.json"))?});
    let result = detectr::observe_specification_case(&encode(&old)?)?;
    assert_eq!(
        detectr::encode_specification_case(&encode(&old)?)?,
        encode(&detectr::observe_specification(&encode(&old)?)?)?
    );
    assert_eq!(
        result,
        enrichr::decode::<Value>(&encode(&detectr::observe_specification(&encode(&old)?)?)?)?
    );
    let mut invalid = full;
    invalid["format"] = json!("detectr.unknown-spec-case/1");
    assert!(detectr::observe_specification_case(&encode(&invalid)?).is_err());
    Ok(())
}

#[test]
fn complete_citation_fanout_refuses_the_whole_oversized_observation() -> Result<(), Error> {
    let mut input = guarded_case()?;
    let snapshots = input["guards"][0]["snapshots"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Arguments))?;
    for snapshot in snapshots {
        let original = snapshot["document"]["records"][0].clone();
        snapshot["document"]["records"] = json!(
            (0..16)
                .map(|n| {
                    let mut record = original.clone();
                    record["id"] = json!(format!("record-{n:02}"));
                    record
                })
                .collect::<Vec<_>>()
        );
        snapshot["accepted_sha256"] = json!(digest(&encode(&snapshot["document"])?));
    }
    let original = input["batch"]["events"][0].clone();
    input["batch"]["events"] = json!(
        (0..16)
            .map(|n| {
                let mut event = original.clone();
                event["id"] = json!(format!("e{n}"));
                event
            })
            .collect::<Vec<_>>()
    );
    let bytes = encode(&input)?;
    assert!(bytes.len() < 65536);
    assert!(matches!(
        observe_detection_specification(&bytes),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    Ok(())
}

#[test]
fn declared_proposals_are_checked_against_recomputed_decisions() -> Result<(), Error> {
    let mut input = guarded_case()?;
    let expected: Value = enrichr::decode(include_bytes!(
        "../examples/specification-profiles/decision.expected.json"
    ))?;
    let valid = expected["guards"][0]["decisions"][0].clone();
    let mut forged = valid.clone();
    forged["obligations"][0]["citations"][0]["record_id"] = json!("substituted");
    input["proposal_checks"] = json!([
        {"guard_index":0,"decision_index":0,"document":valid},
        {"guard_index":0,"decision_index":0,"document":forged}
    ]);
    let output = detectr::observe_specification_case(&encode(&input)?)?;
    assert_eq!(output["proposal_checks"][0]["conforms"], true);
    assert_eq!(output["proposal_checks"][1]["conforms"], false);
    assert_eq!(
        output["proposal_checks"][1]["proposal_sha256"],
        digest(&encode(&forged)?)
    );
    for field in ["guard_index", "decision_index"] {
        let mut invalid = input.clone();
        invalid["proposal_checks"][0][field] = json!(1);
        assert!(detectr::observe_specification_case(&encode(&invalid)?).is_err());
    }
    let mut no_match = input.clone();
    no_match["batch"]["events"][0]["fields"]["TargetImage"] = json!("other.exe");
    assert!(matches!(
        detectr::observe_specification_case(&encode(&no_match)?),
        Err(Error::Contract(detectr::Violation::Source))
    ));
    input["proposal_checks"][0]["document"] = json!(null);
    assert!(detectr::observe_specification_case(&encode(&input)?).is_err());
    input["proposal_checks"] = json!(vec![input["proposal_checks"][0].clone(); 17]);
    assert!(matches!(
        detectr::observe_specification_case(&encode(&input)?),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    Ok(())
}
