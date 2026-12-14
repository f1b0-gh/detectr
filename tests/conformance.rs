#[path = "support/conformance.rs"]
mod conformance;
#[test]
fn finite_streaming_matches_the_shared_business_expectations()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        conformance::fixture_pins()["corpus_sha256"],
        enrichr::digest(include_bytes!("fixtures/conformance/cases.json"))
    );
    let report = conformance::verify_streaming()?;
    assert_eq!(report.as_array().ok_or("missing report")?.len(), 8);
    assert_eq!(
        conformance::verify_coverage()?
            .as_array()
            .ok_or("coverage report")?
            .len(),
        4
    );
    for row in report.as_array().ok_or("report")? {
        if row["receipt"].is_object() {
            assert_eq!(row["restart_identical"], true);
        }
    }
    let subsecond = report
        .as_array()
        .ok_or("report")?
        .iter()
        .find(|row| row["case"] == "subsecond")
        .ok_or("missing subsecond report")?;
    assert_eq!(subsecond["refusal"], "contract.event");
    assert_eq!(subsecond["strict_refusal"], "time.precision_loss");
    Ok(())
}

#[test]
fn accepted_match_keeps_its_cutoff_across_evidence_continuations()
-> Result<(), Box<dyn std::error::Error>> {
    use detectr::{Batch, MatchAssessmentInput, Package, Status, evaluate};
    use enrichr::{Snapshot, decode, digest, encode, resolve};
    use serde_json::json;

    let package = Package::admit(&encode(&json!({
        "format":"detectr.package/1","id":"conformance","revision":"1","mode":"streaming",
        "rules":include_str!("fixtures/conformance/rules.yml"),
        "checks":[{"rule_id":"tool","role":"asset_criticality","source":"cmdb","subject_field":"host.id","max_age":20}]
    }))?)?;
    let batch: Batch = decode(&encode(&json!({
        "format":"detectr.batch/1","tenant":"dmz","evaluated_at":100,
        "events":[{"id":"e1","at":90,"logsource":{"product":"windows","category":"process_creation"},"fields":{"process.executable":"tool.exe","host.id":"asset"}}]
    }))?)?;
    let matches = evaluate(&package, &batch)?;
    let observation = &matches.matches[0];
    let bytes = encode(&MatchAssessmentInput::prepare(
        &package,
        &batch,
        observation,
    )?)?;
    let pin = digest(&bytes);
    let restored = MatchAssessmentInput::restore(&bytes, &pin)?;
    let initial = restored.assess(&package, &[])?;
    assert_eq!(initial.status, Status::NeedsEvidence);
    assert_eq!(initial.requests.len(), 1);
    let request = &initial.requests[0];
    assert_eq!((request.event_at, request.evaluated_at), (90, 100));

    let record: enrichr::Record = decode(&encode(
        &json!({"id":"asset-record","tenant":"dmz","subject":{"kind":"asset","value":"asset"},"role":"asset_criticality",
        "value":{"kind":"criticality","value":3},"observed_at":90,"retrieved_at":95,"applies_from":0,"applies_until":120,"expires_at":101}),
    )?)?;
    let mut stale = record.clone();
    stale.expires_at = 100;
    for (records, status, expected) in [
        (vec![], enrichr::Status::NotFound, Status::Inconclusive),
        (vec![record], enrichr::Status::Available, Status::Escalate),
        (vec![stale], enrichr::Status::Stale, Status::Inconclusive),
    ] {
        let snapshot = Snapshot {
            format: "enrichr.snapshot/1".into(),
            source: "cmdb".into(),
            revision: "r1".into(),
            records,
        };
        let evidence = resolve(request, &snapshot)?;
        assert_eq!(evidence.status, status);
        let result = MatchAssessmentInput::restore(&bytes, &pin)?.assess(&package, &[evidence])?;
        assert_eq!(result.observation, *observation);
        assert!(result.requests.is_empty());
        assert_eq!(result.evidence.len(), 1);
        assert_eq!(result.evidence[0].request, *request);
        assert_eq!(result.status, expected);
    }
    Ok(())
}
