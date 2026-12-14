use detectr::{Assessment, Batch, Error, Package, Status, assess, evaluate};
use enrichr::{Snapshot, decode, encode, resolve};
use serde_json::{Value, json};

fn package_json() -> Value {
    json!({"format":"detectr.package/1", "id":"test-package", "revision":"v1",
        "mode":"streaming", "rules":"title: Whoami\nid: whoami\nlogsource: {product: windows, category: process_creation}\ndetection:\n  selected:\n    CommandLine|contains: whoami\n  condition: selected\n",
        "checks":[{"rule_id":"whoami","role":"asset_criticality", "source":"cmdb", "subject_field":"host.id", "max_age":20}]})
}
fn batch_json() -> Value {
    json!({"format":"detectr.batch/1", "tenant":"acme", "evaluated_at":100,
        "events":[{"id":"event-1", "at":90,
            "logsource":{"product":"windows","category":"process_creation"},
            "fields":{"CommandLine":"cmd /c whoami", "host.id":"asset-1"}},
            {"id":"event-2", "at":91,
             "logsource":{"product":"windows","category":"process_creation"},
             "fields":{"CommandLine":"cmd /c echo test", "host.id":"asset-1"}}]})
}
fn fixture() -> Result<(Package, Batch), Error> {
    Ok((
        Package::admit(&encode(&package_json())?)?,
        decode(&encode(&batch_json())?)?,
    ))
}

#[test]
fn admitted_match_reassesses_without_mutable_batch_and_restores_exactly() -> Result<(), Error> {
    let (package, mut batch) = fixture()?;
    let receipt = evaluate(&package, &batch)?;
    let expected = assess(&package, &batch, &receipt.matches[0], &[])?;
    let input = detectr::MatchAssessmentInput::prepare(&package, &batch, &receipt.matches[0])?;
    batch.events.clear();
    let bytes = encode(&input)?;
    let restored = detectr::MatchAssessmentInput::restore(&bytes, &enrichr::digest(&bytes))?;
    assert_eq!(
        encode(&restored.assess(&package, &[])?)?,
        encode(&expected)?
    );
    assert!(detectr::MatchAssessmentInput::restore(&bytes, &"0".repeat(64)).is_err());
    let mut inconsistent: Value = decode(&bytes)?;
    inconsistent["event"]["id"] = json!("substituted");
    let bad = encode(&inconsistent)?;
    assert!(detectr::MatchAssessmentInput::restore(&bad, &enrichr::digest(&bad)).is_err());
    let mut altered = package_json();
    altered["revision"] = json!("other");
    assert!(
        restored
            .assess(&Package::admit(&encode(&altered)?)?, &[])
            .is_err()
    );
    Ok(())
}

#[test]
fn admitted_match_rejects_unmatched_or_substituted_occurrence() -> Result<(), Error> {
    let (package, batch) = fixture()?;
    let mut observation = evaluate(&package, &batch)?.matches.remove(0);
    observation.event_id = "event-2".into();
    assert!(detectr::MatchAssessmentInput::prepare(&package, &batch, &observation).is_err());
    observation.event_id = "event-1".into();
    observation.batch_sha256 = "0".repeat(64);
    assert!(detectr::MatchAssessmentInput::prepare(&package, &batch, &observation).is_err());
    Ok(())
}

#[test]
fn a_full_batch_can_retain_a_small_matching_occurrence() -> Result<(), Error> {
    let (package, mut batch) = fixture()?;
    for index in 0..7 {
        batch.events[1]
            .fields
            .insert(format!("padding-{index}"), json!("x".repeat(262_100)));
    }
    batch.events[1]
        .fields
        .insert("last-padding".into(), json!(""));
    let remaining = detectr::limits::ARTIFACT_BYTES - 1 - encode(&batch)?.len();
    batch.events[1]
        .fields
        .insert("last-padding".into(), json!("x".repeat(remaining)));
    assert_eq!(encode(&batch)?.len(), detectr::limits::ARTIFACT_BYTES - 1);
    let receipt = evaluate(&package, &batch)?;
    let input = detectr::MatchAssessmentInput::prepare(&package, &batch, &receipt.matches[0])?;
    assert_eq!(input.assess(&package, &[])?.status, Status::NeedsEvidence);
    let bytes = encode(&input)?;
    assert!(bytes.len() < 4096);
    detectr::MatchAssessmentInput::restore(&bytes, &enrichr::digest(&bytes))?;
    Ok(())
}

#[test]
fn real_sigma_matches_and_retains_zero_match_accounting() -> Result<(), Error> {
    let (package, mut batch) = fixture()?;
    let receipt = evaluate(&package, &batch)?;
    assert_eq!(receipt.processed, 2);
    assert_eq!(receipt.matches.len(), 1);
    assert_eq!(receipt.matches[0].event_id, "event-1");
    batch.events.remove(0);
    let empty = evaluate(&package, &batch)?;
    assert_eq!(empty.processed, 1);
    assert!(empty.matches.is_empty());
    Ok(())
}

#[test]
fn invalid_late_event_is_rejected_before_any_matching_receipt() -> Result<(), Error> {
    let (package, mut batch) = fixture()?;
    batch.events[1].id = "event-1".into();
    assert!(evaluate(&package, &batch).is_err());
    let mut p = package_json();
    p["mode"] = json!("sql");
    #[cfg(feature = "sql-admission")]
    {
        let sql = Package::admit(&encode(&p)?)?;
        assert_eq!(sql.mode(), detectr::Mode::Sql);
        assert!(evaluate(&sql, &batch).is_err());
    }
    #[cfg(not(feature = "sql-admission"))]
    assert!(matches!(
        Package::admit(&encode(&p)?),
        Err(Error::Contract(detectr::Violation::Mode))
    ));
    Ok(())
}

#[cfg(feature = "sql-admission")]
fn sql_correlation_package() -> Value {
    let rules = "title: Base\nid: base\nname: referred\nlogsource: {product: network}\ndetection: {sel: {action: blocked}, condition: sel}\n---\ntitle: Count\nid: count\ncorrelation: {type: event_count, rules: [referred], group-by: [action], timespan: 1m, condition: {gte: 2}}";
    json!({"format":"detectr.package/2","id":"planner","revision":"1","mode":"sql","checks":[],"rules":rules})
}

#[cfg(feature = "sql-admission")]
#[test]
fn portable_sql_admission_preserves_the_exact_correlation_package() -> Result<(), Error> {
    let bytes = encode(&sql_correlation_package())?;
    let pkg = Package::admit(&bytes)?;
    assert_eq!(pkg.pin(), enrichr::digest(&bytes));
    assert_eq!(pkg.mode(), detectr::Mode::Sql);
    assert_eq!(pkg.rules().correlations.len(), 1);
    Ok(())
}

#[cfg(feature = "sql-admission")]
#[test]
fn portable_sql_admission_refuses_ambiguous_names_and_invalid_correlation_windows()
-> Result<(), Error> {
    let mut doc = sql_correlation_package();
    let rules = doc["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?
        .to_owned();
    doc["rules"] = rules.replace("name: referred", "name: count").into();
    assert!(matches!(
        Package::admit(&encode(&doc)?),
        Err(Error::Contract(detectr::Violation::Rules))
    ));
    doc["rules"] = rules.replace("timespan: 1m", "timespan: 2d").into();
    assert!(matches!(
        Package::admit(&encode(&doc)?),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    Ok(())
}

#[test]
fn requests_are_specific_and_returned_evidence_is_independently_validated() -> Result<(), Error> {
    let (package, batch) = fixture()?;
    let receipt = evaluate(&package, &batch)?;
    let first = assess(&package, &batch, &receipt.matches[0], &[])?;
    assert_eq!(first.status, Status::NeedsEvidence);
    assert_eq!(first.requests.len(), 1);
    // Pipelinr uses the default Assessment type when restoring accepted JSON.
    let restored: Assessment = decode(&encode(&first)?)?;
    assert_eq!(restored.observation, first.observation);
    assert_eq!(restored.requests, first.requests);
    assert_eq!(restored.status, first.status);
    let request = &first.requests[0];
    let source: Snapshot = decode(&encode(
        &json!({"format":"enrichr.snapshot/1","source":"cmdb","revision":"r1",
        "records":[{"id":"asset-record", "tenant":"acme", "subject":{"kind":"asset","value":"asset-1"},
        "role":"asset_criticality","value":{"kind":"criticality","value":3},"observed_at":90,"retrieved_at":95,
        "applies_from":0,"applies_until":200,"expires_at":120}]}),
    )?)?;
    let evidence = resolve(request, &source)?;
    let result: Assessment = assess(
        &package,
        &batch,
        &receipt.matches[0],
        std::slice::from_ref(&evidence),
    )?;
    assert_eq!(result.status, Status::Escalate);
    assert_eq!(result.evidence.len(), 1);
    let mut forged = evidence;
    forged.records[0].tenant = "other".into();
    assert!(assess(&package, &batch, &receipt.matches[0], &[forged]).is_err());
    Ok(())
}

#[test]
fn empty_evidence_is_inconclusive_and_missing_subject_does_not_dispatch() -> Result<(), Error> {
    let (package, mut batch) = fixture()?;
    let receipt = evaluate(&package, &batch)?;
    let first = assess(&package, &batch, &receipt.matches[0], &[])?;
    let snapshot: Snapshot = decode(&encode(
        &json!({"format":"enrichr.snapshot/1", "source":"cmdb", "revision":"r1", "records":[]}),
    )?)?;
    let unavailable = resolve(&first.requests[0], &snapshot)?;
    assert_eq!(
        assess(&package, &batch, &receipt.matches[0], &[unavailable])?.status,
        Status::Inconclusive
    );
    batch.events[0].fields.remove("host.id");
    let receipt = evaluate(&package, &batch)?;
    let result = assess(&package, &batch, &receipt.matches[0], &[])?;
    assert_eq!(result.status, Status::Inconclusive);
    assert!(result.requests.is_empty());
    Ok(())
}

#[test]
fn same_fact_requested_through_two_event_fields_is_acquired_once() -> Result<(), Error> {
    let mut p = package_json();
    let mut second = p["checks"][0].clone();
    second["subject_field"] = json!("asset.id");
    p["checks"] = json!([p["checks"][0], second]);
    let package = Package::admit(&encode(&p)?)?;
    let (_, mut batch) = fixture()?;
    batch.events[0]
        .fields
        .insert("asset.id".into(), json!("asset-1"));
    let matches = evaluate(&package, &batch)?;
    assert_eq!(
        assess(&package, &batch, &matches.matches[0], &[])?
            .requests
            .len(),
        1
    );
    Ok(())
}

#[test]
fn process_creation_can_escalate_without_enrichment_and_logsource_must_match() -> Result<(), Error>
{
    let mut p = package_json();
    p["checks"] = json!([]);
    let package = Package::admit(&encode(&p)?)?;
    let (_, mut batch) = fixture()?;
    let matches = evaluate(&package, &batch)?;
    let result = assess(&package, &batch, &matches.matches[0], &[])?;
    assert_eq!(result.status, Status::Escalate);
    assert!(result.requests.is_empty());
    batch.events[0].logsource.product = "linux".into();
    assert!(evaluate(&package, &batch)?.matches.is_empty());
    Ok(())
}

#[test]
fn partial_parse_and_stateful_collections_are_never_silently_dropped() -> Result<(), Error> {
    let mut p = package_json();
    let original = p["rules"]
        .as_str()
        .ok_or(detectr::Error::Contract(detectr::Violation::Rules))?
        .to_owned();
    for extra in [
        "---\ntitle: Broken\ndetection: {}\n",
        "---\ntitle: Count\nid: count\ncorrelation:\n  type: event_count\n  rules: [whoami]\n  group-by: [host.id]\n  timespan: 60s\n  condition: {gte: 2}\n",
    ] {
        p["rules"] = json!(format!("{original}{extra}"));
        assert!(Package::admit(&encode(&p)?).is_err());
    }
    Ok(())
}

#[cfg(feature = "sql-admission")]
#[test]
fn sql_package_cannot_bypass_mode_admission_through_assessment() -> Result<(), Error> {
    let (streaming, batch) = fixture()?;
    let mut observation = evaluate(&streaming, &batch)?.matches.remove(0);
    let mut p = package_json();
    p["mode"] = json!("sql");
    let sql = Package::admit(&encode(&p)?)?;
    observation.package_sha256 = sql.pin().into();
    assert!(assess(&sql, &batch, &observation, &[]).is_err());
    Ok(())
}

#[test]
fn unsupported_logsource_dimensions_are_refused_at_admission() -> Result<(), Error> {
    let mut p = package_json();
    let rules = p["rules"]
        .as_str()
        .ok_or(Error::Contract(detectr::Violation::Rules))?;
    p["rules"] = json!(rules.replace(
        "category: process_creation}",
        "category: process_creation, custom_target: critical}"
    ));
    assert!(Package::admit(&encode(&p)?).is_err());
    Ok(())
}
