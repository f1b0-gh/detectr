use detectr::{Error, Package, RetainedSqlEvents, SqlAssessmentInput, Status, assess_sql};
use enrichr::{Fact, Record, Snapshot, digest, encode, resolve};
use serde_json::{Value, json};

fn package(mode: &str) -> Result<Package, Error> {
    Package::admit(&encode(&json!({
        "format":"detectr.package/1", "id":"sql-policy", "revision":"v1", "mode":mode,
        "rules":"title: selected\nid: selected\nlogsource: {product: network, category: connection}\ndetection: {sel: {E: a}, condition: sel}\n",
        "checks":[{"rule_id":"selected","role":"asset_criticality","source":"cmdb","subject_field":"host.id","max_age":5}]
    }))?)
}

// This fixture represents an input already accepted by the host. The live test
// separately proves construction from a real completion-verified SQL result.
fn retained_input(package: &Package) -> Value {
    json!({"format":"detectr.sql-assessment-input/1","evaluated_at":2,
        "observation":{"id":"a".repeat(64),"package_sha256":package.pin(),
        "source_sha256":"b".repeat(64),"source_id":"c".repeat(64),
        "tenant":"acme","dataset":"events/1","rule_id":"selected","event_id":"hit",
        "event_time_micros":1_999_999,"sql_receipt_sha256":"d".repeat(64),
        "retained_events_sha256":"e".repeat(64)},
        "fields":{"host.id":"asset-1"}})
}
fn restore(value: &Value) -> Result<SqlAssessmentInput, Error> {
    let bytes = encode(value)?;
    SqlAssessmentInput::restore(&bytes, &digest(&bytes))
}

#[test]
fn sql_assessment_requests_targeted_evidence_without_streaming_fields() -> Result<(), Error> {
    let package = package("sql")?;
    let input = restore(&retained_input(&package))?;
    let initial = assess_sql(&package, &input, &[])?;
    assert_eq!(initial.status, Status::NeedsEvidence);
    assert_eq!(initial.observation.event_time_micros, 1_999_999);
    assert_eq!(initial.requests.len(), 1);
    let request = &initial.requests[0];
    assert_eq!(request.source, "cmdb");
    assert_eq!(request.event_at, 1);
    assert_eq!(request.evaluated_at, 2);
    let snapshot = Snapshot {
        format: "enrichr.snapshot/1".into(),
        source: "cmdb".into(),
        revision: "v1".into(),
        records: vec![Record {
            id: "r1".into(),
            tenant: "acme".into(),
            subject: request.subject.clone(),
            role: request.role,
            value: Fact::Criticality(3),
            observed_at: 1,
            retrieved_at: 1,
            applies_from: 1,
            applies_until: 2,
            expires_at: 10,
        }],
    };
    let resolved = resolve(request, &snapshot)?;
    let result = assess_sql(&package, &input, std::slice::from_ref(&resolved))?;
    assert_eq!(result.status, Status::Escalate);
    assert!(result.requests.is_empty());
    assert_eq!(result.observation.retained_events_sha256, "e".repeat(64));
    // A future fact cannot piggyback on a legitimate Available resolution with
    // an unchanged freshness deadline. Retain only independently checked facts.
    let mut contaminated = resolved.clone();
    let mut future = contaminated.records[0].clone();
    future.id = "future-record".into();
    future.retrieved_at = 3;
    future.value = Fact::Criticality(0);
    contaminated.records.push(future);
    assert!(assess_sql(&package, &input, &[contaminated]).is_err());
    let mut wrong = resolved;
    wrong.request.tenant = "other".into();
    assert!(assess_sql(&package, &input, &[wrong]).is_err());
    Ok(())
}

#[test]
fn sql_restore_requires_the_original_accepted_pin_and_cutoff() -> Result<(), Error> {
    let p = package("sql")?;
    let original = encode(&retained_input(&p))?;
    let pin = digest(&original);
    let restored = SqlAssessmentInput::restore(&original, &pin)?;
    assert_eq!(
        enrichr::decode::<Value>(&encode(&restored)?)?,
        retained_input(&p)
    );
    let mut changed = retained_input(&p);
    changed["evaluated_at"] = json!(3);
    assert!(SqlAssessmentInput::restore(&encode(&changed)?, &pin).is_err());
    assert!(SqlAssessmentInput::restore(&original, &"0".repeat(64)).is_err());
    Ok(())
}

#[test]
fn sql_assessment_refuses_wrong_package_or_engine() -> Result<(), Error> {
    let p = package("sql")?;
    let input = restore(&retained_input(&p))?;
    assert!(assess_sql(&package("streaming")?, &input, &[]).is_err());
    let mut changed = retained_input(&p);
    changed["observation"]["package_sha256"] = json!("f".repeat(64));
    assert!(assess_sql(&p, &restore(&changed)?, &[]).is_err());
    changed = retained_input(&p);
    changed["observation"]["rule_id"] = json!("other-rule");
    assert!(assess_sql(&p, &restore(&changed)?, &[]).is_err());
    Ok(())
}

#[test]
fn sql_time_conversion_preserves_exclusive_evidence_boundaries() -> Result<(), Error> {
    let p = package("sql")?;
    let mut value = retained_input(&p);
    value["observation"]["event_time_micros"] = json!(2_000_000);
    let input = restore(&value)?;
    let first = assess_sql(&p, &input, &[])?;
    assert_eq!(first.requests[0].event_at, 2);
    let q = &first.requests[0];
    let expired_scope = Snapshot {
        format: "enrichr.snapshot/1".into(),
        source: "cmdb".into(),
        revision: "v1".into(),
        records: vec![Record {
            id: "r".into(),
            tenant: "acme".into(),
            subject: q.subject.clone(),
            role: q.role,
            value: Fact::Criticality(1),
            observed_at: 1,
            retrieved_at: 1,
            applies_from: 1,
            applies_until: 2,
            expires_at: 10,
        }],
    };
    let resolution = resolve(q, &expired_scope)?;
    assert_eq!(
        assess_sql(&p, &input, &[resolution])?.status,
        Status::Inconclusive
    );
    for time in [-1, 2_000_001] {
        value["observation"]["event_time_micros"] = json!(time);
        assert!(restore(&value).is_err());
    }
    Ok(())
}

#[test]
fn sql_missing_subject_is_explicit_and_never_dismissed() -> Result<(), Error> {
    let p = package("sql")?;
    let mut value = retained_input(&p);
    value["fields"] = json!({"E":"a"});
    let assessed = assess_sql(&p, &restore(&value)?, &[])?;
    assert_eq!(assessed.status, Status::Inconclusive);
    assert_eq!(assessed.missing_subjects, vec!["host.id"]);
    assert!(assessed.requests.is_empty());
    Ok(())
}

#[test]
fn retained_sql_projection_admission_is_pinned_bounded_and_unambiguous() -> Result<(), Error> {
    let projection = json!({"format":"detectr.sql-events/1","source_sha256":"b".repeat(64),
        "tenant":"acme","dataset":"events/1","events":[{
        "id":"hit","event_time_micros":1_999_999,"fields":{"host.id":"asset-1"}}]});
    let bytes = encode(&projection)?;
    RetainedSqlEvents::admit(&bytes, &digest(&bytes))?;
    assert!(RetainedSqlEvents::admit(&bytes, &"f".repeat(64)).is_err());
    for events in [
        json!([projection["events"][0], projection["events"][0]]),
        json!([{"id":"  ","event_time_micros":1,"fields":{}}]),
        json!([{"id":"hit","event_time_micros":1,"fields":{"nested":{"a":1}}}]),
        json!(
            (0..257)
                .map(|n| json!({"id":format!("event-{n}"),"event_time_micros":1,"fields":{}}))
                .collect::<Vec<_>>()
        ),
    ] {
        let mut invalid = projection.clone();
        invalid["events"] = events;
        let bytes = encode(&invalid)?;
        assert!(RetainedSqlEvents::admit(&bytes, &digest(&bytes)).is_err());
    }
    Ok(())
}

#[test]
fn ns_observations_straddle_the_exclusive_enrichr_validity_boundary() -> Result<(), Error> {
    let p = package("sql")?;
    let mut input = retained_input(&p);
    input["format"] = json!("detectr.sql-assessment-input/2");
    let mut snapshot = Snapshot {
        format: "enrichr.snapshot/1".into(),
        source: "cmdb".into(),
        revision: "v1".into(),
        records: Vec::new(),
    };
    for (ns, second) in [(1_999_999_999_i64, 1_u64), (2_000_000_000, 2)] {
        input["observation"]["event_time_micros"] = json!(ns.div_euclid(1000));
        input["observation"]["event_time_nanos"] = json!(ns);
        let retained = restore(&input)?;
        let first = assess_sql(&p, &retained, &[])?;
        assert_eq!(first.observation.event_time_nanos, Some(ns));
        let q = &first.requests[0];
        assert_eq!(q.event_at, second);
        snapshot.records = vec![Record {
            id: "valid-until-two".into(),
            tenant: "acme".into(),
            subject: q.subject.clone(),
            role: q.role,
            value: Fact::Criticality(3),
            observed_at: 1,
            retrieved_at: 1,
            applies_from: 1,
            applies_until: 2,
            expires_at: 10,
        }];
        let resolved = resolve(q, &snapshot)?;
        assert_eq!(resolved.records.len(), usize::from(second == 1));
        assert_eq!(
            assess_sql(&p, &retained, &[resolved])?
                .observation
                .event_time_nanos,
            Some(ns)
        );
    }
    input["observation"]["event_time_nanos"] = json!(2_000_000_001_i64);
    assert!(restore(&input).is_err());
    input["observation"]["event_time_nanos"] = json!(1_999_999_999_i64);
    assert!(restore(&input).is_err()); // claimed floor still belongs to second two
    input["format"] = json!("detectr.sql-assessment-input/1");
    assert!(restore(&input).is_err());
    Ok(())
}
