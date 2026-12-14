use detectr::{Batch, Error, IocPackage, IocSnapshot, match_iocs};
use enrichr::{decode, encode};
use serde_json::{Value, json};

fn package() -> Result<IocPackage, Error> {
    IocPackage::admit(&encode(
        &json!({"format":"detectr.ioc-package/1","id":"cti","revision":"v1",
        "mode":"streaming","source":"feed","bindings":[{"kind":"ip","field":"destination.ip","max_age":20}]}),
    )?)
}
fn snapshot() -> Value {
    json!({"format":"detectr.ioc-snapshot/2","tenant":"acme","source":"feed","revision":"r1",
        "coverage":"complete","retrieved_at":95,"expires_at":130,"indicators":[
        {"id":"bad-ip","kind":"ip","value":"192.0.2.5","observed_at":90,
         "applies_from":80,"applies_until":120,"expires_at":125}]})
}
fn batch() -> Result<Batch, Error> {
    Ok(decode(&encode(
        &json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,
        "events":[{"id":"log-1","at":90,"logsource":{"product":"network","category":"connection"},
        "fields":{"destination.ip":"192.0.2.5"}}]}),
    )?)?)
}
fn run(snapshot: Value, batch: &Batch) -> Result<Value, Error> {
    let snapshot: IocSnapshot = decode(&encode(&snapshot)?)?;
    Ok(
        serde_json::to_value(match_iocs(&package()?, &snapshot, batch)?)
            .map_err(enrichr::Error::from)?,
    )
}

#[test]
fn retraction_removes_new_hits_without_rewriting_frozen_history() -> Result<(), Error> {
    let batch = batch()?;
    let old = run(snapshot(), &batch)?;
    assert_eq!(old["alerts"].as_array().map(Vec::len), Some(1));
    assert_eq!(old["coverage_complete"], true);
    let mut refreshed = snapshot();
    refreshed["revision"] = json!("r2");
    refreshed["retrieved_at"] = json!(99);
    refreshed["indicators"][0]["revoked_at"] = json!(98);
    let now = run(refreshed, &batch)?;
    assert_eq!(now["alerts"], json!([]));
    assert_eq!(now["revoked_indicators"], json!(["bad-ip"]));
    assert_ne!(now["snapshot_sha256"], old["snapshot_sha256"]);
    assert_eq!(run(snapshot(), &batch)?["alerts"], old["alerts"]);
    Ok(())
}

#[test]
fn partial_feed_reports_hits_without_claiming_complete_coverage() -> Result<(), Error> {
    let mut feed = snapshot();
    feed["coverage"] = json!("partial");
    let receipt = run(feed, &batch()?)?;
    assert_eq!(receipt["coverage"], "partial");
    assert_eq!(receipt["coverage_complete"], false);
    assert_eq!(receipt["alerts"].as_array().map(Vec::len), Some(1));
    let mut absent = snapshot();
    absent
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .remove("coverage");
    assert!(run(absent, &batch()?).is_err());
    let mut future = snapshot();
    future["indicators"][0]["revoked_at"] = json!(96);
    assert!(run(future, &batch()?).is_err());
    let mut before_assertion = snapshot();
    before_assertion["indicators"][0]["revoked_at"] = json!(89);
    assert!(run(before_assertion, &batch()?).is_err());
    Ok(())
}

#[test]
fn a_refresh_cannot_renew_the_age_of_unchanged_intelligence() -> Result<(), Error> {
    let mut feed = snapshot();
    feed["retrieved_at"] = json!(109);
    feed["expires_at"] = json!(200);
    let mut batch = batch()?;
    batch.evaluated_at = 110;
    let result = run(feed, &batch)?;
    assert_eq!(result["feed_status"], "fresh");
    assert_eq!(result["expired_indicators"], json!(["bad-ip"]));
    assert_eq!(result["alerts"], json!([]));
    assert_eq!(result["coverage_complete"], false);
    Ok(())
}

#[test]
fn output_fanout_is_atomic_and_duplicate_events_are_refused() -> Result<(), Error> {
    let mut feed = snapshot();
    let template = feed["indicators"][0].clone();
    feed["indicators"] = Value::Array(
        (0..1025)
            .map(|n| {
                let mut indicator = template.clone();
                indicator["id"] = json!(format!("indicator-{n}"));
                indicator
            })
            .collect(),
    );
    let batch = batch()?;
    assert!(matches!(
        run(feed.clone(), &batch),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    feed["indicators"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .pop();
    assert_eq!(
        run(feed, &batch)?["alerts"][0]["matches"]
            .as_array()
            .map(Vec::len),
        Some(1024)
    );
    let mut duplicate = batch.clone();
    duplicate.events.push(batch.events[0].clone());
    assert!(run(snapshot(), &duplicate).is_err());
    let mut wrong_tenant = batch;
    wrong_tenant.tenant = "other".into();
    assert!(run(snapshot(), &wrong_tenant).is_err());
    Ok(())
}

#[test]
fn fanout_limit_applies_to_the_batch_not_only_each_event() -> Result<(), Error> {
    let mut feed = snapshot();
    let template = feed["indicators"][0].clone();
    feed["indicators"] = Value::Array(
        (0..513)
            .map(|n| {
                let mut indicator = template.clone();
                indicator["id"] = json!(format!("indicator-{n}"));
                indicator
            })
            .collect(),
    );
    let mut batch = batch()?;
    assert_eq!(
        run(feed.clone(), &batch)?["alerts"][0]["matches"]
            .as_array()
            .map(Vec::len),
        Some(513)
    );
    let mut second = batch.events[0].clone();
    second.id = "log-2".into();
    batch.events.push(second);
    assert!(matches!(
        run(feed, &batch),
        Err(Error::Contract(detectr::Violation::Limit))
    ));
    Ok(())
}

#[test]
fn legacy_snapshots_do_not_silently_accept_extended_semantics() -> Result<(), Error> {
    let mut old = snapshot();
    old["format"] = json!("detectr.ioc-snapshot/1");
    old.as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .remove("coverage");
    let result = run(old.clone(), &batch()?)?;
    assert_eq!(result["coverage"], Value::Null);
    assert_eq!(result["coverage_complete"], false);
    assert_eq!(result["alerts"].as_array().map(Vec::len), Some(1));
    for (field, value) in [
        ("revoked_at", json!(92)),
        ("kind", json!("ip_prefix")),
        ("kind", json!("endpoint")),
    ] {
        let mut altered = old.clone();
        altered["indicators"][0][field] = value;
        assert!(matches!(
            run(altered, &batch()?),
            Err(Error::Contract(detectr::Violation::Source))
        ));
    }
    old["coverage"] = json!("complete");
    assert!(run(old, &batch()?).is_err());
    Ok(())
}

#[test]
fn an_ip_assertion_only_applies_during_its_declared_assignment_interval() -> Result<(), Error> {
    let mut feed = snapshot();
    feed["retrieved_at"] = json!(115);
    feed["expires_at"] = json!(140);
    feed["indicators"][0]["observed_at"] = json!(110);
    feed["indicators"][0]["expires_at"] = json!(135);
    let mut batch = batch()?;
    batch.evaluated_at = 125;
    // Intelligence learned later may explicitly apply to old events. It cannot
    // make the same address suspicious outside the declared [80,120) interval.
    for (event_at, want) in [(79, 0), (80, 1), (119, 1), (120, 0)] {
        batch.events[0].at = event_at;
        assert_eq!(
            run(feed.clone(), &batch)?["alerts"]
                .as_array()
                .map(Vec::len),
            Some(want),
            "{event_at}"
        );
    }
    Ok(())
}
