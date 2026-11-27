use detectr::{Batch, Error, FeedStatus, IocPackage, IocSnapshot, match_iocs};
use enrichr::{decode, encode};
use serde_json::{Value, json};

fn package() -> Value {
    json!({"format":"detectr.ioc-package/1","id":"incoming-cti","revision":"v1","mode":"streaming",
        "source":"threat-feed","bindings":[
        {"kind":"ip","field":"destination.ip","max_age":20},
        {"kind":"domain","field":"dns.question.name","max_age":50}]})
}
fn snapshot() -> Value {
    json!({"format":"detectr.ioc-snapshot/1","tenant":"acme","source":"threat-feed","revision":"feed-v1",
        "retrieved_at":95,"expires_at":130,"indicators":[
        {"id":"bad-ip","kind":"ip","value":"192.0.2.5","observed_at":90,
         "applies_from":80,"applies_until":120,"expires_at":115},
        {"id":"bad-domain","kind":"domain","value":"evil.example","observed_at":90,
         "applies_from":80,"applies_until":120,"expires_at":140}]})
}
fn batch() -> Value {
    json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,"events":[
        {"id":"log-1","at":90,"logsource":{"product":"network","category":"connection"},
        "fields":{"destination.ip":"192.0.2.5","dns.question.name":"EVIL.EXAMPLE."}},
        {"id":"log-2","at":91,"logsource":{"product":"network","category":"connection"},
        "fields":{"destination.ip":"192.0.2.6","dns.question.name":"safe.example"}}]})
}
fn run(p: Value, s: Value, b: Value) -> Result<detectr::IocReceipt, Error> {
    let package = IocPackage::admit(&encode(&p)?)?;
    let snapshot: IocSnapshot = decode(&encode(&s)?)?;
    let batch: Batch = decode(&encode(&b)?)?;
    match_iocs(&package, &snapshot, &batch)
}

#[test]
fn ioc_hit_directly_alerts_with_all_contributors_without_enrichment() -> Result<(), Error> {
    let result = run(package(), snapshot(), batch())?;
    assert_eq!(result.processed, 2);
    assert_eq!(result.feed_status, FeedStatus::Fresh);
    assert_eq!(result.alerts.len(), 1);
    assert_eq!(result.alerts[0].event_id, "log-1");
    assert_eq!(result.alerts[0].matches.len(), 2);
    assert_eq!(result.alerts[0].matches[0].indicator_id, "bad-ip");
    assert_eq!(result.alerts[0].matches[1].indicator_id, "bad-domain");
    assert_eq!(result.alerts[0].matches[0].valid_until, 110);
    Ok(())
}

#[test]
fn ioc_alert_budget_is_selected_with_the_shared_batch_limits() -> Result<(), Error> {
    let mut doc = batch();
    doc["events"][1]["fields"] = doc["events"][0]["fields"].clone();
    doc["limits"] = json!({"max_events":512,"max_matches":1});
    assert!(run(package(), snapshot(), doc.clone()).is_err());
    doc["limits"]["max_matches"] = json!(2);
    let result = run(package(), snapshot(), doc)?;
    assert_eq!(result.alerts.len(), 2);
    let wire: Value = decode(&encode(&result)?)?;
    assert_eq!(wire["limits"], json!({"max_events":512,"max_matches":2}));
    Ok(())
}

#[test]
fn per_kind_expiry_retires_ip_before_domain_and_stale_feed_is_explicit() -> Result<(), Error> {
    let mut b = batch();
    b["evaluated_at"] = json!(110);
    let result = run(package(), snapshot(), b.clone())?;
    assert_eq!(result.alerts.len(), 1);
    assert_eq!(result.alerts[0].matches.len(), 1);
    assert_eq!(result.alerts[0].matches[0].indicator_id, "bad-domain");
    assert_eq!(result.expired_indicators, vec!["bad-ip"]);
    b["evaluated_at"] = json!(130);
    let result = run(package(), snapshot(), b)?;
    assert_eq!(result.feed_status, FeedStatus::Stale);
    assert!(result.alerts.is_empty());
    Ok(())
}

#[test]
fn wrong_scope_invalid_ioc_and_conflicting_bindings_are_refused() -> Result<(), Error> {
    let mut s = snapshot();
    s["tenant"] = json!("other");
    assert!(run(package(), s, batch()).is_err());
    let mut s = snapshot();
    s["indicators"][0]["value"] = json!("192.0.2.5/24");
    assert!(run(package(), s, batch()).is_err());
    let mut p = package();
    let mut binding = p["bindings"][0].clone();
    binding["field"] = json!("source.ip");
    binding["max_age"] = json!(21);
    p["bindings"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Package))?
        .push(binding);
    assert!(run(p, snapshot(), batch()).is_err());
    Ok(())
}

#[test]
fn missing_fields_and_future_knowledge_are_not_clean_negative_claims() -> Result<(), Error> {
    let mut b = batch();
    b["events"][0]["fields"] = json!({});
    let result = run(package(), snapshot(), b)?;
    assert!(result.alerts.is_empty());
    assert_eq!(result.missing_field_values, 2);
    let mut s = snapshot();
    s["retrieved_at"] = json!(101);
    let result = run(package(), s, batch())?;
    assert_eq!(result.feed_status, FeedStatus::NotYetKnown);
    assert!(result.alerts.is_empty());
    Ok(())
}

#[test]
fn exact_domain_is_not_a_suffix_match_and_hash_identity_is_normalized() -> Result<(), Error> {
    let mut b = batch();
    b["events"][0]["fields"] =
        json!({"destination.ip":"192.0.2.6","dns.question.name":"sub.evil.example"});
    assert!(run(package(), snapshot(), b)?.alerts.is_empty());
    let mut p = package();
    p["bindings"] = json!([{"kind":"sha256","field":"file.hash.sha256","max_age":50}]);
    let mut s = snapshot();
    let mut i = s["indicators"][0].clone();
    i["kind"] = json!("sha256");
    i["value"] = json!("a".repeat(64));
    s["indicators"] = json!([i]);
    let mut b = batch();
    b["events"][0]["fields"] = json!({"file.hash.sha256":"A".repeat(64)});
    assert_eq!(run(p, s, b)?.alerts.len(), 1);
    Ok(())
}

#[test]
fn alert_identity_survives_rebatching_but_binds_event_content() -> Result<(), Error> {
    let original = run(package(), snapshot(), batch())?;
    let mut replay = batch();
    replay["events"] = json!([replay["events"][0].clone()]);
    replay["evaluated_at"] = json!(101);
    let rebatched = run(package(), snapshot(), replay.clone())?;
    assert_ne!(original.batch_sha256, rebatched.batch_sha256);
    assert_eq!(original.alerts[0].id, rebatched.alerts[0].id);
    replay["events"][0]["fields"]["extra"] = json!("changed content");
    let changed = run(package(), snapshot(), replay)?;
    assert_ne!(original.alerts[0].id, changed.alerts[0].id);
    Ok(())
}
