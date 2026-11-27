use detectr::{Batch, Error, FeedStatus, IocPackage, IocSnapshot, PreparedIocs};
use enrichr::{decode, encode};
use serde_json::json;

#[test]
fn prepared_feed_rechecks_time_and_can_coexist_with_its_replacement() -> Result<(), Error> {
    let package = IocPackage::admit(&encode(
        &json!({"format":"detectr.ioc-package/1","id":"cti","revision":"v1",
        "mode":"streaming","source":"feed","bindings":[{"kind":"ip","field":"destination.ip","max_age":20}]}),
    )?)?;
    let old: IocSnapshot = decode(&encode(
        &json!({"format":"detectr.ioc-snapshot/2","tenant":"acme","source":"feed","revision":"r1",
        "coverage":"complete","retrieved_at":95,"expires_at":130,"indicators":[
        {"id":"bad-ip","kind":"ip","value":"192.0.2.5","observed_at":90,
         "applies_from":80,"applies_until":120,"expires_at":125}]}),
    )?)?;
    let prepared = PreparedIocs::new(&package, &old)?;
    let mut batch: Batch = decode(&encode(
        &json!({"format":"detectr.batch/1","tenant":"acme","evaluated_at":100,
        "events":[{"id":"log-1","at":90,"logsource":{"product":"network","category":"connection"},
        "fields":{"destination.ip":"192.0.2.5"}}]}),
    )?)?;
    let first = prepared.evaluate(&batch)?;
    assert_eq!(first.alerts.len(), 1);
    let mut newer = old.clone();
    newer.revision = "r2".into();
    newer.retrieved_at = 99;
    newer.indicators[0].revoked_at = Some(98);
    let refreshed = PreparedIocs::new(&package, &newer)?;
    assert!(refreshed.evaluate(&batch)?.alerts.is_empty());
    assert_eq!(prepared.evaluate(&batch)?.alerts[0].id, first.alerts[0].id);
    batch.evaluated_at = 110;
    let expired = prepared.evaluate(&batch)?;
    assert!(expired.alerts.is_empty());
    assert_eq!(expired.expired_indicators, vec!["bad-ip"]);
    batch.evaluated_at = 130;
    let stale = prepared.evaluate(&batch)?;
    assert_eq!(stale.feed_status, FeedStatus::Stale);
    assert_eq!(stale.processed, 0);
    assert!(!stale.coverage_complete);
    batch.evaluated_at = 94;
    assert_eq!(
        prepared.evaluate(&batch)?.feed_status,
        FeedStatus::NotYetKnown
    );
    Ok(())
}
