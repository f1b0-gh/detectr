//! Admission of retained table snapshots, independent of a running service.
use detectr::{Error, Package, prepare_sql};
use enrichr::encode;
use serde_json::{Value, json};

fn package() -> Result<Package, Error> {
    Package::admit(&encode(
        &json!({"format":"detectr.package/1","id":"iceberg",
        "revision":"v1","mode":"sql","checks":[],
        "rules":"title: selected\nid: selected\nlogsource: {product: network}\ndetection: {sel: {E: a}, condition: sel}\n"}),
    )?)
}

fn source() -> Value {
    json!({"version":1,"source":{"dataset":"events-v1","tenant":"acme",
        "tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
        "database":"lake","table":"logs.events",
        "version":{"kind":"iceberg","table_uuid":"00000000-0000-0000-0000-000000000001","snapshot_id":42},
        "columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","E":"String"}}]},
        "window":{"from":1000000,"to":2000000,"history":0,"scan_from":1000000,"as_of":1999999}})
}

#[test]
fn iceberg_snapshot_is_part_of_the_detection_binding() -> Result<(), Error> {
    let package = package()?;
    for snapshot in [42, 43] {
        let mut source = source();
        source["source"]["sources"][0]["version"]["snapshot_id"] = json!(snapshot);
        let task = prepare_sql(&package, &source)?
            .pop()
            .ok_or(Error::Contract(detectr::Violation::Source))?;
        assert_eq!(
            task.query().settings().get("iceberg_snapshot_id"),
            Some(&snapshot.to_string())
        );
        let (_, binding) = task.authorize(
            antalya_rs::Endpoint::parse("https://localhost:8443")?,
            antalya_rs::AuthorizationContext {
                receipt_id: "fixture".into(),
                expected_principal: "reader".into(),
            },
            "evaluation",
        )?;
        let descriptor =
            serde_json::to_value(binding.descriptor()).map_err(enrichr::Error::from)?;
        assert_eq!(
            descriptor["source_sha256"],
            enrichr::digest(&encode(&source)?)
        );
    }
    Ok(())
}

#[test]
fn iceberg_admission_retains_the_runner_and_detectr_limits() -> Result<(), Error> {
    let package = package()?;
    for invalid in [json!(0), json!(-1), Value::Null, json!("latest")] {
        let mut source = source();
        source["source"]["sources"][0]["version"]["snapshot_id"] = invalid;
        assert!(prepare_sql(&package, &source).is_err());
    }
    for key in ["projection", "column_mapping"] {
        let mut source = source();
        source["source"]["sources"][0][key] = json!({});
        assert!(prepare_sql(&package, &source).is_err());
    }
    let mut nil = source();
    nil["source"]["sources"][0]["version"]["table_uuid"] =
        json!("00000000-0000-0000-0000-000000000000");
    assert!(prepare_sql(&package, &nil).is_err());
    let mut multiple = source();
    let mut second = multiple["source"]["sources"][0].clone();
    second["table"] = json!("logs.other");
    multiple["source"]["sources"] = json!([multiple["source"]["sources"][0], second]);
    assert!(prepare_sql(&package, &multiple).is_err());
    Ok(())
}
