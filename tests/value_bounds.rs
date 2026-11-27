use detectr::{Batch, Error, Violation};
use serde_json::json;

#[test]
fn retained_match_bounds_bytes_before_hashing_unaccepted_input() {
    let bytes = vec![b' '; detectr::limits::ARTIFACT_BYTES + 1];
    assert!(matches!(
        detectr::MatchAssessmentInput::restore(&bytes, &"0".repeat(64)),
        Err(Error::Contract(Violation::Limit))
    ));
}

#[cfg(feature = "sql")]
#[test]
fn sql_preparation_bounds_owned_manifest_before_serialization() -> Result<(), Error> {
    let mut package: serde_json::Value =
        enrichr::decode(include_bytes!("../examples/sigma-package.json"))?;
    package["mode"] = json!("sql");
    let package = detectr::Package::admit(&enrichr::encode(&package)?)?;
    let mut manifest = json!(0);
    for _ in 0..80 {
        manifest = json!([manifest]);
    }
    assert!(matches!(
        detectr::plan_sql(&package, &manifest),
        Err(Error::Contract(Violation::Limit))
    ));
    assert!(matches!(
        detectr::prepare_sql(&package, &manifest),
        Err(Error::Contract(Violation::Limit))
    ));
    Ok(())
}

#[test]
fn rust_owned_nested_values_are_refused_before_serialization() -> Result<(), Error> {
    let mut batch: Batch = enrichr::decode(include_bytes!("../examples/sigma-batch.json"))?;
    let mut nested = json!(0);
    for _ in 0..80 {
        nested = json!([nested]);
    }
    batch.events[0].fields.insert("nested".into(), nested);
    assert!(matches!(
        batch.validate(),
        Err(Error::Contract(Violation::Limit))
    ));
    Ok(())
}

#[test]
fn rust_owned_oversized_strings_are_refused_by_preflight() -> Result<(), Error> {
    let mut batch: Batch = enrichr::decode(include_bytes!("../examples/sigma-batch.json"))?;
    batch.events[0]
        .fields
        .insert("long".into(), json!("x".repeat(262_145)));
    assert!(matches!(
        batch.validate(),
        Err(Error::Contract(Violation::Limit))
    ));
    Ok(())
}
