use detectr::{CorpusSelection, Error, Package, ProjectionPlan, prepare_sql, prepare_sql_selected};
use enrichr::encode;
use serde_json::{Value, json};
fn package(category: &str) -> Result<Package, Error> {
    Package::admit(&encode(
        &json!({"format":"detectr.package/2","id":"corpus","revision":"1","mode":"sql","checks":[],
      "rules":format!("title: tool\nid: tool\nlogsource: {{product: windows, category: {category}}}\ndetection: {{sel: {{process.executable: tool.exe}}, condition: sel}}\n---\ntitle: repeated\ngenerate: true\nid: repeated\ncorrelation:\n  type: event_count\n  rules: [tool]\n  group-by: [process.executable]\n  timespan: 1s\n  condition: {{gte: 2}}\n")}),
    )?)
}
fn source() -> Value {
    json!({"version":1,"source":{"dataset":"mixed.events","tenant":"dmz","tenant_field":"tenant","event_id":"event_id","timestamp":"ts","sources":[{
    "database":"lake","table":"events","version":{"kind":"iceberg","table_uuid":"00000000-0000-0000-0000-000000000001","snapshot_id":42},
    "columns":{"tenant":"String","event_id":"String","ts":"DateTime64(6,'UTC')","process.executable":"String","profile":"String","mapping":"String","schema_sha256":"String","implementation_sha256":"String","normalized_record_id":"String"}}]},
    "window":{"from":1000000,"to":2000000,"history":1000000,"scan_from":0,"as_of":1999999}})
}
fn selection() -> CorpusSelection {
    CorpusSelection {
        profile: "sysmon/1".into(),
        mapping: "windows-zeek/3".into(),
        schema_sha256: "e658eb58756a1f412b80b5eb911408431e716dc7cef7d68bda04dcadfe81bf02".into(),
        implementation_sha256: "92d946b4085c8602cd793bf45aa021a037038fe04ed8e77bd9120e2c8a8274a3"
            .into(),
    }
}
fn projection() -> Result<ProjectionPlan, Error> {
    ProjectionPlan::admit(include_bytes!("fixtures/normalizr-v3/projection.json"))
}
#[test]
fn source_selection_precedes_identity_guard_and_is_bound() -> Result<(), Error> {
    let p = package("process_creation")?;
    let plan = projection()?;
    let selected = prepare_sql_selected(&p, &source(), &plan, &selection())?;
    assert_eq!(selected.len(), 2);
    for task in selected {
        let sql = task.query().sql();
        let predicate = sql
            .find("sysmon/1")
            .ok_or(Error::Contract(detectr::Violation::Source))?;
        let grouping = sql
            .find("GROUP BY")
            .ok_or(Error::Contract(detectr::Violation::Source))?;
        assert!(predicate < grouping);
        let (_, binding) = task.authorize(
            antalya_rs::Endpoint::parse("https://localhost:8443")?,
            antalya_rs::AuthorizationContext {
                receipt_id: "fixture".into(),
                expected_principal: "fixture".into(),
            },
            "selection",
        )?;
        assert_ne!(
            binding.descriptor().source_sha256,
            enrichr::digest(&encode(&source())?)
        );
    }
    Ok(())
}
#[test]
fn incompatible_profile_schema_and_metadata_are_refused() -> Result<(), Error> {
    let p = package("process_creation")?;
    let plan = projection()?;
    let mut unknown = selection();
    unknown.profile = "unknown".into();
    assert!(prepare_sql_selected(&p, &source(), &plan, &unknown).is_err());
    unknown = selection();
    unknown.schema_sha256 = "0".repeat(64);
    assert!(prepare_sql_selected(&p, &source(), &plan, &unknown).is_err());
    assert!(
        prepare_sql_selected(
            &package("network_connection")?,
            &source(),
            &plan,
            &selection()
        )
        .is_err()
    );
    let mut missing = source();
    missing["source"]["sources"][0]["columns"]
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .remove("profile");
    assert!(prepare_sql_selected(&p, &missing, &plan, &selection()).is_err());
    for ty in ["Int64", "Nullable(String)"] {
        let mut wrong = source();
        wrong["source"]["sources"][0]["columns"]["mapping"] = json!(ty);
        assert!(prepare_sql_selected(&p, &wrong, &plan, &selection()).is_err());
    }
    Ok(())
}
#[test]
fn selection_cannot_be_smuggled_into_old_manifest_or_unchecked_api() -> Result<(), Error> {
    let mut s = source();
    s["source"]["row_selection"] =
        json!({"reference":"0".repeat(64),"equals":{"profile":"sysmon/1"}});
    assert!(prepare_sql(&package("process_creation")?, &s).is_err());
    for version in [8, 9] {
        s["version"] = json!(version);
        assert!(prepare_sql(&package("process_creation")?, &s).is_err());
    }
    Ok(())
}

#[test]
fn selected_source_roundtrips_without_downgrade_or_arbitrary_sql() -> Result<(), Error> {
    let p = package("process_creation")?;
    let plan = projection()?;
    let task = prepare_sql_selected(&p, &source(), &plan, &selection())?
        .pop()
        .ok_or(Error::Contract(detectr::Violation::Source))?;
    let saved = task
        .query()
        .source_manifest()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .clone();
    assert_eq!(saved["version"], 9);
    let (restored, window) = rsigma_antalya_runner::source::SourceManifest::restore(&saved)?;
    let rules = rsigma_parser::parse_sigma_yaml(
        "title: test\nid: test\nlogsource: {product: windows}\ndetection: {sel: {process.executable: tool.exe}, condition: sel}",
    )?;
    let queries = rsigma_antalya_runner::source::prepare_scan(&rules, &restored, window)?;
    assert_eq!(
        queries.first().and_then(|q| q.source_manifest()),
        Some(&saved)
    );
    for change in [
        json!(null),
        json!({}),
        json!({"reference":"0".repeat(64),"equals":{},"sql":"1=1"}),
    ] {
        let mut bad = saved.clone();
        bad["source"]["row_selection"] = change;
        assert!(rsigma_antalya_runner::source::SourceManifest::restore(&bad).is_err());
    }
    for version in [1, 5, 7, 8] {
        let mut bad = saved.clone();
        bad["version"] = json!(version);
        assert!(rsigma_antalya_runner::source::SourceManifest::restore(&bad).is_err());
    }
    let mut bad = saved.clone();
    bad["source"]["row_selection"]["equals"] = json!({"tenant":"other"});
    assert!(rsigma_antalya_runner::source::SourceManifest::restore(&bad).is_err());
    let mut bad = saved.clone();
    bad["source"]["row_selection"]["equals"] = json!({"profile":"x' OR 1=1 --"});
    let (quoted, w) = rsigma_antalya_runner::source::SourceManifest::restore(&bad)?;
    let q = rsigma_antalya_runner::source::prepare_scan(&rules, &quoted, w)?;
    let sql = q
        .first()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .sql();
    assert!(!sql.contains("'x' OR 1=1 --'"));
    Ok(())
}

#[test]
fn selected_receipt_binds_the_manifest_that_can_actually_be_retained() -> Result<(), Error> {
    let mut s = source();
    s["window"]["session_history"] = Value::Null;
    let task = prepare_sql_selected(
        &package("process_creation")?,
        &s,
        &projection()?,
        &selection(),
    )?
    .pop()
    .ok_or(Error::Contract(detectr::Violation::Source))?;
    let retained = task
        .query()
        .source_manifest()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .clone();
    let (_, binding) = task.authorize(
        antalya_rs::Endpoint::parse("https://localhost:8443")?,
        antalya_rs::AuthorizationContext {
            receipt_id: "fixture".into(),
            expected_principal: "fixture".into(),
        },
        "selection",
    )?;
    assert_eq!(
        binding.descriptor().source_sha256,
        enrichr::digest(&encode(&retained)?)
    );
    Ok(())
}
#[test]
fn selected_corpus_requires_representation_identity_and_scalar_schema() -> Result<(), Error> {
    let p = package("process_creation")?;
    let plan = projection()?;
    let mut missing = source();
    missing["source"]["sources"][0]["columns"]
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .remove("normalized_record_id");
    assert!(prepare_sql_selected(&p, &missing, &plan, &selection()).is_err());
    let mut wrong = source();
    wrong["source"]["event_id"] = json!("normalized_record_id");
    assert!(prepare_sql_selected(&p, &wrong, &plan, &selection()).is_err());
    for ty in ["Array(String)", "JSON"] {
        let mut wrong = source();
        wrong["source"]["sources"][0]["columns"]["extra"] = json!(ty);
        assert!(prepare_sql_selected(&p, &wrong, &plan, &selection()).is_err());
    }
    Ok(())
}
#[test]
fn scalar_profile_refuses_unused_array_and_json_columns() -> Result<(), Error> {
    for ty in ["Array(String)", "JSON"] {
        let mut s = source();
        s["source"]["sources"][0]["columns"]["extra"] = json!(ty);
        assert!(
            prepare_sql_selected(
                &package("process_creation")?,
                &s,
                &projection()?,
                &selection()
            )
            .is_err()
        );
    }
    Ok(())
}
#[test]
fn restore_reports_oversized_selector_as_a_resource_refusal() -> Result<(), Error> {
    let p = package("process_creation")?;
    let plan = projection()?;
    let task = prepare_sql_selected(&p, &source(), &plan, &selection())?
        .pop()
        .ok_or(Error::Contract(detectr::Violation::Source))?;
    let mut saved = task
        .query()
        .source_manifest()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .clone();
    saved["source"]["row_selection"]["equals"]["profile"] = json!("x".repeat(1025));
    assert!(matches!(
        rsigma_antalya_runner::source::SourceManifest::restore(&saved),
        Err(rsigma_antalya_runner::source::SourceError::Limit)
    ));
    Ok(())
}

#[test]
fn correlation_check_refusal_precedes_invalid_selection_columns() -> Result<(), Error> {
    let document = json!({"format":"detectr.package/2","id":"order","revision":"1","mode":"sql",
        "checks":[{"rule_id":"repeated","role":"asset_criticality","source":"cmdb","subject_field":"host.id","max_age":30}],
        "rules":"title: tool\nid: tool\nlogsource: {product: windows, category: process_creation}\ndetection: {sel: {process.executable: tool.exe}, condition: sel}\n---\ntitle: repeated\nid: repeated\ncorrelation:\n  type: event_count\n  rules: [tool]\n  group-by: [process.executable]\n  timespan: 1s\n  condition: {gte: 2}\n"});
    let package = Package::admit(&encode(&document)?)?;
    let mut manifest = source();
    manifest["source"]["sources"][0]["columns"]
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Source))?
        .remove("profile");
    assert!(matches!(
        prepare_sql_selected(&package, &manifest, &projection()?, &selection()),
        Err(Error::Contract(detectr::Violation::Checks))
    ));
    Ok(())
}
