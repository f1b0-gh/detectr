use detectr::storage::{AdmittedBatch, Capture, Publication, TableContract};
use enrichr::{digest, encode};
use serde_json::{Value, json};
type Result = std::result::Result<(), detectr::storage::StorageError>;
const LAYOUT: &[u8] = include_bytes!("fixtures/normalizr-v3/layout.json");
const RECEIPT: &[u8] = include_bytes!("fixtures/normalizr-v3/receipt.json");
fn publication() -> std::result::Result<Publication, detectr::storage::StorageError> {
    Publication::admit(
        Capture {
            tenant: "dmz".into(),
            producer: "wec-1".into(),
            capture_id: "capture-1".into(),
            input_sha256: "85c0ccbeaa1a8811d878964cc252ddf7267be71755120793ebc924cf3538f5b6".into(),
        },
        &digest(RECEIPT),
        RECEIPT,
        LAYOUT,
        include_bytes!("fixtures/normalizr-v3/events.ndjson"),
        include_bytes!("fixtures/normalizr-v3/outcomes.ndjson"),
    )
}
fn profile() -> Value {
    json!({"format":"pipeline.storage-profile/1","id":"events","namespace":"logs","table":"events","kind":"normalized","partition":{"time":"hour","tenant_buckets":4}})
}
#[test]
fn publication_keeps_all_profiles_without_parallel_views() -> Result {
    let compiled = TableContract::compile(&encode(&profile())?, Some((LAYOUT, &digest(LAYOUT))))?;
    let bytes = encode(&compiled)?;
    let table = TableContract::admit(&bytes)?;
    let out = serde_json::to_value(table.plan(AdmittedBatch::Normalized(publication()?))?)?;
    assert_eq!(out["format"], "pipeline.publication-plan/2");
    assert_eq!(out["table_contract_sha256"], digest(&bytes));
    let rows = out["rows"]
        .as_array()
        .ok_or(detectr::storage::StorageError::Contract)?;
    assert_eq!(rows.len(), 9);
    assert_eq!(rows[2]["timestamp_ns"], 1_716_811_200_123_456_700i64);
    assert_eq!(rows[2]["ts"], 1_716_811_200_123_456i64);
    assert_eq!(rows[0]["process.executable"], "tool.exe");
    assert!(rows[5]["process.executable"].is_null());
    assert_eq!(rows[7]["source.bytes"], 100);
    for key in [
        "selection",
        "selected_ordinals",
        "partitions",
        "publication",
        "partition_plan",
    ] {
        assert!(out.get(key).is_none(), "{key}");
    }
    Ok(())
}
#[test]
fn legacy_selected_contract_is_not_silently_reused() -> Result {
    let mut compiled = serde_json::to_value(TableContract::compile(
        &encode(&profile())?,
        Some((LAYOUT, &digest(LAYOUT))),
    )?)?;
    compiled["selection"] = json!({"profile":"sysmon/1"});
    assert!(TableContract::admit(&encode(&compiled)?).is_err());
    Ok(())
}
#[test]
fn compiled_ids_survive_partition_evolution_and_invalid_contracts_fail() -> Result {
    let initial = TableContract::compile(&encode(&profile())?, Some((LAYOUT, &digest(LAYOUT))))?;
    let mut evolved = initial.clone();
    evolved["revision"] = json!(2);
    evolved["partition"] = json!({"spec_id":1,"time":"day","tenant_buckets":8});
    evolved["partition_field_ids"] = json!({"time":1002,"tenant":1003});
    let out = serde_json::to_value(
        TableContract::admit(&encode(&evolved)?)?
            .plan(AdmittedBatch::Normalized(publication()?))?,
    )?;
    assert_eq!(out["rows"].as_array().map(Vec::len), Some(9));
    assert_eq!(initial["fields"], evolved["fields"]);
    for mutation in [
        "duplicate_id",
        "missing_provenance",
        "wrong_type",
        "filtered_schema",
        "wrong_layout",
    ] {
        let mut bad = initial.clone();
        match mutation {
            "duplicate_id" => bad["fields"][1]["id"] = bad["fields"][0]["id"].clone(),
            "missing_provenance" => {
                bad["fields"]
                    .as_array_mut()
                    .ok_or(detectr::storage::StorageError::Contract)?
                    .retain(|f| f["name"] != "profile");
            }
            "wrong_type" => bad["fields"][1]["type"] = json!("long"),
            "filtered_schema" => {
                bad["fields"]
                    .as_array_mut()
                    .ok_or(detectr::storage::StorageError::Contract)?
                    .retain(|f| f["name"] != "source.bytes");
            }
            _ => bad["schema"]["layout_sha256"] = json!("0".repeat(64)),
        }
        assert!(
            TableContract::admit(&encode(&bad)?)
                .and_then(|t| t.plan(AdmittedBatch::Normalized(publication()?)))
                .is_err(),
            "{mutation}"
        );
    }
    assert!(TableContract::compile(&encode(&profile())?, Some((LAYOUT, &"0".repeat(64)))).is_err());
    Ok(())
}
#[test]
fn raw_uses_same_plan_and_keeps_body_encoding_and_reception_precision() -> Result {
    let profile = json!({"format":"pipeline.storage-profile/1","id":"raw","namespace":"logs","table":"raw","kind":"raw","partition":{"time":"day","tenant_buckets":8}});
    let compiled = TableContract::compile(&encode(&profile)?, None)?;
    let raw = json!({"format":"pipeline.raw-input/1","capture":{"tenant":"dmz","producer":"syslog","capture_id":"capture-raw","input_sha256":"0".repeat(64)},"rows":[{"ordinal":0,"received_at_ns":-1,"encoding":"json","body":"{ \"number\": 9007199254740993 }","reason":"unsupported"}]});
    let bytes = encode(&raw)?;
    let admitted = detectr::storage::RawPublication::admit(&bytes, &digest(&bytes))?;
    let out = serde_json::to_value(
        TableContract::admit(&encode(&compiled)?)?.plan(AdmittedBatch::Raw(admitted))?,
    )?;
    assert_eq!(out["format"], "pipeline.publication-plan/2");
    assert_eq!(out["source"]["kind"], "raw");
    assert_eq!(out["rows"][0]["received_at"], -1);
    assert_eq!(out["rows"][0]["received_at_ns"], -1);
    assert_eq!(out["rows"][0]["body"], raw["rows"][0]["body"]);
    assert_eq!(out["rows"][0]["encoding"], "json");
    assert!(out.get("partitions").is_none());
    Ok(())
}
fn mutated(
    field: &str,
    value: Value,
) -> std::result::Result<Publication, detectr::storage::StorageError> {
    let mut events: Vec<Value> = include_str!("fixtures/normalizr-v3/events.ndjson")
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    let mut outcomes: Vec<Value> = include_str!("fixtures/normalizr-v3/outcomes.ndjson")
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    if let Some((parent, key)) = field.split_once('.') {
        events[0][parent][key] = value;
    } else {
        events[0][field] = value;
    }
    outcomes[0]["fields"] = events[0].clone();
    let events = events
        .iter()
        .map(serde_json::to_string)
        .collect::<std::result::Result<Vec<_>, _>>()?
        .join("\n");
    let outcomes = outcomes
        .iter()
        .map(serde_json::to_string)
        .collect::<std::result::Result<Vec<_>, _>>()?
        .join("\n");
    let mut receipt: Value = serde_json::from_slice(RECEIPT)?;
    receipt["output_sha256"] = json!(digest(events.as_bytes()));
    receipt["outcomes_sha256"] = json!(digest(outcomes.as_bytes()));
    let receipt = encode(&receipt)?;
    Publication::admit(
        Capture {
            tenant: "dmz".into(),
            producer: "wec-1".into(),
            capture_id: "capture-1".into(),
            input_sha256: "85c0ccbeaa1a8811d878964cc252ddf7267be71755120793ebc924cf3538f5b6".into(),
        },
        &digest(&receipt),
        &receipt,
        LAYOUT,
        events.as_bytes(),
        outcomes.as_bytes(),
    )
}
fn refuses(field: &str, value: Value) -> Result {
    let compiled = TableContract::compile(&encode(&profile())?, Some((LAYOUT, &digest(LAYOUT))))?;
    let table = TableContract::admit(&encode(&compiled)?)?;
    assert!(
        mutated(field, value)
            .and_then(|p| table.plan(AdmittedBatch::Normalized(p)))
            .is_err(),
        "{field}"
    );
    Ok(())
}
#[test]
fn admitted_payload_cannot_drop_unknown_or_invalid_scalars() -> Result {
    for (key, value) in [
        ("process.pid", json!("42")),
        ("process.pid", Value::Null),
        ("process.pid", json!(1.5)),
        ("process.unknown", json!(true)),
    ] {
        refuses(key, value)?;
    }
    Ok(())
}
#[test]
fn normalized_ip_is_checked() -> Result {
    refuses("source.ip", json!("invalid"))
}
#[test]
fn subnanosecond_and_leap_second_dates_are_refused() -> Result {
    for date in [
        "1969-12-31T23:59:59.9999999999Z",
        "2016-12-31T23:59:60.000000000Z",
    ] {
        refuses("@timestamp", json!(date))?;
    }
    Ok(())
}
#[test]
fn scalar_and_parent_layout_collision_is_refused() -> Result {
    let mut layout: Value = serde_json::from_slice(LAYOUT)?;
    layout["fields"]["source"] = json!("keyword");
    let bytes = encode(&layout)?;
    assert!(TableContract::compile(&encode(&profile())?, Some((&bytes, &digest(&bytes)))).is_err());
    Ok(())
}
#[test]
fn signed_nanoseconds_are_preserved_without_rejecting_pre_epoch_events() -> Result {
    let compiled = TableContract::compile(&encode(&profile())?, Some((LAYOUT, &digest(LAYOUT))))?;
    let p = mutated("@timestamp", json!("1969-12-31T23:59:59.999999999Z"))?;
    let output = serde_json::to_value(
        TableContract::admit(&encode(&compiled)?)?.plan(AdmittedBatch::Normalized(p))?,
    )?;
    assert_eq!(output["rows"][0]["timestamp_ns"], -1);
    assert_eq!(output["rows"][0]["ts"], -1);
    Ok(())
}
#[test]
fn publication_accepts_new_mapping_and_implementation_without_changing_occurrences() -> Result {
    let compiled = TableContract::compile(&encode(&profile())?, Some((LAYOUT, &digest(LAYOUT))))?;
    let table = TableContract::admit(&encode(&compiled)?)?;
    let original = serde_json::to_value(table.plan(AdmittedBatch::Normalized(publication()?))?)?;
    let mut receipt: Value = serde_json::from_slice(RECEIPT)?;
    receipt["mapping"] = json!("windows-zeek/4");
    receipt["implementation_sha256"] = json!("1".repeat(64));
    let bytes = encode(&receipt)?;
    let next = Publication::admit(
        Capture {
            tenant: "dmz".into(),
            producer: "wec-1".into(),
            capture_id: "capture-1".into(),
            input_sha256: "85c0ccbeaa1a8811d878964cc252ddf7267be71755120793ebc924cf3538f5b6".into(),
        },
        &digest(&bytes),
        &bytes,
        LAYOUT,
        include_bytes!("fixtures/normalizr-v3/events.ndjson"),
        include_bytes!("fixtures/normalizr-v3/outcomes.ndjson"),
    )?;
    let next = serde_json::to_value(table.plan(AdmittedBatch::Normalized(next))?)?;
    assert_eq!(next["rows"].as_array().map(Vec::len), Some(9));
    for i in 0..9 {
        assert_eq!(original["rows"][i]["event_id"], next["rows"][i]["event_id"]);
        assert_ne!(
            original["rows"][i]["normalized_record_id"],
            next["rows"][i]["normalized_record_id"]
        );
    }
    Ok(())
}

#[test]
fn v3_requires_native_nanoseconds_and_preserves_every_physical_instant() -> Result {
    let mut profile = profile();
    profile["iceberg_format_version"] = json!(3);
    let compiled = TableContract::compile(&encode(&profile)?, Some((LAYOUT, &digest(LAYOUT))))?;
    assert_eq!(compiled["format"], "pipeline.table-contract/3");
    assert_eq!(compiled["fields"][2]["type"], "timestamptz_ns");
    let table = TableContract::admit(&encode(&compiled)?)?;
    let out = serde_json::to_value(table.plan(AdmittedBatch::Normalized(publication()?))?)?;
    assert_eq!(out["format"], "pipeline.publication-plan/3");
    assert_eq!(out["rows"][2]["ts"], 1_716_811_200_123_456_700_i64);
    for row in out["rows"]
        .as_array()
        .ok_or(detectr::storage::StorageError::Contract)?
    {
        assert_eq!(row["ts"], row["timestamp_ns"]);
    }
    for (pointer, value) in [
        ("/format", json!("pipeline.table-contract/2")),
        ("/iceberg_format_version", json!(2)),
        (
            "/timestamp_policy",
            json!("floor_microseconds_preserve_original_ns"),
        ),
        ("/fields/2/type", json!("timestamptz")),
    ] {
        let mut malformed = compiled.clone();
        *malformed
            .pointer_mut(pointer)
            .ok_or(detectr::storage::StorageError::Contract)? = value;
        assert!(TableContract::admit(&encode(&malformed)?).is_err());
    }
    Ok(())
}
