use detectr::{Error, Package, ProjectionPlan, RetainedNormalizedInput, evaluate, project_events};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};

fn plan_doc() -> Value {
    json!({"format":"detectr.projection-plan/1","id":"zeek-ecs","revision":"1","schema_id":"normalizr.windows-zeek/3","schema_sha256":"f".repeat(64),"timestamp_policy":"exact_seconds",
        "profiles":[{"profile":"zeek/conn","logsource":{"product":"zeek","category":"network_connection"},"fields":[
            {"path":["destination","ip"],"field":"destination.ip","kind":"text","required":true},
            {"path":["source","port"],"field":"SourcePort","kind":"integer","required":false},
            {"path":["network","transport"],"field":"network.transport","kind":"text","required":false}]}]})
}
fn row(ordinal: u64, second: u64) -> Value {
    json!({"ordinal":ordinal,"profile":"zeek/conn","payload":{"@timestamp":format!("1970-01-01T00:00:{second:02}.000000000Z"),"source":{"port":443},"destination":{"ip":"192.0.2.5"},"network":{"transport":"tcp"}}})
}
fn input_doc() -> Value {
    json!({"format":"detectr.normalized-input/1","tenant":"acme","source":{"object_id":"a".repeat(64),"receipt_sha256":"b".repeat(64),"output_sha256":"c".repeat(64),"outcomes_sha256":"d".repeat(64),"layout_sha256":"e".repeat(64),"schema_id":"normalizr.windows-zeek/3","schema_sha256":"f".repeat(64),"records":5,"accepted":2},"accepted_offset":0,"rows":[row(0,10),row(3,11)]})
}
fn admit(v: &Value) -> Result<RetainedNormalizedInput, Error> {
    let bytes = encode(v)?;
    RetainedNormalizedInput::admit(&bytes, &digest(&bytes))
}
fn project(p: &Value, v: &Value) -> Result<detectr::ProjectedBatch, Error> {
    project_events(&ProjectionPlan::admit(&encode(p)?)?, &admit(v)?, 20)
}

#[test]
fn projection_preserves_occurrence_gaps_and_matches_ordinary_sigma() -> Result<(), Error> {
    let input = input_doc();
    let p = plan_doc();
    let result = project(&p, &input)?;
    assert_eq!(result.batch.events.len(), 2);
    assert_eq!(result.batch.events[0].id, format!("{}:0", "a".repeat(64)));
    assert_eq!(result.batch.events[1].id, format!("{}:3", "a".repeat(64)));
    assert_eq!(result.batch.events[0].fields["SourcePort"], 443);
    assert_eq!(result.batch.events[0].fields["destination.ip"], "192.0.2.5");
    assert_eq!(
        result.batch.events[0].fields["detectr.timestamp_ns"],
        10_000_000_000i64
    );
    assert_eq!(
        result.batch.events[0].fields["detectr.occurrence_id"],
        result.batch.events[0].id
    );
    let receipt: Value = decode(&encode(&result.receipt)?)?;
    assert_eq!(receipt["input_sha256"], digest(&encode(&input)?));
    assert_eq!(receipt["plan_sha256"], digest(&encode(&p)?));
    assert_eq!(receipt["batch_sha256"], digest(&encode(&result.batch)?));
    assert_eq!(receipt["accepted_to"], 2);
    let package = Package::admit(&encode(
        &json!({"format":"detectr.package/1","id":"ip","revision":"1","mode":"streaming","checks":[],"rules":"title: Address\nid: address\nlogsource: {product: zeek, category: network_connection}\ndetection: {sel: {destination.ip: '192.0.2.5', SourcePort: 443}, condition: sel}\n"}),
    )?)?;
    assert_eq!(evaluate(&package, &result.batch)?.matches.len(), 2);
    assert_eq!(encode(&result)?, encode(&project(&p, &input)?)?);
    Ok(())
}

#[test]
fn projected_fields_feed_direct_ioc_alerting() -> Result<(), Error> {
    let batch = project(&plan_doc(), &input_doc())?.batch;
    let package = detectr::IocPackage::admit(&encode(
        &json!({"format":"detectr.ioc-package/1","id":"cti","revision":"1","mode":"streaming","source":"cti","bindings":[{"kind":"ip","field":"destination.ip","max_age":30}]}),
    )?)?;
    let snapshot = decode(&encode(
        &json!({"format":"detectr.ioc-snapshot/1","tenant":"acme","source":"cti","revision":"1","retrieved_at":5,"expires_at":40,"indicators":[{"id":"indicator","kind":"ip","value":"192.0.2.5","observed_at":5,"applies_from":0,"applies_until":40,"expires_at":40}]}),
    )?)?;
    assert_eq!(
        detectr::match_iocs(&package, &snapshot, &batch)?
            .alerts
            .len(),
        2
    );
    Ok(())
}

#[test]
fn precision_is_explicit_and_exact_nanoseconds_are_retained() -> Result<(), Error> {
    let mut input = input_doc();
    input["rows"][0]["payload"]["@timestamp"] = json!("1970-01-01T00:00:10.123456789Z");
    assert!(project(&plan_doc(), &input).is_err());
    let mut p = plan_doc();
    p["timestamp_policy"] = json!("floor_seconds");
    let result = project(&p, &input)?;
    assert_eq!(result.batch.events[0].at, 10);
    assert_eq!(
        result.batch.events[0].fields["detectr.timestamp_ns"],
        10_123_456_789i64
    );
    assert_eq!(
        decode::<Value>(&encode(&result.receipt)?)?["rounded_events"],
        1
    );
    Ok(())
}

#[test]
fn version_two_projects_the_exact_instant_and_uses_a_nanosecond_cutoff() -> Result<(), Error> {
    let mut input = input_doc();
    input["rows"][0]["payload"]["@timestamp"] = json!("1970-01-01T00:00:10.123456789Z");
    input["rows"][1]["payload"]["@timestamp"] = json!("1970-01-01T00:00:10.123456790Z");
    let mut plan = plan_doc();
    plan["format"] = json!("detectr.projection-plan/2");
    plan["timestamp_policy"] = json!("preserve_nanos");
    let plan = ProjectionPlan::admit(&encode(&plan)?)?;
    let input = admit(&input)?;
    assert!(matches!(
        project_events(&plan, &input, 10_123_456_789),
        Err(Error::Time(detectr::contracts::TimeError::Future))
    ));
    let projected = project_events(&plan, &input, 10_123_456_790)?;
    assert_eq!(projected.batch.format, "detectr.batch/2");
    assert_eq!(projected.batch.evaluated_at, 10_123_456_790);
    assert_eq!(projected.batch.events[0].at, 10_123_456_789);
    assert_eq!(projected.batch.events[1].at, 10_123_456_790);
    assert_eq!(projected.receipt.format, "detectr.projection-receipt/2");
    assert_eq!(projected.receipt.rounded_events, 0);
    assert_eq!(
        projected.receipt.batch_sha256,
        digest(&encode(&projected.batch)?)
    );
    Ok(())
}

#[test]
fn time_parser_refuses_noncanonical_invalid_negative_and_future_values() -> Result<(), Error> {
    for time in [
        "1970-01-01T00:00:10Z",
        "1970-01-01T00:00:10.000000000+00:00",
        "1969-12-31T23:59:59.000000000Z",
        "1970-02-30T00:00:00.000000000Z",
        "1970-01-01T00:00:60.000000000Z",
        "2263-01-01T00:00:00.000000000Z",
        "1970-01-01T00:00:21.000000000Z",
    ] {
        let mut input = input_doc();
        input["rows"][0]["payload"]["@timestamp"] = json!(time);
        assert!(project(&plan_doc(), &input).is_err(), "{time}");
    }
    Ok(())
}

#[test]
fn timestamp_dependency_preserves_offsets_leap_years_and_nanosecond_range() -> Result<(), Error> {
    let mut plan = plan_doc();
    plan["timestamp_policy"] = json!("floor_seconds");
    let plan = ProjectionPlan::admit(&encode(&plan)?)?;
    for (text, expected) in [
        ("1970-01-01T01:30:10.000000000+01:30", 10_000_000_000i64),
        ("1969-12-31T22:30:10.000000000-01:30", 10_000_000_000),
        ("2000-02-29T00:00:00.123456789Z", 951_782_400_123_456_789),
        ("2262-04-11T23:47:16.854775807Z", i64::MAX),
    ] {
        let mut input = input_doc();
        input["rows"][0]["payload"]["@timestamp"] = json!(text);
        let result = project_events(&plan, &admit(&input)?, u64::MAX)?;
        assert_eq!(
            result.batch.events[0].fields["detectr.timestamp_ns"], expected,
            "{text}"
        );
        assert_eq!(result.batch.events[0].at, (expected / 1_000_000_000) as u64);
    }
    for text in [
        "2100-02-29T00:00:00.000000000Z",
        "2016-12-31T23:59:60.000000000Z",
        "2262-04-11T23:47:16.854775808Z",
        "1969-12-31T23:59:59.999999999Z",
        "1970-01-01T00:00:10.000000000-00:00",
        "1970-01-01T00:00:10.0000000000Z",
        "1970-01-01T00:00:10.123Z",
    ] {
        let mut input = input_doc();
        input["rows"][0]["payload"]["@timestamp"] = json!(text);
        assert!(
            project_events(&plan, &admit(&input)?, u64::MAX).is_err(),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn pins_schema_selection_and_profiles_are_checked() -> Result<(), Error> {
    let bytes = encode(&input_doc())?;
    assert!(RetainedNormalizedInput::admit(&bytes, &"0".repeat(64)).is_err());
    for (path, value) in [
        ("/source/schema_sha256", json!("0".repeat(64))),
        ("/source/schema_id", json!("unknown")),
        ("/source/receipt_sha256", json!("invalid")),
        ("/rows/1/ordinal", json!(0)),
        ("/rows/1/ordinal", json!(5)),
        ("/rows/1/profile", json!("unknown")),
        ("/accepted_offset", json!(1)),
        ("/source/accepted", json!(6)),
    ] {
        let mut input = input_doc();
        *input
            .pointer_mut(path)
            .ok_or(Error::Contract(detectr::Violation::Event))? = value;
        assert!(project(&plan_doc(), &input).is_err(), "{path}");
    }
    Ok(())
}

#[test]
fn missing_optional_fields_stay_absent_and_wrong_types_are_not_coerced() -> Result<(), Error> {
    let mut input = input_doc();
    input["rows"][0]["payload"]
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Event))?
        .remove("source");
    assert!(
        !project(&plan_doc(), &input)?.batch.events[0]
            .fields
            .contains_key("SourcePort")
    );
    for value in [
        json!(null),
        json!("443"),
        json!(443.5),
        json!([]),
        json!({"value":443}),
        json!(true),
    ] {
        let mut input = input_doc();
        input["rows"][0]["payload"]["source"]["port"] = value;
        assert!(project(&plan_doc(), &input).is_err());
    }
    let mut input = input_doc();
    input["rows"][0]["payload"]
        .as_object_mut()
        .ok_or(Error::Contract(detectr::Violation::Event))?
        .remove("destination");
    assert!(project(&plan_doc(), &input).is_err());
    Ok(())
}

#[test]
fn ambiguous_reserved_and_invalid_plan_bindings_are_refused() -> Result<(), Error> {
    for (path, value) in [
        ("/profiles/0/fields/1/field", json!("destination.ip")),
        ("/profiles/0/fields/0/field", json!("detectr.occurrence_id")),
        ("/profiles/0/fields/0/path", json!([])),
        ("/profiles/0/fields/0/path", json!(["destination", ""])),
        ("/timestamp_policy", json!("implicit")),
    ] {
        let mut plan = plan_doc();
        *plan
            .pointer_mut(path)
            .ok_or(Error::Contract(detectr::Violation::Checks))? = value;
        assert!(ProjectionPlan::admit(&encode(&plan)?).is_err(), "{path}");
    }
    Ok(())
}

#[test]
fn bounded_slices_and_zero_receipts_preserve_selection_semantics() -> Result<(), Error> {
    let mut input = input_doc();
    input["rows"] = json!([]);
    input["accepted_offset"] = json!(2);
    let result = project(&plan_doc(), &input)?;
    assert!(result.batch.events.is_empty());
    assert_eq!(
        decode::<Value>(&encode(&result.receipt)?)?["accepted_to"],
        2
    );
    input["accepted_offset"] = json!(0);
    input["source"]["accepted"] = json!(257);
    input["source"]["records"] = json!(257);
    input["rows"] = json!((0..256).map(|i| row(i, 10)).collect::<Vec<_>>());
    assert_eq!(project(&plan_doc(), &input)?.batch.events.len(), 256);
    input["rows"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Event))?
        .push(row(256, 10));
    assert!(project(&plan_doc(), &input).is_err());
    Ok(())
}

#[test]
fn projection_preserves_original_order_even_when_streaming_would_refuse_it() -> Result<(), Error> {
    let mut input = input_doc();
    input["rows"][0]["payload"]["@timestamp"] = json!("1970-01-01T00:00:12.000000000Z");
    let result = project(&plan_doc(), &input)?;
    assert_eq!(
        result.batch.events.iter().map(|e| e.at).collect::<Vec<_>>(),
        vec![12, 11]
    );
    Ok(())
}

#[test]
fn flooring_cannot_move_a_future_event_before_the_cutoff() -> Result<(), Error> {
    let mut input = input_doc();
    input["rows"] = json!([row(0, 20)]);
    input["rows"][0]["payload"]["@timestamp"] = json!("1970-01-01T00:00:20.000000001Z");
    let mut p = plan_doc();
    p["timestamp_policy"] = json!("floor_seconds");
    assert!(project(&p, &input).is_err());
    Ok(())
}

#[test]
fn ordinal_gaps_cannot_exceed_the_sources_nonaccepted_records() -> Result<(), Error> {
    let mut input = input_doc();
    input["rows"] = json!([row(4, 10)]);
    assert!(admit(&input).is_err());
    input["source"]["records"] = json!(6);
    input["source"]["accepted"] = json!(4);
    input["rows"] = json!([row(0, 10), row(4, 11)]);
    assert!(admit(&input).is_err());
    Ok(())
}

#[test]
fn fields_and_alias_expansion_have_independent_limits() -> Result<(), Error> {
    let mut p = plan_doc();
    p["profiles"][0]["fields"]=json!((0..126).map(|i|json!({"path":["destination","ip"],"field":format!("alias{i}"),"kind":"text","required":true})).collect::<Vec<_>>());
    assert_eq!(project(&p, &input_doc())?.batch.events[0].fields.len(), 128);
    let binding =
        json!({"path":["destination","ip"],"field":"extra","kind":"text","required":true});
    p["profiles"][0]["fields"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
        .push(binding);
    assert!(ProjectionPlan::admit(&encode(&p)?).is_err());
    p["profiles"][0]["fields"]
        .as_array_mut()
        .ok_or(Error::Contract(detectr::Violation::Checks))?
        .pop();
    let mut input = input_doc();
    input["rows"][0]["payload"]["destination"]["ip"] = json!("x".repeat(262_144));
    assert!(project(&p, &input).is_err());
    Ok(())
}

#[test]
fn malformed_unselected_fields_and_scalar_ancestors_are_rejected() -> Result<(), Error> {
    for value in [
        json!(null),
        json!([]),
        json!({}),
        json!(true),
        json!(1.5),
        json!(18446744073709551615u64),
    ] {
        let mut input = input_doc();
        input["rows"][0]["payload"]["extra"] = value;
        assert!(admit(&input).is_err());
    }
    let mut input = input_doc();
    input["rows"][0]["payload"]["source"] = json!("scalar");
    assert!(project(&plan_doc(), &input).is_err());
    input = input_doc();
    input["rows"][0]["payload"]["network"]["transport"] = json!("");
    assert_eq!(
        project(&plan_doc(), &input)?.batch.events[0].fields["network.transport"],
        ""
    );
    Ok(())
}

#[test]
fn cli_projects_a_pinned_fixture_and_refuses_wrong_pins_and_cutoffs()
-> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let plan = root.join("examples/projection-plan.json");
    let input = root.join("examples/normalized-input.json");
    let pin = digest(&std::fs::read(&input)?);
    let run = |pin: &str, cutoff: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_detectr"))
            .arg("project")
            .arg(&plan)
            .arg(&input)
            .arg(pin)
            .arg(cutoff)
            .output()
    };
    let result = run(&pin, "20")?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value: Value = decode(&result.stdout)?;
    assert_eq!(value["receipt"]["emitted"], 2);
    assert_eq!(value["receipt"]["input_sha256"], pin);
    for (pin, cutoff) in [
        ("0".repeat(64), "20"),
        (pin.clone(), "not-a-time"),
        (pin, "9"),
    ] {
        let result = run(&pin, cutoff)?;
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn projection_reserves_the_cli_newline_at_the_exact_output_limit() -> Result<(), Error> {
    let mut p = plan_doc();
    let mut bindings = (0..8)
        .map(
            |i| json!({"path":["large"],"field":format!("alias{i}"),"kind":"text","required":true}),
        )
        .collect::<Vec<_>>();
    bindings.push(json!({"path":["padding"],"field":"padding","kind":"text","required":true}));
    p["profiles"][0]["fields"] = json!(bindings);
    let mut input = input_doc();
    input["rows"] = json!([row(0, 10)]);
    input["rows"][0]["payload"]["large"] = json!("x".repeat(260_000));
    input["rows"][0]["payload"]["padding"] = json!("");
    let base = encode(&project(&p, &input)?)?.len();
    assert!(base < enrichr::MAX_BYTES);
    input["rows"][0]["payload"]["padding"] = json!("x".repeat(enrichr::MAX_BYTES - base - 1));
    assert_eq!(encode(&project(&p, &input)?)?.len() + 1, enrichr::MAX_BYTES);
    input["rows"][0]["payload"]["padding"] = json!("x".repeat(enrichr::MAX_BYTES - base));
    assert!(project(&p, &input).is_err());
    Ok(())
}

#[test]
fn v4_site_provenance_survives_projection_and_cannot_be_rebound() -> Result<(), Error> {
    let mut plan = plan_doc();
    plan["schema_id"] = json!("normalizr.windows-zeek/4");
    let mut input = input_doc();
    input["source"]["schema_id"] = json!("normalizr.windows-zeek/4");
    input["rows"][0]["payload"]["ecspect"] = json!({"target":{"ingestion_site":{"id":"paris"}}});
    let projected = project(&plan, &input)?;
    assert_eq!(
        projected.batch.events[0].fields["ecspect.target.ingestion_site.id"],
        "paris"
    );
    assert!(
        !projected.batch.events[1]
            .fields
            .contains_key("ecspect.target.ingestion_site.id")
    );
    for invalid in [json!("PARIS"), json!(""), json!(null), json!(["paris"])] {
        let mut bad = input.clone();
        bad["rows"][0]["payload"]["ecspect"]["target"]["ingestion_site"]["id"] = invalid;
        assert!(project(&plan, &bad).is_err());
    }
    plan["profiles"][0]["fields"][0]["field"] = json!("ecspect.target.ingestion_site.id");
    assert!(ProjectionPlan::admit(&encode(&plan)?).is_err());
    Ok(())
}

#[test]
fn legacy_projection_cannot_manufacture_trusted_ingestion_site() -> Result<(), Error> {
    let mut plan = plan_doc();
    plan["profiles"][0]["fields"][0]["field"] = json!("ecspect.target.ingestion_site.id");
    assert!(ProjectionPlan::admit(&encode(&plan)?).is_err());
    Ok(())
}

#[test]
fn v4_plan_reserves_capacity_for_automatic_site_field() -> Result<(), Error> {
    let mut plan = plan_doc();
    plan["schema_id"] = json!("normalizr.windows-zeek/4");
    let fields:Vec<_>=(0..126).map(|i| json!({"path":["destination","ip"],"field":format!("field{i}"),"kind":"text","required":true})).collect();
    plan["profiles"][0]["fields"] = json!(fields);
    assert!(ProjectionPlan::admit(&encode(&plan)?).is_err());
    plan["profiles"][0]["fields"] = json!(&fields[..125]);
    let mut input = input_doc();
    input["source"]["schema_id"] = json!("normalizr.windows-zeek/4");
    input["rows"][0]["payload"]["ecspect"] = json!({"target":{"ingestion_site":{"id":"paris"}}});
    let projected = project(&plan, &input)?;
    assert_eq!(projected.batch.events[0].fields.len(), 128);
    Ok(())
}
