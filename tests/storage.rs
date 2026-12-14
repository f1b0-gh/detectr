use detectr::storage::{
    AdmittedBatch, Capture, PartitionPlan, Publication, TableContract, TimePartition,
};
use enrichr::{digest, encode};
use serde_json::{Value, json};

type Result = std::result::Result<(), detectr::storage::StorageError>;
const RECEIPT: &[u8] = include_bytes!("fixtures/normalizr-v3/receipt.json");
const LAYOUT: &[u8] = include_bytes!("fixtures/normalizr-v3/layout.json");
const EVENTS: &[u8] = include_bytes!("fixtures/normalizr-v3/events.ndjson");
const OUTCOMES: &[u8] = include_bytes!("fixtures/normalizr-v3/outcomes.ndjson");
fn capture() -> Capture {
    Capture {
        tenant: "dmz".into(),
        producer: "wec-1".into(),
        capture_id: "capture-1".into(),
        input_sha256: "85c0ccbeaa1a8811d878964cc252ddf7267be71755120793ebc924cf3538f5b6".into(),
    }
}
fn publication() -> std::result::Result<Publication, detectr::storage::StorageError> {
    Publication::admit(
        capture(),
        &digest(RECEIPT),
        RECEIPT,
        LAYOUT,
        EVENTS,
        OUTCOMES,
    )
}
#[test]
fn pinned_publication_preserves_nanoseconds_and_rejects_drift() -> Result {
    let p = publication()?;
    assert_eq!(p.rows().len(), 9);
    assert_eq!(p.rows()[2].timestamp_ns, 1_716_811_200_123_456_700);
    assert!(
        Publication::admit(
            capture(),
            &"0".repeat(64),
            RECEIPT,
            LAYOUT,
            EVENTS,
            OUTCOMES
        )
        .is_err()
    );
    assert!(
        Publication::admit(
            capture(),
            &digest(RECEIPT),
            RECEIPT,
            LAYOUT,
            b"{}\n",
            OUTCOMES
        )
        .is_err()
    );
    let mut wrong = capture();
    wrong.input_sha256 = "0".repeat(64);
    assert!(
        Publication::admit(wrong, &digest(RECEIPT), RECEIPT, LAYOUT, EVENTS, OUTCOMES).is_err()
    );
    Ok(())
}
#[test]
fn rejected_gap_is_not_an_accepted_row_number() -> Result {
    let mut receipt: Value = serde_json::from_slice(RECEIPT)?;
    let mut outcomes: Vec<Value> = OUTCOMES
        .split(|b| *b == b'\n')
        .filter(|s| !s.is_empty())
        .map(serde_json::from_slice)
        .collect::<std::result::Result<_, _>>()?;
    outcomes[1]["status"] = json!("rejected");
    let outcomes = outcomes
        .iter()
        .map(serde_json::to_string)
        .collect::<std::result::Result<Vec<_>, _>>()?
        .join("\n");
    let events = std::str::from_utf8(EVENTS)?
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, s)| s)
        .collect::<Vec<_>>()
        .join("\n");
    receipt["accepted"] = json!(8);
    receipt["rejected"] = json!(1);
    receipt["output_sha256"] = json!(digest(events.as_bytes()));
    receipt["outcomes_sha256"] = json!(digest(outcomes.as_bytes()));
    let receipt = encode(&receipt)?;
    let p = Publication::admit(
        capture(),
        &digest(&receipt),
        &receipt,
        LAYOUT,
        events.as_bytes(),
        outcomes.as_bytes(),
    )?;
    assert_eq!(p.rows()[1].ordinal, 2);
    assert_eq!(
        p.rows()[1].source_occurrence_id,
        publication()?.rows()[2].source_occurrence_id
    );
    Ok(())
}
#[test]
fn iceberg_partition_vectors_and_pre_epoch_floor() -> Result {
    let hour = PartitionPlan::new(0, TimePartition::Hour, 16)?;
    // Iceberg specification: hash("iceberg") = 1210000089.
    assert_eq!(hour.key("iceberg", -1)?.tenant_bucket, 9);
    assert_eq!(hour.key("iceberg", -1)?.event_time, -1);
    assert_eq!(hour.key("iceberg", 3_600_000_000_000)?.event_time, 1);
    let day = PartitionPlan::new(1, TimePartition::Day, 32)?;
    assert_eq!(day.key("iceberg", -1)?.event_time, -1);
    assert_eq!(day.key("iceberg", 86_400_000_000_000)?.event_time, 1);
    assert!(PartitionPlan::new(0, TimePartition::Hour, 0).is_err());
    assert!(PartitionPlan::new(0, TimePartition::Hour, 4097).is_err());
    assert!(hour.key("", 0).is_err());
    Ok(())
}

#[test]
fn raw_json_and_text_keep_original_bytes_and_capture_identity() -> Result {
    let p = publication()?;
    let input = json!({"format":"pipeline.raw-input/1","capture":capture(),"rows":[
        {"ordinal":0,"received_at_ns":3_600_000_000_000i64,"encoding":"json","body":"{ \"unknown\": 9007199254740993 }","reason":"unsupported"},
        {"ordinal":2,"received_at_ns":-1,"encoding":"text","body":"<13>unparsed syslog","reason":"normalization_failed"}]});
    let bytes = encode(&input)?;
    let raw = detectr::storage::RawPublication::admit(&bytes, &digest(&bytes))?;
    let planned = serde_json::to_value(
        TableContract::admit(&encode(&TableContract::compile(
            include_bytes!("../examples/storage/raw-profile.json"),
            None,
        )?)?)?
        .plan(AdmittedBatch::Raw(raw))?,
    )?;
    assert_eq!(planned["source"]["kind"], "raw");
    assert_eq!(
        planned["rows"][0]["source_occurrence_id"],
        p.rows()[0].source_occurrence_id
    );
    assert_eq!(planned["rows"][0]["body"], input["rows"][0]["body"]);
    assert_eq!(planned["rows"][1]["received_at"], -1);
    let mut bad = input.clone();
    bad["rows"][1]["ordinal"] = json!(0);
    let b = encode(&bad)?;
    assert!(detectr::storage::RawPublication::admit(&b, &digest(&b)).is_err());
    bad = input;
    bad["rows"][0]["body"] = json!("{broken");
    let b = encode(&bad)?;
    assert!(detectr::storage::RawPublication::admit(&b, &digest(&b)).is_err());
    Ok(())
}

#[test]
fn missing_logical_schema_and_oversized_raw_are_refused_early() -> Result {
    let mut receipt: Value = serde_json::from_slice(RECEIPT)?;
    let mut layout: Value = serde_json::from_slice(LAYOUT)?;
    receipt
        .as_object_mut()
        .ok_or(detectr::storage::StorageError::Contract)?
        .remove("schema_id");
    layout
        .as_object_mut()
        .ok_or(detectr::storage::StorageError::Contract)?
        .remove("schema_id");
    let layout = encode(&layout)?;
    receipt["layout_sha256"] = json!(digest(&layout));
    let receipt = encode(&receipt)?;
    assert!(
        Publication::admit(
            capture(),
            &digest(&receipt),
            &receipt,
            &layout,
            EVENTS,
            OUTCOMES
        )
        .is_err()
    );
    let huge = vec![b' '; enrichr::MAX_BYTES + 1];
    assert!(matches!(
        detectr::storage::RawPublication::admit(&huge, &"0".repeat(64)),
        Err(detectr::storage::StorageError::Limit)
    ));
    Ok(())
}

#[test]
fn typed_admission_keeps_unknown_metadata_exact_pins_and_refusal_order() -> Result {
    use detectr::publication::StorageError;
    let original = publication()?;
    let mut receipt: Value = serde_json::from_slice(RECEIPT)?;
    receipt["future_metadata"] = json!({"extension":true});
    let bytes = encode(&receipt)?;
    let admitted =
        Publication::admit(capture(), &digest(&bytes), &bytes, LAYOUT, EVENTS, OUTCOMES)?;
    assert_eq!(encode(&original.rows())?, encode(&admitted.rows())?);
    assert!(matches!(
        Publication::admit(
            capture(),
            &digest(RECEIPT),
            &bytes,
            LAYOUT,
            EVENTS,
            OUTCOMES
        ),
        Err(StorageError::Artifact(enrichr::Error::Integrity))
    ));
    receipt["mapping"] = Value::Null;
    let bytes = encode(&receipt)?;
    assert!(matches!(
        Publication::admit(
            capture(),
            &digest(&bytes),
            &bytes,
            LAYOUT,
            b"corrupt",
            OUTCOMES
        ),
        Err(StorageError::Artifact(enrichr::Error::Integrity))
    ));
    assert!(matches!(
        Publication::admit(capture(), &digest(&bytes), &bytes, LAYOUT, EVENTS, OUTCOMES),
        Err(StorageError::Contract)
    ));
    Ok(())
}
