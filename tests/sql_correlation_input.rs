use detectr::{Error, SqlCorrelationAssessmentInput};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};
const INPUT: &[u8] = include_bytes!("fixtures/sql-correlation/input.json");

#[test]
fn configured_correlation_contributors_restore_above_256() -> Result<(), Box<dyn std::error::Error>>
{
    // These local wire structs preserve the upstream manifest's field order.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Scope {
        tenant: String,
        source: String,
        logical_run: String,
        occurrence: [u8; 32],
    }
    #[derive(serde::Serialize)]
    struct Contribution {
        detection: String,
        event_id: String,
        timestamp: i64,
    }
    #[derive(serde::Serialize)]
    struct Manifest {
        version: u8,
        scope: Scope,
        events: Vec<Contribution>,
    }
    let mut doc: Value = decode(INPUT)?;
    let manifest = Manifest {
        version: 1,
        scope: decode(&encode(&doc["contributions"]["scope"])?)?,
        events: (0..308)
            .map(|i| Contribution {
                detection: "selected".into(),
                event_id: format!("event-{i:04}"),
                timestamp: 1_123_456,
            })
            .collect(),
    };
    let bytes = encode(&manifest)?;
    let pin = digest(&bytes);
    let raw: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&pin[i..i + 2], 16))
        .collect::<Result<_, _>>()?;
    doc["contributions"] = decode(&bytes)?;
    doc["events"] = json!((0..308).map(|i| json!({"id":format!("event-{i:04}"),"event_time_micros":1_123_456,"fields":{"E":"a"}})).collect::<Vec<_>>());
    doc["observation"]["upstream"]["evidence"]["digest"] = json!(raw);
    doc["observation"]["upstream"]["evidence"]["locator"] = json!(format!("inline-sha256:{pin}"));
    doc["observation"]["upstream"]["evidence"]["bytes"] = json!(bytes.len());
    doc["observation"]["upstream"]["evidence"]["kind"]["events"] = json!(308);
    doc["observation"]["upstream"]["aggregate"]["value"] = json!(308);
    let bytes = encode(&doc)?;
    assert!(SqlCorrelationAssessmentInput::restore(&bytes, &digest(&bytes)).is_err());
    doc["limits"] = json!({"max_events":512,"max_matches":512});
    let bytes = encode(&doc)?;
    let input = SqlCorrelationAssessmentInput::restore(&bytes, &digest(&bytes))?;
    assert_eq!(decode::<Value>(&encode(&input)?)?["limits"], doc["limits"]);
    doc["limits"]["max_events"] = json!(307);
    let bytes = encode(&doc)?;
    assert!(SqlCorrelationAssessmentInput::restore(&bytes, &digest(&bytes)).is_err());
    Ok(())
}

#[test]
fn actual_sql_contributions_restore_with_original_identity_and_times() -> Result<(), Error> {
    let input = SqlCorrelationAssessmentInput::restore(INPUT, &digest(INPUT))?;
    assert_eq!(input.observation().rule_id, "repeated");
    assert_eq!(input.observation().event_time_micros, 4_999_999);
    let restored: Value = decode(&encode(&input)?)?;
    let original: Value = decode(INPUT)?;
    assert_eq!(restored, original);
    assert_eq!(
        restored["contributions"]["events"].as_array().map(Vec::len),
        Some(4)
    );
    assert_eq!(restored["events"].as_array().map(Vec::len), Some(2));
    assert_eq!(restored["events"][0]["event_time_micros"], 1_123_456);
    assert_eq!(restored["events"][1]["event_time_micros"], 2_234_567);
    Ok(())
}
#[test]
fn restore_refuses_inconsistent_scope_contributions_events_and_cutoff() -> Result<(), Error> {
    let original: Value = decode(INPUT)?;
    // Recomputing a local digest does not repair internally inconsistent proof.
    // In production, the accepted digest must come from independent custody.
    for (pointer, value) in [
        ("/observation/tenant", json!("other")),
        ("/observation/source_id", json!("0".repeat(64))),
        ("/observation/deployment_revision", json!("other")),
        ("/observation/event_time_micros", json!(4_999_998)),
        ("/contributions/scope/occurrence", json!(vec![0; 32])),
        ("/contributions/events", json!([])),
        ("/contributions/events/0/event_id", json!("foreign")),
        ("/events", json!([])),
        ("/events/1/id", json!("a1")),
        ("/events/1/event_time_micros", json!(2_234_568)),
        ("/evaluated_at", json!(4)),
    ] {
        let mut changed = original.clone();
        *changed
            .pointer_mut(pointer)
            .ok_or(Error::Contract(detectr::Violation::Evidence))? = value;
        let bytes = encode(&changed)?;
        assert!(
            SqlCorrelationAssessmentInput::restore(&bytes, &digest(&bytes)).is_err(),
            "{pointer}"
        );
    }
    assert!(SqlCorrelationAssessmentInput::restore(INPUT, &"0".repeat(64)).is_err());
    assert!(
        SqlCorrelationAssessmentInput::restore(&vec![b' '; enrichr::MAX_BYTES + 1], &digest(INPUT))
            .is_err()
    );
    Ok(())
}
