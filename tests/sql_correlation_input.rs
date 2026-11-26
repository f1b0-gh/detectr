use detectr::{Error, SqlCorrelationAssessmentInput};
use enrichr::{decode, digest, encode};
use serde_json::{Value, json};
const INPUT: &[u8] = include_bytes!("fixtures/sql-correlation/input.json");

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
