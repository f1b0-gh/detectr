use detectr_finding_contract::{candidate_id, native_event, publication_id};
use serde_json::json;

#[test]
fn candidate_hashes_cover_json_escapes_utf8_and_integer_range() -> serde_json::Result<()> {
    let package = "a".repeat(64);
    let id = candidate_id("tenant雪", &package, "rule\"\\\n", "evt-1", -1_i64, 133)?;
    assert_eq!(
        id,
        "1b2f41be3f293a9db774349896ca78d7e04cd3cd8415c23c6e5adef39a98a5c6"
    );
    let id = candidate_id("tenant雪", &package, "rule\"\\\n", "evt-1", u64::MAX, 151)?;
    assert_eq!(
        id,
        "f87978456c23082a8e6ef6d705bbc3bf84bd2bd75fecc9ddcae0c5e6a5eefffd"
    );
    assert!(matches!(
        candidate_id("tenant雪", &package, "rule\"\\\n", "evt-1", u64::MAX, 150),
        Err(error) if error.is_io()
    ));
    Ok(())
}

#[test]
fn publication_hashes_bind_kind_pin_and_candidate() -> serde_json::Result<()> {
    let candidate = "1b2f41be3f293a9db774349896ca78d7e04cd3cd8415c23c6e5adef39a98a5c6";
    let pin = "b".repeat(64);
    assert_eq!(
        publication_id("finding", &pin, candidate, 177)?,
        "7927d1abf0656adfe4c056670c1e4253d44bb30fc028de9bca0d6957f96d9207"
    );
    assert_eq!(
        publication_id("advice", &pin, candidate, 176)?,
        "b818be1638aa9ea944f9f12f8599ad76fc3335a786d23e6cc3860483d626bf99"
    );
    assert!(matches!(
        publication_id("finding", &pin, candidate, 176),
        Err(error) if error.is_io()
    ));
    Ok(())
}

#[test]
fn native_event_retains_the_original_timestamp_and_identifiers() {
    let timestamp = "1969-12-31T23:59:59.999999999Z";
    assert_eq!(
        native_event(timestamp, "publication", "r雪"),
        json!({
            "@timestamp": timestamp,
            "ecspect": {"class": "detection", "activity": "alert"},
            "event": {
                "id": "publication",
                "kind": "alert",
                "dataset": "detectr.matches",
                "category": ["intrusion_detection"],
                "action": "alert"
            },
            "rule": {"id": "r雪"}
        })
    );
}
