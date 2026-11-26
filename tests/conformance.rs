#[path = "support/conformance.rs"]
mod conformance;
#[test]
fn finite_streaming_matches_the_shared_business_expectations()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        conformance::fixture_pins()["corpus_sha256"],
        enrichr::digest(include_bytes!("fixtures/conformance/cases.json"))
    );
    let report = conformance::verify_streaming()?;
    assert_eq!(report.as_array().ok_or("missing report")?.len(), 8);
    assert_eq!(
        conformance::verify_coverage()?
            .as_array()
            .ok_or("coverage report")?
            .len(),
        4
    );
    for row in report.as_array().ok_or("report")? {
        if row["receipt"].is_object() {
            assert_eq!(row["restart_identical"], true);
        }
    }
    Ok(())
}
