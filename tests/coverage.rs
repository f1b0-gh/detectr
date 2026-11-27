use detectr::Error;
use detectr::coverage::*;

fn requirement() -> CoverageRequirement {
    CoverageRequirement {
        tenant: "acme".into(),
        role: "process".into(),
        source: "wec-1".into(),
        window: Interval { from: 100, to: 200 },
        max_clock_error_us: 5,
        max_observation_age_us: 20,
    }
}
fn observed() -> SourceCoverage {
    SourceCoverage {
        tenant: "acme".into(),
        source: "wec-1".into(),
        evidence_sha256: "a".repeat(64),
        observed_at_us: 210,
        complete: Some(Interval { from: 95, to: 205 }),
        progress_us: Some(205),
        clock_error_us: Some(5),
        gaps: vec![],
    }
}
#[test]
fn complete_requires_attested_interval_and_clock_margin() -> Result<(), Error> {
    let r = assess_coverage(&[requirement()], &[observed()], 220)?;
    assert!(r.sufficient());
    let mut s = observed();
    s.complete = None;
    assert!(!assess_coverage(&[requirement()], &[s], 220)?.sufficient());
    let mut s = observed();
    s.complete = Some(Interval { from: 100, to: 200 });
    assert!(!assess_coverage(&[requirement()], &[s], 220)?.sufficient());
    Ok(())
}
#[test]
fn silence_gaps_staleness_and_unknown_clock_stay_explicit() -> Result<(), Error> {
    assert_eq!(
        assess_coverage(&[requirement()], &[], 220)?.roles[0].reasons,
        vec![CoverageGap::MissingSource]
    );
    for scenario in 0..5 {
        let mut s = observed();
        match scenario {
            0 => s.gaps.push(Interval { from: 199, to: 210 }),
            1 => {
                s.observed_at_us = 199;
                s.complete = Some(Interval { from: 95, to: 190 });
            }
            2 => s.clock_error_us = None,
            3 => s.clock_error_us = Some(6),
            _ => s.tenant = "other".into(),
        }
        assert!(!assess_coverage(&[requirement()], &[s], 220)?.sufficient());
    }
    Ok(())
}
#[test]
fn half_open_boundaries_and_replay_pin() -> Result<(), Error> {
    let mut s = observed();
    s.gaps = vec![Interval { from: 205, to: 210 }];
    let a = assess_coverage(&[requirement()], &[s.clone()], 220)?;
    assert!(a.sufficient());
    s.evidence_sha256 = "b".repeat(64);
    let b = assess_coverage(&[requirement()], &[s], 220)?;
    assert_ne!(a.input_sha256, b.input_sha256);
    Ok(())
}
#[test]
fn invalid_duplicate_overflow_and_future_claims_are_refused() {
    let mut r = requirement();
    r.window.from = i64::MIN;
    assert!(assess_coverage(&[r], &[observed()], 220).is_err());
    assert!(assess_coverage(&[requirement()], &[observed(), observed()], 220).is_err());
    assert!(assess_coverage(&[requirement(), requirement()], &[observed()], 220).is_err());
    assert!(assess_coverage(&[requirement()], &[observed()], 200).is_err());
    assert!(assess_coverage(&[], &[], 220).is_err());
}
