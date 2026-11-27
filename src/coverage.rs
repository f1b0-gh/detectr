//! Coverage is a host-attested property of sources, not a consequence of SQL success.
use crate::contracts::UnixMicros;
use crate::contracts::codec::{digest, encode};
use crate::{Error, Violation};
use enrichr::valid_text;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Half-open interval in signed Unix microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub from: i64,
    pub to: i64,
}
impl Interval {
    pub fn validate(self) -> Result<(), Error> {
        if self.from >= self.to {
            return Err(Error::Contract(Violation::Source));
        }
        Ok(())
    }
    pub fn overlaps(self, other: Self) -> bool {
        self.from < other.to && other.from < self.to
    }
    pub fn expand(self, before: i64, after: i64) -> Result<Self, Error> {
        self.validate()?;
        if before < 0 || after < 0 {
            return Err(Error::Contract(Violation::Source));
        }
        Ok(Self {
            from: self
                .from
                .checked_sub(before)
                .ok_or(Error::Contract(Violation::Limit))?,
            to: self
                .to
                .checked_add(after)
                .ok_or(Error::Contract(Violation::Limit))?,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageRequirement {
    pub tenant: String,
    pub role: String,
    pub source: String,
    pub window: Interval,
    pub max_clock_error_us: i64,
    pub max_observation_age_us: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCoverage {
    pub tenant: String,
    pub source: String,
    pub evidence_sha256: String,
    pub observed_at_us: i64,
    /// Explicit source completeness attestation, authenticated by the host.
    pub complete: Option<Interval>,
    /// Informational progress; never substitutes for completeness attestation.
    pub progress_us: Option<i64>,
    pub clock_error_us: Option<i64>,
    pub gaps: Vec<Interval>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageGap {
    MissingSource,
    StaleObservation,
    UnknownClock,
    ClockError,
    Unattested,
    OutsideInterval,
    KnownGap,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleCoverage {
    pub tenant: String,
    pub role: String,
    pub source: String,
    pub reasons: Vec<CoverageGap>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageReport {
    pub format: String,
    pub input_sha256: String,
    pub evaluated_at_us: i64,
    pub roles: Vec<RoleCoverage>,
}
impl CoverageReport {
    pub fn sufficient(&self) -> bool {
        !self.roles.is_empty() && self.roles.iter().all(|r| r.reasons.is_empty())
    }
}

pub fn assess_coverage(
    requirements: &[CoverageRequirement],
    sources: &[SourceCoverage],
    evaluated_at_us: i64,
) -> Result<CoverageReport, Error> {
    if requirements.is_empty() || requirements.len() > 64 || sources.len() > 64 {
        return Err(Error::Contract(Violation::Limit));
    }
    let input_sha256 = digest(&encode(&(
        "detectr.coverage-input/1",
        requirements,
        sources,
        evaluated_at_us,
    ))?);
    let mut identities = BTreeSet::new();
    for s in sources {
        if !valid_text(&s.tenant)
            || !valid_text(&s.source)
            || !pin(&s.evidence_sha256)
            || UnixMicros::new(s.observed_at_us) > UnixMicros::new(evaluated_at_us)
            || s.clock_error_us.is_some_and(|v| v < 0)
            || s.gaps.len() > 64
            || !identities.insert((&s.tenant, &s.source))
        {
            return Err(Error::Contract(Violation::Source));
        }
        if let Some(c) = s.complete {
            c.validate()?;
            if UnixMicros::new(c.to) > UnixMicros::new(s.observed_at_us)
                || s.progress_us
                    .is_some_and(|p| UnixMicros::new(p) < UnixMicros::new(c.to))
            {
                return Err(Error::Contract(Violation::Source));
            }
        }
        for gap in &s.gaps {
            gap.validate()?;
        }
    }
    identities.clear();
    let mut roles = Vec::new();
    for r in requirements {
        r.window.validate()?;
        if !valid_text(&r.tenant)
            || !valid_text(&r.role)
            || !valid_text(&r.source)
            || r.max_clock_error_us < 0
            || r.max_observation_age_us < 0
            || !identities.insert((&r.role, &r.source))
        {
            return Err(Error::Contract(Violation::Source));
        }
        let mut reasons = Vec::new();
        if let Some(s) = sources
            .iter()
            .find(|s| s.tenant == r.tenant && s.source == r.source)
        {
            if evaluated_at_us
                .checked_sub(s.observed_at_us)
                .ok_or(Error::Contract(Violation::Limit))?
                > r.max_observation_age_us
            {
                reasons.push(CoverageGap::StaleObservation);
            }
            match s.clock_error_us {
                None => reasons.push(CoverageGap::UnknownClock),
                Some(v) if v > r.max_clock_error_us => reasons.push(CoverageGap::ClockError),
                _ => {}
            }
            let required = r.window.expand(
                s.clock_error_us.unwrap_or(r.max_clock_error_us),
                s.clock_error_us.unwrap_or(r.max_clock_error_us),
            )?;
            match s.complete {
                None => reasons.push(CoverageGap::Unattested),
                Some(c) if c.from > required.from || c.to < required.to => {
                    reasons.push(CoverageGap::OutsideInterval)
                }
                _ => {}
            }
            if s.gaps.iter().any(|g| g.overlaps(required)) {
                reasons.push(CoverageGap::KnownGap);
            }
        } else {
            reasons.push(CoverageGap::MissingSource);
        }
        roles.push(RoleCoverage {
            tenant: r.tenant.clone(),
            role: r.role.clone(),
            source: r.source.clone(),
            reasons,
        });
    }
    Ok(CoverageReport {
        format: "detectr.coverage/1".into(),
        input_sha256,
        evaluated_at_us,
        roles,
    })
}
use crate::contracts::is_sha256 as pin;
