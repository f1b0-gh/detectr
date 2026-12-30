use crate::contracts::codec::{decode, digest, encode};
use crate::{Error, Package, Violation};
use enrichr::{Role, Snapshot, valid_text};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Profile {
    EscalateOnly,
    ApprovedDiagnosticV1,
    ApprovedDiagnosticProcessV1,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    status: ReviewStatus,
    reviewer: String,
    reference: String,
    reviewed_at: u64,
    valid_until: u64,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ReviewStatus {
    Draft,
    Reviewed,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    id: String,
    revision: String,
    package_sha256: String,
    rule_id: String,
    profile: Profile,
    review: Review,
}

/// A host-admitted policy. The host authenticates its review and exact deployment;
/// a digest or authored `reviewed` label alone grants no decision authority.
pub struct DecisionPolicy {
    document: Document,
    pin: String,
}
impl DecisionPolicy {
    pub fn admit(package: &Package, bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let document: Document = decode(bytes)?;
        if !package
            .collection
            .rules
            .iter()
            .any(|r| r.id.as_deref() == Some(&document.rule_id))
            && !package
                .collection
                .correlations
                .iter()
                .any(|r| r.id.as_deref() == Some(&document.rule_id))
        {
            return Err(Error::Contract(Violation::Package));
        }
        Self::admit_for_guard(package.pin(), &package.checks, bytes, accepted_sha256)
    }
    // Qualification entry: rule membership/matching remain native obligations.
    pub(crate) fn admit_for_guard(
        package_pin: &str,
        checks: &[crate::Check],
        bytes: &[u8],
        accepted_sha256: &str,
    ) -> Result<Self, Error> {
        let document: Document = decode(bytes)?;
        let pin = digest(bytes);
        let review = &document.review;
        if pin != accepted_sha256
            || document.format != "detectr.decision-policy/1"
            || document.package_sha256 != package_pin
            || [
                &document.id,
                &document.revision,
                &document.rule_id,
                &review.reviewer,
                &review.reference,
            ]
            .into_iter()
            .any(|s| !valid_text(s))
            || review.reviewed_at >= review.valid_until
        {
            return Err(Error::Contract(Violation::Package));
        }
        let checks: Vec<_> = checks
            .iter()
            .filter(|c| c.rule_id == document.rule_id)
            .collect();
        match document.profile {
            Profile::EscalateOnly if !checks.is_empty() => {
                return Err(Error::Contract(Violation::Checks));
            }
            Profile::ApprovedDiagnosticV1 | Profile::ApprovedDiagnosticProcessV1 => {
                let roles: BTreeSet<_> = checks.iter().map(|c| c.role).collect();
                let derived = checks.iter().filter(|c| c.subject_from.is_some()).count();
                let expected_derived =
                    usize::from(document.profile == Profile::ApprovedDiagnosticProcessV1);
                if derived != expected_derived
                    || checks.len() != 4
                    || roles
                        != BTreeSet::from([
                            Role::ProcessProvenance,
                            Role::AssetCriticality,
                            Role::HashReputation,
                            Role::ActivityAuthorization,
                        ])
                {
                    return Err(Error::Contract(Violation::Checks));
                }
            }
            _ => {}
        }
        Ok(Self { document, pin })
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
    pub(super) fn bind_pin(&self, package_pin: &str, rule: &str) -> Result<(), Error> {
        if self.document.package_sha256 != package_pin || self.document.rule_id != rule {
            return Err(Error::Contract(Violation::Package));
        }
        Ok(())
    }
    pub(super) fn review_allows_profile(&self, at: u64) -> bool {
        let r = &self.document.review;
        // Expiry revokes an exception. An established escalation route stays open.
        r.status == ReviewStatus::Reviewed
            && r.reviewed_at <= at
            && (self.profile() == Profile::EscalateOnly || at < r.valid_until)
    }
    pub(super) fn profile(&self) -> Profile {
        self.document.profile
    }
}

/// Full retained evidence from an independently accepted source artifact. No
/// caller-selected record subset or fresh/complete boolean is accepted here.
pub struct RetainedDecisionEvidence {
    pub(super) snapshot: Snapshot,
    pub(super) accepted_pin: String,
    pub(super) canonical_pin: String,
    pub(super) encoded_len: usize,
}
impl RetainedDecisionEvidence {
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let snapshot: Snapshot = decode(bytes)?;
        let pin = digest(bytes);
        if pin != accepted_sha256 {
            return Err(Error::Contract(Violation::Source));
        }
        snapshot.validate()?;
        let canonical_pin = digest(&encode(&snapshot)?);
        Ok(Self {
            snapshot,
            accepted_pin: pin,
            canonical_pin,
            encoded_len: bytes.len(),
        })
    }
}
