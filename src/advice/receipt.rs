use super::{AdviceError, Violation, admitted, contract::bounded_batch_values, require};
use crate::contracts::codec::{digest, encode};
use crate::{Batch, Mode, Receipt, contracts::is_sha256};
use enrichr::valid_text;
use std::collections::BTreeSet;

/// An independently accepted native matching receipt. Admission checks its
/// consistency with the retained batch, not whether the rule should have matched.
#[derive(Debug)]
pub struct RetainedMatches {
    pub(super) receipt: Receipt,
    pub(super) pin: String,
}

impl RetainedMatches {
    pub fn admit(bytes: &[u8], accepted_sha256: &str, batch: &Batch) -> Result<Self, AdviceError> {
        let value = Self {
            receipt: admitted(bytes, accepted_sha256)?,
            pin: accepted_sha256.to_owned(),
        };
        value.validate(batch)?;
        Ok(value)
    }

    pub(super) fn validate(&self, batch: &Batch) -> Result<(), AdviceError> {
        bounded_batch_values(batch)?;
        batch.validate()?;
        let receipt = &self.receipt;
        require(
            receipt.format == "detectr.matches/1"
                && receipt.mode == Mode::Streaming
                && is_sha256(&receipt.package_sha256)
                && receipt.batch_sha256 == digest(&encode(batch)?)
                && receipt.processed == batch.events.len(),
            Violation::Receipt,
        )?;
        require(
            receipt.limits == batch.limits && receipt.matches.len() <= batch.limits.max_matches(),
            Violation::Receipt,
        )?;
        require(
            receipt.matches.len() <= super::MAX_QUERY_ROWS,
            Violation::Limit,
        )?;
        let events: BTreeSet<_> = batch.events.iter().map(|event| &event.id).collect();
        let mut occurrences = BTreeSet::new();
        for observation in &receipt.matches {
            require(
                observation.package_sha256 == receipt.package_sha256
                    && observation.batch_sha256 == receipt.batch_sha256
                    && valid_text(&observation.rule_id)
                    && events.contains(&observation.event_id)
                    && occurrences.insert((&observation.rule_id, &observation.event_id)),
                Violation::Receipt,
            )?;
        }
        Ok(())
    }
}
