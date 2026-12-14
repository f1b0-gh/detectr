use super::{AdviceError, Violation, admitted, contract::bounded_batch_values, require};
use crate::{Batch, Receipt};
use std::borrow::Cow;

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

    pub(super) fn validate<'a>(&self, batch: &'a Batch) -> Result<Cow<'a, Batch>, AdviceError> {
        bounded_batch_values(batch)?;
        require(
            self.receipt.matches.len() <= super::MAX_QUERY_ROWS,
            Violation::Limit,
        )?;
        let native = batch.native_seconds()?;
        require(self.receipt.matches_batch_scope(batch)?, Violation::Receipt)?;
        Ok(native)
    }
}
