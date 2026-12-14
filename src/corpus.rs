//! Detection corpus identity, independent of physical publication.
use crate::{Error, Violation};
use enrichr::valid_text;
use serde::{Deserialize, Serialize};
/// Exact host-admitted normalization scope. Applied before SQL deduplication.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusSelection {
    pub profile: String,
    pub mapping: String,
    pub schema_sha256: String,
    pub implementation_sha256: String,
}
impl CorpusSelection {
    /// Exact role-level dependency pin, independent of a composite evaluation.
    pub fn pin(&self) -> Result<String, Error> {
        self.validate()?;
        Ok(crate::contracts::codec::digest(
            &crate::contracts::codec::encode(&("detectr.corpus-selection/1", self))?,
        ))
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        use crate::contracts::is_sha256 as pin;
        if !valid_text(&self.profile)
            || !valid_text(&self.mapping)
            || !pin(&self.schema_sha256)
            || !pin(&self.implementation_sha256)
        {
            return Err(Error::Contract(Violation::Source));
        }
        Ok(())
    }
}
