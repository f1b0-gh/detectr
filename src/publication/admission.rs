//! Typed metadata is constructed at the existing admission stage, after exact-byte pins.
//! Unknown producer fields remain extensible; no reserialization defines identity.
use super::{Result, StorageError, number, pin, text};
use crate::contracts::ArtifactDigest;
use serde_json::Value;
pub(super) struct AdmittedReceipt<'a> {
    pub schema: ArtifactDigest,
    pub object: ArtifactDigest,
    pub mapping: &'a str,
    pub implementation: ArtifactDigest,
    pub records: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub unsupported: u64,
}
impl<'a> AdmittedReceipt<'a> {
    pub fn admit(receipt: &'a Value) -> Result<Self> {
        let schema = text(receipt, "schema_sha256")?;
        let object = text(receipt, "id")?;
        let mapping = text(receipt, "mapping")?;
        let implementation = text(receipt, "implementation_sha256")?;
        if !pin(schema) || !pin(object) || !pin(implementation) {
            return Err(StorageError::Contract);
        }
        let records = number(receipt, "records")?;
        let accepted = number(receipt, "accepted")?;
        let rejected = number(receipt, "rejected")?;
        let unsupported = number(receipt, "unsupported")?;
        if records > 256 {
            return Err(StorageError::Limit);
        }
        if accepted
            .checked_add(rejected)
            .and_then(|n| n.checked_add(unsupported))
            != Some(records)
        {
            return Err(StorageError::Contract);
        }
        let digest = |s: &str| ArtifactDigest::parse(s).map_err(|_| StorageError::Contract);
        Ok(Self {
            schema: digest(schema)?,
            object: digest(object)?,
            mapping,
            implementation: digest(implementation)?,
            records,
            accepted,
            rejected,
            unsupported,
        })
    }
}

/// Retained layout structure, admitted last so malformed row failures keep precedence.
pub(super) struct AdmittedLayout {
    pub schema_id: String,
    pub fields: std::collections::BTreeMap<String, String>,
}
impl AdmittedLayout {
    pub fn admit(receipt: &Value, layout: &Value) -> Result<Self> {
        Ok(Self {
            schema_id: text(receipt, "schema_id")?.into(),
            fields: serde_json::from_value(layout["fields"].clone())?,
        })
    }
}
