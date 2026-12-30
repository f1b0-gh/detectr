//! Typed assembly only. Runner admission stays after the worker's refusal checks.
use crate::{Error, Violation, contracts::ArtifactDigest};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const VERSION: u8 = 9;

#[derive(Deserialize, Serialize)]
struct Manifest {
    version: u8,
    source: Source,
    #[serde(flatten)]
    fields: BTreeMap<String, Value>,
}
#[derive(Deserialize, Serialize)]
struct Source {
    #[serde(flatten)]
    fields: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    row_selection: Option<Selection>,
}
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Selection {
    Single {
        reference: ArtifactDigest,
        equals: BTreeMap<String, String>,
    },
    Multiple {
        reference: ArtifactDigest,
        any_of: Vec<BTreeMap<String, String>>,
    },
}
fn reference(value: String) -> Result<ArtifactDigest, Error> {
    ArtifactDigest::try_from(value).map_err(|_| Error::Contract(Violation::Source))
}
fn assemble(original: &Value, selection: Selection) -> Result<Value, Error> {
    // Preserve unknown retained fields too: encoded-size refusal must not change.
    let mut document: Manifest =
        serde_json::from_value(original.clone()).map_err(enrichr::Error::from)?;
    document.version = VERSION;
    document.source.row_selection = Some(selection);
    Ok(serde_json::to_value(document).map_err(enrichr::Error::from)?)
}
pub(super) fn single(
    original: &Value,
    pin: String,
    equals: BTreeMap<String, String>,
) -> Result<Value, Error> {
    assemble(
        original,
        Selection::Single {
            reference: reference(pin)?,
            equals,
        },
    )
}
pub(super) fn multiple(
    original: &Value,
    pin: String,
    scopes: Vec<BTreeMap<String, String>>,
) -> Result<Value, Error> {
    assemble(
        original,
        Selection::Multiple {
            reference: reference(pin)?,
            any_of: scopes,
        },
    )
}
