//! Local host adapter for trusted references to existing artifacts.
use super::{AdmittedBatch, Capture, Publication, RawPublication, Result, StorageError};
use crate::contracts::codec::decode;
use enrichr::valid_text;
use serde::Deserialize;
use std::path::{Path, PathBuf};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Reference {
    Normalized {
        capture: Capture,
        receipt: Artifact,
        layout: String,
        events: String,
        outcomes: String,
    },
    Raw {
        input: Artifact,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    source: Reference,
}
/// Resolve a trusted local batch file. Relative paths are relative to that file.
/// The host supplies accepted digests and authenticates capture provenance. This
/// is not a sandbox, remote resolver, custody store or new event envelope.
pub fn read_batch(path: &Path) -> Result<AdmittedBatch> {
    let input: Input = decode(&crate::contracts::codec::read(path)?)?;
    if input.format != "pipeline.publication-input/1" {
        return Err(StorageError::Contract);
    }
    let resolve = |name: &str| -> Result<PathBuf> {
        if !valid_text(name) {
            return Err(StorageError::Contract);
        }
        Ok(path.parent().unwrap_or_else(|| Path::new(".")).join(name))
    };
    let read =
        |name: &str| -> Result<Vec<u8>> { Ok(crate::contracts::codec::read(&resolve(name)?)?) };
    match input.source {
        Reference::Normalized {
            capture,
            receipt,
            layout,
            events,
            outcomes,
        } => Ok(AdmittedBatch::Normalized(Publication::admit(
            capture,
            &receipt.sha256,
            &read(&receipt.path)?,
            &read(&layout)?,
            &read(&events)?,
            &read(&outcomes)?,
        )?)),
        Reference::Raw { input } => Ok(AdmittedBatch::Raw(RawPublication::admit(
            &read(&input.path)?,
            &input.sha256,
        )?)),
    }
}
