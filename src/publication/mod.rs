//! Finite publication admission and local reference loading. No catalog or retry ownership.
use crate::contracts::codec::{decode, digest, encode, verify};
use crate::limits::ARTIFACT_BYTES as MAX_BYTES;
use enrichr::valid_text;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
mod admission;
use crate::contracts::{NormalizedRecordId, OccurrenceId};
use admission::{AdmittedLayout, AdmittedReceipt};
mod partition;
pub use partition::{PartitionKey, PartitionPlan, TimePartition};
mod table;
pub use table::{AdmittedBatch, PublicationPlan, TableContract};
mod input;
pub use input::read_batch;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("publication output failed")]
    Io(#[from] std::io::Error),
    #[error("invalid IP address")]
    Ip(#[from] std::net::AddrParseError),
    #[error("artifact integrity or encoding failed")]
    Artifact(#[from] enrichr::Error),
    #[error("invalid JSON")]
    Json(#[from] serde_json::Error),
    #[error("invalid UTF-8")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("invalid timestamp")]
    Timestamp(#[from] time::error::Parse),
    #[error("invalid storage contract or inconsistent publication")]
    Contract,
    #[error("storage admission exceeds bounded profile")]
    Limit,
}
type Result<T> = std::result::Result<T, StorageError>;

/// Host-authenticated capture identity. `capture_id` must distinguish repeated
/// captures with identical bytes and remain stable across normalization retries.
/// This profile assumes Normalizr input ordinals correspond to capture ordinals.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub tenant: String,
    pub producer: String,
    pub capture_id: String,
    pub input_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct StoredEvent {
    pub tenant: String,
    pub source_occurrence_id: String,
    pub normalized_record_id: String,
    pub publication_id: String,
    pub ordinal: u64,
    pub profile: String,
    pub mapping: String,
    pub schema_sha256: String,
    pub implementation_sha256: String,
    pub timestamp_ns: i64,
    pub payload: Map<String, Value>,
}

#[derive(Debug)]
pub struct Publication {
    layout_sha256: String,
    schema_id: String,
    schema_sha256: String,
    layout_fields: BTreeMap<String, String>,
    capture: Capture,
    receipt_sha256: String,
    records: u64,
    rejected: u64,
    unsupported: u64,
    rows: Vec<StoredEvent>,
}
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| valid_text(s))
        .ok_or(StorageError::Contract)
}
fn number(v: &Value, key: &str) -> Result<u64> {
    v[key].as_u64().ok_or(StorageError::Contract)
}
use crate::contracts::is_sha256 as pin;
// RFC3339 parsing may normalize leap seconds or discard fractional digits.
// Refuse both before converting to the signed nanosecond storage domain.
fn parse_timestamp_ns(value: &str) -> Result<i64> {
    if value.get(17..19) == Some("60")
        || value
            .split_once('.')
            .is_some_and(|(_, tail)| tail.bytes().take_while(u8::is_ascii_digit).count() > 9)
    {
        return Err(StorageError::Contract);
    }
    i64::try_from(OffsetDateTime::parse(value, &Rfc3339)?.unix_timestamp_nanos())
        .map_err(|_| StorageError::Contract)
}
fn capture_id(capture: &Capture, ordinal: u64) -> Result<OccurrenceId> {
    OccurrenceId::parse(&digest(&encode(&(
        "detectr.capture-occurrence/1",
        capture,
        ordinal,
    ))?))
    .map_err(|_| StorageError::Contract)
}
fn lines(bytes: &[u8]) -> Result<Vec<Value>> {
    if bytes.len() > MAX_BYTES {
        return Err(StorageError::Limit);
    }
    let mut rows = Vec::new();
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        if rows.len() == 256 {
            return Err(StorageError::Limit);
        }
        rows.push(decode(line)?);
    }
    Ok(rows)
}
impl Publication {
    /// Verify the exact pinned JSONL publication before attaching capture identities.
    /// This verifies artifacts, not producer authenticity or source completeness.
    /// Parquet and upstream ordinal remapping require separate host adapters.
    pub fn admit(
        capture: Capture,
        accepted_receipt: &str,
        receipt: &[u8],
        layout: &[u8],
        events: &[u8],
        outcomes: &[u8],
    ) -> Result<Self> {
        if [receipt, layout, events, outcomes]
            .iter()
            .any(|b| b.len() > MAX_BYTES)
        {
            return Err(StorageError::Limit);
        }
        if ![&capture.tenant, &capture.producer, &capture.capture_id]
            .iter()
            .all(|s| valid_text(s))
            || !pin(&capture.input_sha256)
            || !pin(accepted_receipt)
        {
            return Err(StorageError::Contract);
        }
        verify(receipt, accepted_receipt)?;
        let receipt: Value = decode(receipt)?;
        for (key, bytes) in [
            ("layout_sha256", layout),
            ("output_sha256", events),
            ("outcomes_sha256", outcomes),
        ] {
            verify(bytes, text(&receipt, key)?)?;
        }
        let layout: Value = decode(layout)?;
        if receipt["contract"] != "normalizr.event/3"
            || receipt["output_format"] != "jsonl"
            || layout["format"] != "normalizr-artifact-layout/1"
            || layout["encoding"] != "jsonl"
            || text(&receipt, "schema_id")? != text(&layout, "schema_id")?
            || receipt["schema_sha256"] != layout["schema_sha256"]
            || receipt["input_sha256"] != capture.input_sha256
        {
            return Err(StorageError::Contract);
        }
        let admitted = AdmittedReceipt::admit(&receipt)?;
        let schema = admitted.schema.as_str();
        let object = admitted.object.as_str();
        let mapping = admitted.mapping;
        let implementation = admitted.implementation.as_str();
        let (records, accepted, rejected, unsupported) = (
            admitted.records,
            admitted.accepted,
            admitted.rejected,
            admitted.unsupported,
        );
        let events = lines(events)?;
        let outcomes = lines(outcomes)?;
        if events.len() as u64 != accepted || outcomes.len() as u64 != records {
            return Err(StorageError::Contract);
        }
        let mut payloads = events.into_iter();
        let mut rows = Vec::new();
        let mut refused = [0u64; 2];
        for (ordinal, outcome) in outcomes.iter().enumerate() {
            let ordinal = ordinal as u64;
            if number(outcome, "ordinal")? != ordinal
                || text(outcome, "occurrence")? != format!("{object}:{ordinal}")
            {
                return Err(StorageError::Contract);
            }
            match text(outcome, "status")? {
                "rejected" => {
                    refused[0] += 1;
                    continue;
                }
                "unsupported" => {
                    refused[1] += 1;
                    continue;
                }
                "accepted" => {}
                _ => return Err(StorageError::Contract),
            }
            let payload = payloads.next().ok_or(StorageError::Contract)?;
            if outcome["fields"] != payload {
                return Err(StorageError::Contract);
            }
            let profile = text(outcome, "profile")?;
            let timestamp_ns = parse_timestamp_ns(text(&payload, "@timestamp")?)?;
            let source_occurrence_id = capture_id(&capture, ordinal)?;
            let normalized_record_id = NormalizedRecordId::parse(&digest(&encode(&(
                "detectr.normalized-record/1",
                &source_occurrence_id,
                mapping,
                implementation,
                schema,
                profile,
                &payload,
            ))?))
            .map_err(|_| StorageError::Contract)?;
            rows.push(StoredEvent {
                tenant: capture.tenant.clone(),
                source_occurrence_id: source_occurrence_id.into(),
                normalized_record_id: normalized_record_id.into(),
                publication_id: object.into(),
                ordinal,
                profile: profile.into(),
                mapping: mapping.into(),
                schema_sha256: schema.into(),
                implementation_sha256: implementation.into(),
                timestamp_ns,
                payload: payload.as_object().ok_or(StorageError::Contract)?.clone(),
            });
        }
        if refused != [rejected, unsupported] {
            return Err(StorageError::Contract);
        }
        let layout_sha256 = text(&receipt, "layout_sha256")?.into();
        let layout = AdmittedLayout::admit(&receipt, &layout)?;
        Ok(Self {
            layout_sha256,
            schema_id: layout.schema_id,
            schema_sha256: schema.into(),
            layout_fields: layout.fields,
            capture,
            receipt_sha256: accepted_receipt.into(),
            records,
            rejected,
            unsupported,
            rows,
        })
    }
    pub fn rows(&self) -> &[StoredEvent] {
        &self.rows
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawEncoding {
    Json,
    Text,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawReason {
    Unsupported,
    NormalizationFailed,
    NotRequested,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawRow {
    ordinal: u64,
    received_at_ns: i64,
    encoding: RawEncoding,
    body: String,
    reason: RawReason,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInput {
    format: String,
    capture: Capture,
    rows: Vec<RawRow>,
}
#[derive(Debug, Serialize)]
struct RetainedRawRow {
    source_occurrence_id: String,
    #[serde(flatten)]
    row: RawRow,
}
/// Original UTF-8 raw bodies. A JSON body is validated but never reserialized.
/// Non-UTF-8 objects need the host's object-reference adapter, outside this profile.
pub struct RawPublication {
    capture: Capture,
    input_sha256: String,
    rows: Vec<RetainedRawRow>,
}
impl RawPublication {
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(StorageError::Limit);
        }
        if !pin(accepted_sha256) {
            return Err(StorageError::Contract);
        }
        verify(bytes, accepted_sha256)?;
        let input: RawInput = decode(bytes)?;
        if input.format != "pipeline.raw-input/1"
            || !pin(accepted_sha256)
            || !pin(&input.capture.input_sha256)
            || ![
                &input.capture.tenant,
                &input.capture.producer,
                &input.capture.capture_id,
            ]
            .iter()
            .all(|s| valid_text(s))
        {
            return Err(StorageError::Contract);
        }
        if input.rows.len() > 256 {
            return Err(StorageError::Limit);
        }
        let mut rows = Vec::new();
        let mut previous = None;
        for row in input.rows {
            if previous.is_some_and(|ordinal| ordinal >= row.ordinal) {
                return Err(StorageError::Contract);
            }
            previous = Some(row.ordinal);
            if matches!(row.encoding, RawEncoding::Json) {
                let _: Value = decode(row.body.as_bytes())?;
            }
            rows.push(RetainedRawRow {
                source_occurrence_id: capture_id(&input.capture, row.ordinal)?.into(),
                row,
            });
        }
        Ok(Self {
            capture: input.capture,
            input_sha256: accepted_sha256.into(),
            rows,
        })
    }
}
