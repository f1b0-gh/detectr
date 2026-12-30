//! Read a single host-authorized immutable shard through rsigma-ursus-native.
//! The scanner owns Parquet decoding. Detectr admits the batch and runs Sigma.
use crate::contracts::codec::{decode, encode, verify};
use crate::{
    Batch, Error, Event, LogSource, Mode, Package, Receipt, TaskLimits, Violation, evaluate, limits,
};
use enrichr::valid_text;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum UrsusError {
    #[error("local snapshot path is unavailable")]
    Path(#[source] std::io::Error),
    #[error("scanner communication failed: {0}")]
    Process(#[from] crate::process::ProcessError),
    #[error("scanner failed with {0}")]
    Exit(ExitStatus),
}

/// Physical input budget, independent of the selected JSON response.
pub const MAX_PARQUET_BYTES: u64 = 256 * 1024 * 1024;

fn verify_parquet(path: &Path, expected: &str) -> Result<(), Error> {
    let file = File::open(path).map_err(UrsusError::Path)?;
    let metadata = file.metadata().map_err(UrsusError::Path)?;
    if !metadata.is_file() {
        return Err(Error::Contract(Violation::Source));
    }
    if metadata.len() > MAX_PARQUET_BYTES {
        return Err(Error::Contract(Violation::Limit));
    }
    let mut hash = Sha256::new();
    let mut input = file.take(MAX_PARQUET_BYTES + 1);
    let mut chunk = [0; 32 * 1024];
    loop {
        let n = input.read(&mut chunk).map_err(UrsusError::Path)?;
        if n == 0 {
            break;
        }
        hash.update(&chunk[..n]);
    }
    if input.limit() == 0 {
        return Err(Error::Contract(Violation::Limit));
    }
    if hex::encode(hash.finalize()) != expected {
        return Err(enrichr::Error::Integrity.into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    format: String,
    tenant: String,
    logsource: LogSource,
    package_sha256: String,
    parquet_sha256: String,
    start_at: Option<u64>,
    evaluated_at: u64,
    #[serde(default)]
    limits: TaskLimits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    events: Vec<Row>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    occurrence_id: String,
    ts_ns: u64,
    payload: Map<String, Value>,
}

#[derive(Debug, Serialize)]
pub struct UrsusResult {
    pub format: &'static str,
    pub source_sha256: String,
    pub parquet_sha256: String,
    pub batch: Batch,
    pub receipt: Receipt,
}

/// Match the JSON payload column of one immutable, single-tenant Parquet file.
/// The host authenticates the source descriptor, file custody and executable.
/// Both the evaluation cutoff and the physical clock are Unix nanoseconds.
pub fn match_snapshot(
    package: &Package,
    source_bytes: &[u8],
    accepted_sha256: &str,
    parquet: &Path,
    executable: &Path,
) -> Result<UrsusResult, Error> {
    if package.mode() != Mode::Streaming || package.stream.is_some() {
        return Err(Error::Contract(Violation::Mode));
    }
    if source_bytes.len() > limits::ARTIFACT_BYTES {
        return Err(Error::Contract(Violation::Limit));
    }
    verify(source_bytes, accepted_sha256)?;
    let source: Source = decode(source_bytes)?;
    if source.format != "detectr.ursus-source/1"
        || source
            .start_at
            .is_some_and(|start| start > source.evaluated_at)
        || source.package_sha256 != package.pin()
        || !crate::contracts::is_sha256(&source.parquet_sha256)
        || !valid_text(&source.tenant)
        || !valid_text(&source.logsource.product)
        || !valid_text(&source.logsource.category)
        || source
            .logsource
            .service
            .as_ref()
            .is_some_and(|s| !valid_text(s))
    {
        return Err(Error::Contract(Violation::Source));
    }
    crate::contracts::UnixNanos::try_from(source.evaluated_at)?;
    let file = parquet.canonicalize().map_err(UrsusError::Path)?;
    // Polars treats glob syntax as a file selection. Only the pinned file may be scanned.
    let path = file
        .to_str()
        .filter(|s| !s.contains(['*', '?', '[', '{']))
        .ok_or(Error::Contract(Violation::Source))?;
    if !file.is_file() || !executable.is_absolute() {
        return Err(Error::Contract(Violation::Source));
    }
    verify_parquet(&file, &source.parquet_sha256)?;
    let mut request = json!({
        "files": [path], "source": {"kind":"json", "column":"payload"},
        "clock":"ts_ns", "as_of":source.evaluated_at, "coalesce":false,
        "max_events":source.limits.max_events(), "max_bytes":limits::ARTIFACT_BYTES - 1
    });
    // Omit the new field for existing descriptors and cutoff-only runners.
    if let Some(start) = source.start_at {
        request["start_at"] = json!(start);
    }
    let (status, output, _) = crate::process::run(
        Command::new(executable).arg("--scan-snapshot"),
        &encode(&request)?,
        limits::ARTIFACT_BYTES,
        Duration::from_secs(30),
    )
    .map_err(UrsusError::Process)?;
    if !status.success() {
        return Err(UrsusError::Exit(status).into());
    }
    verify_parquet(&file, &source.parquet_sha256)?;
    let scan: Scan = decode(&output)?;
    if scan.events.len() > source.limits.max_events() {
        return Err(Error::Contract(Violation::Limit));
    }
    if source
        .start_at
        .is_some_and(|start| scan.events.iter().any(|row| row.ts_ns < start))
        || !scan
            .events
            .is_sorted_by(|a, b| (a.ts_ns, &a.occurrence_id) < (b.ts_ns, &b.occurrence_id))
    {
        return Err(Error::Contract(Violation::Event));
    }
    let batch = Batch {
        format: crate::matching::BATCH_NANOS.into(),
        tenant: source.tenant,
        evaluated_at: source.evaluated_at,
        limits: source.limits,
        events: scan
            .events
            .into_iter()
            .map(|row| Event {
                id: row.occurrence_id,
                at: row.ts_ns,
                fields: row.payload,
                logsource: source.logsource.clone(),
            })
            .collect(),
    };
    let receipt = evaluate(package, &batch)?;
    let result = UrsusResult {
        format: "detectr.ursus-result/1",
        source_sha256: accepted_sha256.into(),
        parquet_sha256: source.parquet_sha256,
        batch,
        receipt,
    };
    decode::<serde::de::IgnoredAny>(&encode(&result)?)?;
    Ok(result)
}
