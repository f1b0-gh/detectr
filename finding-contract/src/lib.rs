//! Version 1 of Detectr's native finding identities and ECS event.
use serde::Serialize;
use serde_json::{Result, Value, json};
use sha2::{Digest, Sha256};
use std::io::{self, Write};

/// Wire format shared by finding and advice publications.
pub const FORMAT: &str = "detectr.finding-publication/1";

/// Hash the compact UTF-8 JSON identity of a matched occurrence at whole Unix seconds.
/// Encoding fails if the tuple exceeds the caller's byte budget.
pub fn candidate_id(
    tenant: &str,
    package: &str,
    rule: &str,
    event: &str,
    at: impl Into<i128>,
    max_encoded_bytes: usize,
) -> Result<String> {
    digest_tuple(
        &(
            "detectr.advice-candidate/1",
            tenant,
            package,
            rule,
            event,
            at.into(),
        ),
        max_encoded_bytes,
    )
}

/// Bind a finding to its receipt, or an advice publication to its checked result.
/// Encoding fails if the tuple exceeds the caller's byte budget.
pub fn publication_id(
    kind: &str,
    pin: &str,
    candidate_id: &str,
    max_encoded_bytes: usize,
) -> Result<String> {
    digest_tuple(&(FORMAT, kind, pin, candidate_id), max_encoded_bytes)
}

/// Build the nested native event, retaining the exact observed timestamp text.
pub fn native_event(observed_at: &str, publication_id: &str, rule_id: &str) -> Value {
    json!({
        "@timestamp": observed_at,
        "ecspect": {"class": "detection", "activity": "alert"},
        "event": {
            "id": publication_id,
            "kind": "alert",
            "dataset": "detectr.matches",
            "category": ["intrusion_detection"],
            "action": "alert"
        },
        "rule": {"id": rule_id}
    })
}

fn digest_tuple(tuple: &impl Serialize, max_encoded_bytes: usize) -> Result<String> {
    let mut writer = HashWriter {
        hash: Sha256::new(),
        remaining: max_encoded_bytes,
    };
    serde_json::to_writer(&mut writer, tuple)?;
    Ok(hex::encode(writer.hash.finalize()))
}

struct HashWriter {
    hash: Sha256,
    remaining: usize,
}

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("encoded output limit"))?;
        self.hash.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
