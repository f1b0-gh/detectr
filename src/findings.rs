//! Finite ECSpect-next publications from native matching receipts.
use crate::contracts::codec::{decode, digest, encode, verify};
use crate::contracts::{TimeError, UnixNanos, UnixSeconds, is_sha256};
use crate::matching::{BATCH_NANOS, SOURCE_TIMESTAMP_NS};
use crate::{Batch, Error, Event, Mode, Receipt, Violation};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(crate) use detectr_finding_contract::FORMAT;

pub(crate) fn publication_id(
    kind: &str,
    pin: &str,
    candidate_id: &str,
) -> Result<String, enrichr::Error> {
    Ok(detectr_finding_contract::publication_id(
        kind,
        pin,
        candidate_id,
        crate::limits::ARTIFACT_BYTES,
    )?)
}

pub(crate) fn candidate_id(
    tenant: &str,
    package: &str,
    rule: &str,
    event: &str,
    at: u64,
) -> Result<String, enrichr::Error> {
    Ok(detectr_finding_contract::candidate_id(
        tenant,
        package,
        rule,
        event,
        at,
        crate::limits::ARTIFACT_BYTES,
    )?)
}

fn observed_at(event: &Event, batch: &Batch) -> Result<String, Error> {
    let nanos = match (batch.format.as_str(), event.fields.get(SOURCE_TIMESTAMP_NS)) {
        // Batch validation binds any retained source field to this exact instant.
        (BATCH_NANOS, _) => i128::from(event.at),
        (_, Some(value)) => {
            let nanos = UnixNanos::new(value.as_i64().ok_or(Error::Contract(Violation::Event))?);
            if nanos
                .floor_seconds_at(UnixSeconds::new(batch.evaluated_at))?
                .get()
                != event.at
            {
                return Err(Error::Contract(Violation::Event));
            }
            i128::from(nanos.get())
        }
        (_, None) => i128::from(event.at) * 1_000_000_000,
    };
    let timestamp =
        OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| TimeError::Overflow)?;
    Ok(timestamp.format(&Rfc3339)?)
}

/// Publish every observation from a pinned native receipt and its original batch.
pub fn finding_publications(
    bytes: &[u8],
    receipt_sha256: &str,
    batch: &Batch,
) -> Result<Vec<Value>, Error> {
    if bytes.len() > crate::limits::ARTIFACT_BYTES {
        return Err(Error::Contract(Violation::Limit));
    }
    verify(bytes, receipt_sha256)?;
    let receipt: Receipt = decode(bytes)?;
    batch.validate_native_input()?;
    if !receipt.matches_batch_scope(batch)? {
        return Err(Error::Contract(Violation::Source));
    }
    let events: BTreeMap<_, _> = batch
        .events
        .iter()
        .map(|event| (event.id.as_str(), event))
        .collect();
    let mut rows = Vec::with_capacity(receipt.matches.len());
    for observation in &receipt.matches {
        let event = events
            .get(observation.event_id.as_str())
            .ok_or(Error::Contract(Violation::Source))?;
        let candidate = candidate_id(
            &batch.tenant,
            &receipt.package_sha256,
            &observation.rule_id,
            &event.id,
            // Candidate IDs share the existing seconds-based contract.
            if batch.format == BATCH_NANOS {
                event.at / 1_000_000_000
            } else {
                event.at
            },
        )?;
        let id = publication_id("finding", receipt_sha256, &candidate)?;
        let timestamp = observed_at(event, batch)?;
        rows.push(json!({
            "format": FORMAT, "kind": "finding", "tenant": batch.tenant,
            "publication_id": id, "candidate_id": candidate, "receipt_sha256": receipt_sha256,
            "source_event_id": event.id, "observed_at": timestamp,
            "event": detectr_finding_contract::native_event(&timestamp, &id, &observation.rule_id)
        }));
    }
    Ok(rows)
}

impl Receipt {
    /// Check receipt consistency against an already validated, original-unit batch.
    pub(crate) fn matches_batch_scope(&self, batch: &Batch) -> Result<bool, enrichr::Error> {
        if self.format != "detectr.matches/1"
            || self.mode != Mode::Streaming
            || !is_sha256(&self.package_sha256)
            || self.processed != batch.events.len()
            || self.limits != batch.limits
            || self.matches.len() > batch.limits.max_matches()
            || self.batch_sha256 != digest(&encode(batch)?)
        {
            return Ok(false);
        }
        let events: BTreeSet<_> = batch.events.iter().map(|event| &event.id).collect();
        let mut occurrences = BTreeSet::new();
        Ok(self.matches.iter().all(|observation| {
            observation.package_sha256 == self.package_sha256
                && observation.batch_sha256 == self.batch_sha256
                && enrichr::valid_text(&observation.rule_id)
                && events.contains(&observation.event_id)
                && occurrences.insert((&observation.rule_id, &observation.event_id))
        }))
    }
}
