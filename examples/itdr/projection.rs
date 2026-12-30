//! Project one ordered, receipt-bound cloud export into a finite Sigma batch.
use detectr::{
    Batch, Error, Event, LogSource, Violation,
    contracts::{
        codec::{decode, digest, encode, verify},
        is_sha256,
    },
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    kind: String,
    fields: BTreeMap<String, String>,
}

fn invalid() -> Error {
    Error::Contract(Violation::Event)
}
fn check(ok: bool) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(invalid()) }
}

fn timestamp(value: &str) -> Result<u64, Error> {
    check(value.len() == 20 && value.ends_with('Z'))?;
    let time = OffsetDateTime::parse(value, &Rfc3339)?;
    time.unix_timestamp().try_into().map_err(|_| invalid())
}

const REQUIRED: [&str; 11] = [
    "provider",
    "source",
    "actor",
    "resource",
    "event_id",
    "method",
    "action",
    "outcome",
    "observed_at",
    "time_source",
    "source_sha256",
];
impl Envelope {
    fn validate(&self) -> Result<(), Error> {
        let f = &self.fields;
        check(
            self.kind == "itdr.cloud/1"
                && REQUIRED.iter().all(|k| f.contains_key(*k))
                && f.contains_key("withdrawal")
                && f.iter().all(|(k, v)| {
                    (REQUIRED.contains(&k.as_str())
                        || matches!(
                            k.as_str(),
                            "withdrawal" | "request_id" | "marker_sha256" | "host_receipt_sha256"
                        ))
                        && !v.trim().is_empty()
                        && v.len() <= 1024
                        && !v.contains(char::is_control)
                })
                && is_sha256(&f["source_sha256"]),
        )?;
        let marker = f.get("marker_sha256");
        let action = f["action"].as_str();
        let outcome = f["outcome"].as_str();
        let boundary = f["withdrawal"].as_str();
        let clock = f["time_source"].as_str();
        if let Some(pin) = f.get("host_receipt_sha256") {
            check(boundary == "after" && is_sha256(pin))?;
        }
        let valid = match (action, outcome, boundary, clock) {
            ("credential.inventory", "present" | "absent", "before", "acquisition") => {
                marker.is_none()
            }
            ("object.write", "success", "after", "event") => marker.is_some_and(|s| is_sha256(s)),
            ("object.write", "success" | "denied", "none", "event")
            | (
                "identity.create" | "permission.change" | "credential.create",
                "success",
                "none",
                "event",
            ) => marker.is_none(),
            _ => false,
        };
        check(valid)
    }
}

/// A marker takes effect after its own occurrence. No state survives the receipt.
pub fn project(
    input: &[u8],
    pin: &str,
    tenant: &str,
    endpoint: &str,
    receipt: &str,
) -> Result<Batch, Error> {
    check(
        !input.is_empty()
            && input.len() <= detectr::limits::ARTIFACT_BYTES
            && !input.contains(&b'\r')
            && is_sha256(receipt)
            && !endpoint.trim().is_empty()
            && endpoint.len() <= 4096,
    )?;
    verify(input, pin)?;
    let mut ids = BTreeSet::new();
    let mut withdrawn = BTreeSet::new();
    let mut events = Vec::new();
    let mut evaluated_at = 0;
    for (index, line) in input
        .strip_suffix(b"\n")
        .unwrap_or(input)
        .split(|b| *b == b'\n')
        .enumerate()
    {
        check(index < 64)?;
        let row: Envelope = decode(line)?;
        row.validate()?;
        let f = row.fields;
        check(ids.insert(f["event_id"].clone()))?;
        let at = timestamp(&f["observed_at"])?;
        evaluated_at = evaluated_at.max(at);
        let scope = (
            f["provider"].clone(),
            f["source"].clone(),
            f["actor"].clone(),
        );
        let active = match f["withdrawal"].as_str() {
            "before" => true,
            "after" => {
                check(withdrawn.insert(scope))?;
                false
            }
            _ => withdrawn.contains(&scope),
        };
        let mut fields: serde_json::Map<_, _> =
            f.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
        fields.insert(
            "itdr.withdrawn".into(),
            Value::from(if active { "yes" } else { "no" }),
        );
        events.push(Event {
            id: digest(&encode(&(
                "alertr.raw-record/1",
                tenant,
                endpoint,
                receipt,
                index + 1,
            ))?),
            at,
            logsource: LogSource {
                product: "itdr".into(),
                category: "cloud".into(),
                service: None,
            },
            fields,
        });
    }
    let batch = Batch {
        format: "detectr.batch/1".into(),
        tenant: tenant.into(),
        evaluated_at,
        events,
        limits: Default::default(),
    };
    batch.validate()?;
    Ok(batch)
}
