//! Direct alerts from a bounded, versioned local indicator snapshot.
use crate::contracts::codec::{decode, digest};
use crate::{Batch, Error, Mode, Violation};
use enrichr::valid_text;
mod identity;
mod prepared;
pub use prepared::PreparedIocs;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Sha256,
    Ip,
    Domain,
    IpPrefix,
    Endpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IocBinding {
    pub kind: IocKind,
    pub field: String,
    pub max_age: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_field: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    id: String,
    revision: String,
    mode: Mode,
    source: String,
    bindings: Vec<IocBinding>,
}
pub struct IocPackage {
    pin: String,
    pub(crate) source: String,
    pub(crate) bindings: Vec<IocBinding>,
}
impl IocPackage {
    pub fn admit(bytes: &[u8]) -> Result<Self, Error> {
        let doc: Document = decode(bytes)?;
        let extended = doc.format == "detectr.ioc-package/2";
        if !extended && doc.format != "detectr.ioc-package/1" {
            return Err(Error::Contract(Violation::Version));
        }
        if doc.mode != Mode::Streaming {
            return Err(Error::Contract(Violation::Mode));
        }
        if !valid_text(&doc.id)
            || !valid_text(&doc.revision)
            || !valid_text(&doc.source)
            || doc.bindings.is_empty()
            || doc.bindings.len() > 16
        {
            return Err(Error::Contract(Violation::Package));
        }
        let mut keys = BTreeSet::new();
        let mut ages = BTreeMap::new();
        for binding in &doc.bindings {
            let fields_valid = match (&binding.port_field, &binding.protocol_field) {
                (Some(port), Some(protocol)) if binding.kind == IocKind::Endpoint => {
                    valid_text(port)
                        && valid_text(protocol)
                        && port != protocol
                        && port != &binding.field
                        && protocol != &binding.field
                }
                (None, None) => binding.kind != IocKind::Endpoint,
                _ => false,
            };
            if !valid_text(&binding.field)
                || !fields_valid
                || (!extended && matches!(binding.kind, IocKind::IpPrefix | IocKind::Endpoint))
                || binding.max_age == 0
                || !keys.insert((
                    binding.kind,
                    &binding.field,
                    &binding.port_field,
                    &binding.protocol_field,
                ))
                || ages
                    .insert(binding.kind, binding.max_age)
                    .is_some_and(|age| age != binding.max_age)
            {
                return Err(Error::Contract(Violation::Package));
            }
        }
        Ok(Self {
            pin: digest(bytes),
            source: doc.source,
            bindings: doc.bindings,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Indicator {
    pub id: String,
    pub kind: IocKind,
    pub value: String,
    pub observed_at: u64,
    pub applies_from: u64,
    pub applies_until: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}
/// Each item is an indicator selected for alerting by the admitted source binding,
/// not an arbitrary contextual classification (such as a generic VPN label).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IocSnapshot {
    pub format: String,
    pub tenant: String,
    pub source: String,
    pub revision: String,
    pub retrieved_at: u64,
    pub expires_at: u64,
    pub indicators: Vec<Indicator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<IocCoverage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocCoverage {
    Complete,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedStatus {
    Fresh,
    Stale,
    NotYetKnown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndicatorMatch {
    pub indicator_id: String,
    pub kind: IocKind,
    pub value: String,
    pub field: String,
    pub observed_at: u64,
    pub valid_until: u64,
    pub observed_value: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IocAlert {
    pub id: String,
    pub event_id: String,
    pub event_sha256: String,
    pub matches: Vec<IndicatorMatch>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IocReceipt {
    pub format: String,
    pub package_sha256: String,
    pub snapshot_sha256: String,
    pub batch_sha256: String,
    pub source: String,
    pub source_revision: String,
    pub processed: usize,
    pub feed_status: FeedStatus,
    pub expired_indicators: Vec<String>,
    pub missing_field_values: usize,
    pub alerts: Vec<IocAlert>,
    pub coverage: Option<IocCoverage>,
    pub coverage_complete: bool,
    pub revoked_indicators: Vec<String>,
    #[serde(default, skip_serializing_if = "crate::TaskLimits::is_default")]
    pub limits: crate::TaskLimits,
}

/// Evaluate finite incoming logs against a local index and directly emit match
/// alerts. No enrichment, remote lookup, automatic dismissal or delivery occurs.
pub fn match_iocs(
    package: &IocPackage,
    snapshot: &IocSnapshot,
    batch: &Batch,
) -> Result<IocReceipt, Error> {
    PreparedIocs::new(package, snapshot)?.evaluate(batch)
}
