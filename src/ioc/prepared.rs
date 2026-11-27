use super::{
    FeedStatus, Indicator, IndicatorMatch, IocAlert, IocBinding, IocCoverage, IocKind, IocPackage,
    IocReceipt, IocSnapshot,
    identity::{Key, Prefix},
};
use crate::contracts::codec::{decode, digest, encode};
use crate::{Batch, Error, Event, Violation};
use enrichr::valid_text;
use std::collections::{BTreeMap, BTreeSet};

struct Entry<'a> {
    indicator: &'a Indicator,
    valid_until: u64,
}

/// An immutable, validated index borrowing its exact package and feed version.
/// Hosts can reuse it across batches; expiry is checked at every evaluation.
/// Creating a new value does not mutate readers of a previous snapshot.
pub struct PreparedIocs<'a> {
    package: &'a IocPackage,
    snapshot: &'a IocSnapshot,
    snapshot_sha256: String,
    index: BTreeMap<Key, Vec<Entry<'a>>>,
    prefix_widths: BTreeSet<(bool, u8)>,
    revoked: Vec<&'a str>,
}

impl<'a> PreparedIocs<'a> {
    pub fn new(package: &'a IocPackage, snapshot: &'a IocSnapshot) -> Result<Self, Error> {
        let extended = snapshot.format == "detectr.ioc-snapshot/2";
        if !extended && snapshot.format != "detectr.ioc-snapshot/1" {
            return Err(Error::Contract(Violation::Version));
        }
        if snapshot.source != package.source
            || !valid_text(&snapshot.tenant)
            || !valid_text(&snapshot.revision)
            || snapshot.expires_at <= snapshot.retrieved_at
            || extended != snapshot.coverage.is_some()
        {
            return Err(Error::Contract(Violation::Source));
        }
        if snapshot.indicators.len() > 4096 {
            return Err(Error::Contract(Violation::Limit));
        }
        let bytes = encode(snapshot)?;
        decode::<serde_json::Value>(&bytes)?;
        let mut ids = BTreeSet::new();
        let mut index: BTreeMap<Key, Vec<Entry<'a>>> = BTreeMap::new();
        let mut prefix_widths = BTreeSet::new();
        let mut revoked = Vec::new();
        for indicator in &snapshot.indicators {
            if !valid_text(&indicator.id)
                || !ids.insert(&indicator.id)
                || indicator.observed_at > snapshot.retrieved_at
                || indicator.applies_from >= indicator.applies_until
                || indicator.expires_at <= indicator.observed_at
                || indicator.revoked_at.is_some_and(|time| {
                    !extended || time < indicator.observed_at || time > snapshot.retrieved_at
                })
                || (!extended && matches!(indicator.kind, IocKind::IpPrefix | IocKind::Endpoint))
            {
                return Err(Error::Contract(Violation::Source));
            }
            let key = Key::parse(indicator.kind, &indicator.value)?;
            let Some(binding) = package.bindings.iter().find(|b| b.kind == indicator.kind) else {
                continue;
            };
            let age_end = indicator
                .observed_at
                .checked_add(binding.max_age)
                .ok_or(Error::Contract(Violation::Source))?;
            if indicator.revoked_at.is_some() {
                revoked.push(indicator.id.as_str());
                continue;
            }
            if let Key::Prefix(prefix) = &key {
                prefix_widths.insert(prefix.family_width());
            }
            let valid_until = age_end.min(indicator.expires_at).min(snapshot.expires_at);
            index.entry(key).or_default().push(Entry {
                indicator,
                valid_until,
            });
        }
        Ok(Self {
            package,
            snapshot,
            snapshot_sha256: digest(&bytes),
            index,
            prefix_widths,
            revoked,
        })
    }

    pub fn evaluate(&self, batch: &Batch) -> Result<IocReceipt, Error> {
        batch.validate()?;
        if batch.tenant != self.snapshot.tenant {
            return Err(Error::Contract(Violation::Source));
        }
        let feed_status = if self.snapshot.retrieved_at > batch.evaluated_at {
            FeedStatus::NotYetKnown
        } else if self.snapshot.expires_at <= batch.evaluated_at {
            FeedStatus::Stale
        } else {
            FeedStatus::Fresh
        };
        let mut expired_indicators: Vec<_> = self
            .index
            .values()
            .flatten()
            .filter(|entry| batch.evaluated_at >= entry.valid_until)
            .map(|entry| entry.indicator.id.clone())
            .collect();
        expired_indicators.sort();
        let mut receipt = IocReceipt {
            format: "detectr.ioc-alerts/2".into(),
            package_sha256: self.package.pin.clone(),
            snapshot_sha256: self.snapshot_sha256.clone(),
            batch_sha256: digest(&encode(batch)?),
            source: self.snapshot.source.clone(),
            source_revision: self.snapshot.revision.clone(),
            processed: 0,
            feed_status,
            expired_indicators,
            missing_field_values: 0,
            alerts: Vec::new(),
            coverage: self.snapshot.coverage,
            coverage_complete: false,
            revoked_indicators: self.revoked.iter().map(|s| (*s).to_owned()).collect(),
            limits: batch.limits,
        };
        if feed_status == FeedStatus::Fresh {
            let mut contributions = 0;
            for event in &batch.events {
                let mut matches = Vec::new();
                for binding in &self.package.bindings {
                    let Some(observed) = binding.observed(event)? else {
                        receipt.missing_field_values += 1;
                        continue;
                    };
                    if binding.kind == IocKind::IpPrefix {
                        let Key::Ip(ip) = observed else {
                            return Err(Error::Contract(Violation::Event));
                        };
                        for (ipv6, width) in &self.prefix_widths {
                            if *ipv6 != ip.is_ipv6() {
                                continue;
                            }
                            let key = Key::Prefix(Prefix::covering(ip, *width)?);
                            self.collect(
                                &key,
                                &observed,
                                binding,
                                event,
                                batch.evaluated_at,
                                &mut matches,
                            )?;
                        }
                    } else {
                        self.collect(
                            &observed,
                            &observed,
                            binding,
                            event,
                            batch.evaluated_at,
                            &mut matches,
                        )?;
                    }
                }
                contributions += matches.len();
                if contributions > 1024 {
                    return Err(Error::Contract(Violation::Limit));
                }
                if !matches.is_empty() {
                    if receipt.alerts.len() >= batch.limits.max_matches() {
                        return Err(Error::Contract(Violation::Limit));
                    }
                    let event_sha256 = digest(&encode(event)?);
                    receipt.alerts.push(IocAlert {
                        id: digest(&encode(&(
                            &batch.tenant,
                            &self.package.pin,
                            &self.snapshot_sha256,
                            &event.id,
                            &event_sha256,
                        ))?),
                        event_id: event.id.clone(),
                        event_sha256,
                        matches,
                    });
                }
            }
            receipt.processed = batch.events.len();
            receipt.coverage_complete = self.snapshot.coverage == Some(IocCoverage::Complete)
                && receipt.expired_indicators.is_empty()
                && receipt.missing_field_values == 0;
        }
        encode(&receipt)?;
        Ok(receipt)
    }

    fn collect(
        &self,
        key: &Key,
        observed: &Key,
        binding: &IocBinding,
        event: &Event,
        at: u64,
        matches: &mut Vec<IndicatorMatch>,
    ) -> Result<(), Error> {
        if let Some(entries) = self.index.get(key) {
            for entry in entries {
                let indicator = entry.indicator;
                if at >= entry.valid_until
                    || event.at < indicator.applies_from
                    || event.at >= indicator.applies_until
                {
                    continue;
                }
                if matches.len() >= 1024 {
                    return Err(Error::Contract(Violation::Limit));
                }
                matches.push(IndicatorMatch {
                    indicator_id: indicator.id.clone(),
                    kind: indicator.kind,
                    value: key.canonical(),
                    observed_value: observed.canonical(),
                    field: binding.field.clone(),
                    observed_at: indicator.observed_at,
                    valid_until: entry.valid_until,
                });
            }
        }
        Ok(())
    }
}
