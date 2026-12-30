use super::{StreamCheckpoint, StreamConfig, StreamDegradation, snapshot::Losses};
use crate::{Error, Violation};
use enrichr::valid_text;
use rsigma_parser::SigmaCollection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LossClock {
    pub last_eviction_at: u64,
    pub last_input_at: u64,
}

pub(super) type Clocks = BTreeMap<String, LossClock>;

impl super::CheckpointDocument {
    pub(super) fn valid_history(&self) -> bool {
        if self.degraded.is_some_and(|loss| {
            loss.first_eviction_offset >= self.next_offset || loss.evicted_groups == 0
        }) {
            return false;
        }
        let legacy = self.degraded_rules.is_empty();
        let within_history = |at| {
            self.last_event
                .as_ref()
                .is_some_and(|(last, _)| at <= *last)
        };
        match (self.format.as_str(), self.degraded, self.last_eviction_at) {
            ("detectr.stream-checkpoint/1", None, None)
            | ("detectr.stream-checkpoint/2", Some(_), None) => legacy,
            ("detectr.stream-checkpoint/3", Some(_), Some(at)) => legacy && within_history(at),
            ("detectr.stream-checkpoint/4", Some(_), None) => {
                (1..=8).contains(&self.degraded_rules.len())
                    && self.degraded_rules.iter().all(|(id, clock)| {
                        valid_text(id)
                            && clock.last_eviction_at <= clock.last_input_at
                            && within_history(clock.last_input_at)
                    })
            }
            _ => false,
        }
    }
}

// A step can span recovery. A receipt must still disclose all rules affected
// at any event, even when the successor checkpoint has complete windows.
#[derive(Default)]
pub(super) struct History {
    pub active: Option<StreamDegradation>,
    pub clocks: Clocks,
    pub receipt: Option<StreamDegradation>,
    pub affected: BTreeSet<String>,
}

impl History {
    pub fn resume(
        predecessor: Option<&StreamCheckpoint>,
        collection: &SigmaCollection,
    ) -> Result<Self, Error> {
        let Some(doc) = predecessor
            .map(|cp| &cp.document)
            .filter(|doc| doc.degraded.is_some())
        else {
            return Ok(Self::default());
        };
        let mut clocks = doc.degraded_rules.clone();
        if clocks.is_empty() {
            // Legacy loss had no scope. Assume every rule was affected and
            // could have consumed the last event before the checkpoint.
            let last_input_at = doc
                .last_event
                .as_ref()
                .ok_or(Error::Contract(Violation::Source))?
                .0;
            let clock = LossClock {
                last_eviction_at: doc.last_eviction_at.unwrap_or(last_input_at),
                last_input_at,
            };
            for id in collection
                .correlations
                .iter()
                .filter_map(|rule| rule.id.as_ref())
            {
                clocks.insert(id.clone(), clock);
            }
        }
        if clocks.is_empty() || !known_rules(collection, clocks.keys()) {
            return Err(Error::Contract(Violation::Source));
        }
        Ok(Self {
            active: doc.degraded,
            clocks,
            ..Self::default()
        })
    }

    pub fn advance(&mut self, now: u64, collection: &SigmaCollection, config: &StreamConfig) {
        if self.clocks.is_empty() {
            return;
        }
        for rule in &collection.correlations {
            let Some(id) = &rule.id else { continue };
            let Some(clock) = self.clocks.get(id) else {
                continue;
            };
            // Without resets, all possible aggregates agree after the lost
            // entries expire. With resets the suffix may differ until idle.
            let anchor = if config.reset_on_match {
                clock.last_input_at
            } else {
                clock.last_eviction_at
            };
            // An unobserved alert can shift subsequent suppression intervals.
            // Any such alert is at or before the last possible input.
            if now.saturating_sub(anchor) > rule.timespan.seconds
                && now.saturating_sub(clock.last_input_at) >= config.suppress_seconds
            {
                self.clocks.remove(id);
            }
        }
        if self.clocks.is_empty() {
            self.active = None;
        }
    }

    pub fn before_event<'a>(
        &mut self,
        now: u64,
        collection: &SigmaCollection,
        config: &StreamConfig,
        detections: impl Iterator<Item = &'a str> + Clone,
    ) {
        self.advance(now, collection, config);
        if self.clocks.is_empty() {
            return;
        }
        self.receipt = self.receipt.or(self.active);
        for rule in &collection.correlations {
            let Some(id) = &rule.id else { continue };
            let Some(clock) = self.clocks.get_mut(id) else {
                continue;
            };
            self.affected.insert(id.clone());
            if detections
                .clone()
                .any(|base| rule.rules.iter().any(|r| r == base))
            {
                clock.last_input_at = now;
            }
        }
    }

    pub fn record(&mut self, at: u64, offset: u64, losses: Losses) -> Result<(), Error> {
        for (id, count) in losses {
            StreamDegradation::record(&mut self.active, offset, count)?;
            StreamDegradation::record(&mut self.receipt, offset, count)?;
            self.affected.insert(id.clone());
            self.clocks.insert(
                id,
                LossClock {
                    last_eviction_at: at,
                    last_input_at: at,
                },
            );
        }
        Ok(())
    }

    pub fn finish(&mut self, now: u64, collection: &SigmaCollection, config: &StreamConfig) {
        self.advance(now, collection, config);
        self.receipt = self.receipt.or(self.active);
        self.affected.extend(self.clocks.keys().cloned());
    }
}

pub(super) fn known_rules<'a>(
    collection: &SigmaCollection,
    mut ids: impl Iterator<Item = &'a String>,
) -> bool {
    ids.all(|id| {
        collection
            .correlations
            .iter()
            .any(|rule| rule.id.as_ref() == Some(id))
    })
}
