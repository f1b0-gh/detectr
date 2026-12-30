use super::{CapacityPolicy, StreamConfig, package::ENGINE_CAP};
use crate::contracts::codec::{decode, encode};
use crate::{Error, Violation};
use enrichr::valid_text;
use rsigma_eval::{CorrelationSnapshot, GroupKey, WindowState};
use rsigma_parser::{CorrelationRule, CorrelationType, SigmaCollection};
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn restore(
    collection: &SigmaCollection,
    config: &StreamConfig,
    value: &Value,
    now: u64,
    last_event: Option<&(u64, String)>,
) -> Result<CorrelationSnapshot, Error> {
    let snapshot: CorrelationSnapshot =
        serde_json::from_value(value.clone()).map_err(enrichr::Error::from)?;
    // Upstream snapshot structs permit unknown fields. Reject any discarded
    // content, rather than treating a partially imported snapshot as complete.
    let roundtrip: Value = decode(&encode(&snapshot)?)?;
    if roundtrip != *value {
        return Err(Error::Contract(Violation::Source));
    }
    // Only imported bytes can override the engine's private reference buffer cap.
    for buffers in value["event_ref_buffers"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
    {
        for pair in buffers.as_array().into_iter().flatten() {
            if pair[1]["max_events"] != ENGINE_CAP {
                return Err(Error::Contract(Violation::Source));
            }
        }
    }
    validate(collection, config, &snapshot, now)?;
    history(collection, config, &snapshot, now, last_event)?;
    Ok(snapshot)
}

pub(super) fn freeze(
    collection: &SigmaCollection,
    config: &StreamConfig,
    mut snapshot: CorrelationSnapshot,
    now: u64,
) -> Result<Value, Error> {
    validate(collection, config, &snapshot, now)?;
    for groups in snapshot.contributions.values_mut() {
        groups.sort_by(|a, b| a.0.0.cmp(&b.0.0));
    }
    for groups in snapshot.windows.values_mut() {
        groups.sort_by(|a, b| a.0.0.cmp(&b.0.0));
    }
    for groups in snapshot.last_alert.values_mut() {
        groups.sort_by(|a, b| a.0.0.cmp(&b.0.0));
    }
    for groups in snapshot.event_ref_buffers.values_mut() {
        groups.sort_by(|a, b| a.0.0.cmp(&b.0.0));
    }
    // Keep checkpoint digests stable even with serde_json preserve_order.
    let mut state: Value = decode(&encode(&snapshot)?)?;
    state.sort_all_objects();
    Ok(state)
}

#[derive(Default)]
struct GroupUsage {
    last: i64,
    entries: usize,
    refs: usize,
}

type Key<'a> = (&'a str, &'a [Option<String>]);
type Evictions = BTreeMap<String, BTreeSet<Vec<Option<String>>>>;

#[derive(Default)]
struct Usage<'a> {
    groups: BTreeMap<Key<'a>, GroupUsage>,
    entries: usize,
    refs: usize,
}

impl Usage<'_> {
    fn exceeds(&self, config: &StreamConfig) -> bool {
        self.groups.len() > config.max_groups
            || self.entries > config.max_entries
            || self.refs > config.max_entries
            || self
                .groups
                .values()
                .any(|g| g.entries.max(g.refs) > config.group_limit())
    }

    fn reductions(mut self, config: &StreamConfig) -> Result<Reductions, Error> {
        let mut plan = Reductions::default();
        // Only a group-count overflow needs to clear a whole key and its
        // suppression clock. Resolve that pressure before trimming entries.
        while self.groups.len() > config.max_groups {
            let (&key, _) = self
                .groups
                .iter()
                .min_by_key(|(key, group)| (group.last, **key))
                .ok_or(Error::Contract(Violation::Source))?;
            let group = self
                .groups
                .remove(&key)
                .ok_or(Error::Contract(Violation::Source))?;
            self.refs -= group.refs;
            plan.remove
                .entry(key.0.into())
                .or_default()
                .insert(key.1.to_vec());
        }
        // Every aggregate entry has a reference. Missing numeric values
        // can add extra references, making this the tighter of the budgets.
        for (key, group) in &mut self.groups {
            if group.entries > group.refs {
                return Err(Error::Contract(Violation::Source));
            }
            if group.refs > config.group_limit() {
                self.refs -= group.refs - config.group_limit();
                group.refs = config.group_limit();
                plan.trim.insert((key.0.into(), key.1.to_vec()), group.refs);
            }
        }
        while self.refs > config.max_entries {
            let (key, group) = self
                .groups
                .iter_mut()
                .min_by_key(|(key, group)| (Reverse(group.refs), group.last, **key))
                .ok_or(Error::Contract(Violation::Source))?;
            group.refs -= 1;
            self.refs -= 1;
            plan.trim.insert((key.0.into(), key.1.to_vec()), group.refs);
        }
        Ok(plan)
    }
}

#[derive(Default)]
struct Reductions {
    remove: Evictions,
    trim: BTreeMap<(String, Vec<Option<String>>), usize>,
}

pub(super) type Losses = BTreeMap<String, u64>;

/// Apply capacity only to freshly produced state. Imported state and frozen
/// artifacts must already fit, even when the package permits eviction.
pub(super) fn enforce_capacity(
    collection: &SigmaCollection,
    config: &StreamConfig,
    engine: &mut rsigma_eval::CorrelationEngine,
    now: u64,
) -> Result<Losses, Error> {
    let mut snapshot = engine.export_state();
    let compacted = config.on_capacity == CapacityPolicy::EvictOldest
        && super::retention::compact(&mut snapshot)?;
    let usage = inspect(collection, &snapshot, now)?;
    let mut losses = Losses::new();
    if !usage.exceeds(config) {
        if compacted {
            engine.try_import_state(snapshot)?;
        }
        return Ok(losses);
    }
    if config.on_capacity == CapacityPolicy::Refuse {
        return Err(Error::Contract(Violation::Limit));
    }
    let plan = usage.reductions(config)?;
    fn prune<T>(
        map: &mut std::collections::HashMap<String, Vec<(GroupKey, T)>>,
        victims: &Evictions,
    ) {
        map.retain(|id, groups| {
            if let Some(keys) = victims.get(id) {
                groups.retain(|(key, _)| !keys.contains(&key.0));
            }
            !groups.is_empty()
        });
    }
    prune(&mut snapshot.windows, &plan.remove);
    prune(&mut snapshot.contributions, &plan.remove);
    prune(&mut snapshot.event_ref_buffers, &plan.remove);
    prune(&mut snapshot.last_alert, &plan.remove);
    for (id, keys) in plan.remove {
        losses.insert(id, keys.len() as u64);
    }
    for ((id, key), keep) in plan.trim {
        super::retention::trim(&mut snapshot, &id, &key, keep)?;
        *losses.entry(id).or_default() += 1;
    }
    validate(collection, config, &snapshot, now)?;
    engine.try_import_state(snapshot)?;
    Ok(losses)
}

fn validate(
    collection: &SigmaCollection,
    config: &StreamConfig,
    snapshot: &CorrelationSnapshot,
    now: u64,
) -> Result<(), Error> {
    if inspect(collection, snapshot, now)?.exceeds(config) {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(())
}

fn inspect<'a>(
    collection: &SigmaCollection,
    snapshot: &'a CorrelationSnapshot,
    now: u64,
) -> Result<Usage<'a>, Error> {
    if snapshot.version != 8 || !snapshot.event_buffers.is_empty() {
        return Err(Error::Contract(Violation::Source));
    }
    let mut usage = Usage::default();
    for (id, windows) in &snapshot.windows {
        let corr = correlation(collection, id)?;
        let mut unique = BTreeSet::new();
        for (key, state) in windows {
            group(corr, key)?;
            if !unique.insert(&key.0) {
                return Err(Error::Contract(Violation::Source));
            }
            let group = usage.groups.entry((id, &key.0)).or_default();
            group.last = state.latest_timestamp().unwrap_or_default();
            group.entries = state.entry_count();
            usage.entries = usage
                .entries
                .checked_add(state.entry_count())
                .ok_or(Error::Contract(Violation::Limit))?;
            match (corr.correlation_type, state) {
                (CorrelationType::EventCount, WindowState::EventCount { timestamps }) => {
                    times(timestamps.iter().copied(), now)?
                }
                (CorrelationType::ValueCount, WindowState::ValueCount { entries }) => {
                    times(entries.iter().map(|(t, _)| *t), now)?
                }
                (
                    CorrelationType::Temporal | CorrelationType::TemporalOrdered,
                    WindowState::Temporal { rule_hits },
                ) => {
                    for (rule, ts) in rule_hits {
                        if !corr.rules.contains(rule) {
                            return Err(Error::Contract(Violation::Source));
                        }
                        times(ts.iter().copied(), now)?;
                    }
                }
                (
                    CorrelationType::ValueSum
                    | CorrelationType::ValueAvg
                    | CorrelationType::ValueMedian
                    | CorrelationType::ValuePercentile,
                    WindowState::NumericAgg { entries },
                ) => {
                    if entries.iter().any(|(_, v)| !v.is_finite()) {
                        return Err(Error::Contract(Violation::Source));
                    }
                    times(entries.iter().map(|(t, _)| *t), now)?;
                }
                _ => return Err(Error::Contract(Violation::Source)),
            }
        }
    }
    for (id, buffers_for_rule) in &snapshot.event_ref_buffers {
        let corr = correlation(collection, id)?;
        let mut unique = BTreeSet::new();
        for (key, buffer) in buffers_for_rule {
            group(corr, key)?;
            if !unique.insert(&key.0) {
                return Err(Error::Contract(Violation::Source));
            }
            let group = usage.groups.entry((id, &key.0)).or_default();
            group.refs = buffer.len();
            usage.refs = usage
                .refs
                .checked_add(buffer.len())
                .ok_or(Error::Contract(Violation::Limit))?;
            let events = buffer.refs();
            if let Some(latest) = events.last() {
                group.last = group.last.max(latest.timestamp);
            }
            if events
                .iter()
                .any(|e| e.id.as_deref().is_none_or(|id| !valid_text(id)))
            {
                return Err(Error::Contract(Violation::Source));
            }
            times(events.iter().map(|e| e.timestamp), now)?;
        }
    }
    for (id, alerts) in &snapshot.last_alert {
        let corr = correlation(collection, id)?;
        let mut unique = BTreeSet::new();
        for (key, at) in alerts {
            group(corr, key)?;
            if !unique.insert(&key.0) {
                return Err(Error::Contract(Violation::Source));
            }
            let group = usage.groups.entry((id, &key.0)).or_default();
            group.last = group.last.max(*at);
            times(std::iter::once(*at), now)?;
        }
    }
    Ok(usage)
}

fn correlation<'a>(
    collection: &'a SigmaCollection,
    id: &str,
) -> Result<&'a CorrelationRule, Error> {
    collection
        .correlations
        .iter()
        .find(|r| r.id.as_deref() == Some(id))
        .ok_or(Error::Contract(Violation::Source))
}
fn group(corr: &CorrelationRule, key: &GroupKey) -> Result<(), Error> {
    if key.0.len() != corr.group_by.len() || key.0.iter().any(Option::is_none) {
        return Err(Error::Contract(Violation::Source));
    }
    Ok(())
}
fn times(values: impl Iterator<Item = i64>, now: u64) -> Result<(), Error> {
    let mut previous = None;
    for at in values {
        if !u64::try_from(at).is_ok_and(|at| at <= now) || previous.is_some_and(|old| old > at) {
            return Err(Error::Contract(Violation::Source));
        }
        previous = Some(at);
    }
    Ok(())
}

// Check semantic agreement between independently serialized engine maps. A
// correct hash cannot make truncated or cursor-inconsistent state admissible.
fn history(
    collection: &SigmaCollection,
    config: &StreamConfig,
    snapshot: &CorrelationSnapshot,
    now: u64,
    last_event: Option<&(u64, String)>,
) -> Result<(), Error> {
    for corr in &collection.correlations {
        let id = corr.id.as_ref().ok_or(Error::Contract(Violation::Source))?;
        let mut windows = BTreeMap::new();
        let mut references = BTreeMap::new();
        let cutoff = now.saturating_sub(corr.timespan.seconds);
        for (key, state) in snapshot.windows.get(id).into_iter().flatten() {
            let timestamps: Vec<_> = match state {
                WindowState::EventCount { timestamps } => timestamps.iter().copied().collect(),
                WindowState::ValueCount { entries } => entries.iter().map(|(at, _)| *at).collect(),
                WindowState::NumericAgg { entries } => entries.iter().map(|(at, _)| *at).collect(),
                WindowState::Temporal { rule_hits } => {
                    rule_hits.values().flatten().copied().collect()
                }
            };
            let mut counts = BTreeMap::new();
            for at in timestamps {
                within_history(at, cutoff, last_event)?;
                *counts.entry(at).or_insert(0usize) += 1;
            }
            windows.insert(&key.0, counts);
        }
        for (key, buffer) in snapshot.event_ref_buffers.get(id).into_iter().flatten() {
            let events = buffer.refs();
            let mut previous = None;
            let mut counts = BTreeMap::new();
            for event in &events {
                within_history(event.timestamp, cutoff, last_event)?;
                let event_id = event
                    .id
                    .as_deref()
                    .ok_or(Error::Contract(Violation::Source))?;
                let ordered = (event.timestamp, event_id);
                if previous.is_some_and(|old| old > ordered)
                    || last_event.is_none_or(|(at, id)| {
                        (event.timestamp as u64, event_id) > (*at, id.as_str())
                    })
                {
                    return Err(Error::Contract(Violation::Source));
                }
                previous = Some(ordered);
                *counts.entry(event.timestamp).or_insert(0usize) += 1;
            }
            references.insert(&key.0, counts);
        }
        let exact = matches!(
            corr.correlation_type,
            CorrelationType::EventCount
                | CorrelationType::Temporal
                | CorrelationType::TemporalOrdered
        );
        let empty = BTreeMap::new();
        for key in windows.keys().chain(references.keys()) {
            let window = windows.get(key).unwrap_or(&empty);
            let refs = references.get(key).unwrap_or(&empty);
            if (exact && window != refs)
                || window
                    .iter()
                    .any(|(at, count)| refs.get(at).is_none_or(|n| n < count))
            {
                return Err(Error::Contract(Violation::Source));
            }
        }
        for (_, at) in snapshot.last_alert.get(id).into_iter().flatten() {
            within_history(*at, 0, last_event)?;
            if now - (*at as u64) >= config.suppress_seconds {
                return Err(Error::Contract(Violation::Source));
            }
        }
    }
    Ok(())
}

fn within_history(at: i64, cutoff: u64, last: Option<&(u64, String)>) -> Result<(), Error> {
    if !u64::try_from(at).is_ok_and(|at| at >= cutoff && last.is_some_and(|(end, _)| at <= *end)) {
        return Err(Error::Contract(Violation::Source));
    }
    Ok(())
}
