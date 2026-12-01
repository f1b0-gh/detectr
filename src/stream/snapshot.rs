use super::{StreamConfig, package::ENGINE_CAP};
use crate::contracts::codec::{decode, encode};
use crate::{Error, Violation};
use enrichr::valid_text;
use rsigma_eval::{CorrelationSnapshot, GroupKey, WindowState};
use rsigma_parser::{CorrelationRule, CorrelationType, SigmaCollection};
use serde_json::Value;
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
    // Upstream maps also occur inside windows and snapshot definitions. A
    // checkpoint's digest must be stable when serde_json preserves insertion order.
    let mut state: Value = decode(&encode(&snapshot)?)?;
    state.sort_all_objects();
    Ok(state)
}

pub(super) fn validate(
    collection: &SigmaCollection,
    config: &StreamConfig,
    snapshot: &CorrelationSnapshot,
    now: u64,
) -> Result<(), Error> {
    if snapshot.version != 8 || !snapshot.event_buffers.is_empty() {
        return Err(Error::Contract(Violation::Source));
    }
    let mut groups = BTreeSet::new();
    let mut entries = 0usize;
    for (id, windows) in &snapshot.windows {
        let corr = correlation(collection, id)?;
        let mut unique = BTreeSet::new();
        for (key, state) in windows {
            group(corr, key)?;
            if !unique.insert(&key.0) {
                return Err(Error::Contract(Violation::Source));
            }
            groups.insert((id, &key.0));
            entries = entries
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
    let buffers: Value = decode(&encode(&snapshot.event_ref_buffers)?)?;
    let mut refs = 0usize;
    for (id, buffers_for_rule) in &snapshot.event_ref_buffers {
        let corr = correlation(collection, id)?;
        let mut unique = BTreeSet::new();
        for (index, (key, buffer)) in buffers_for_rule.iter().enumerate() {
            group(corr, key)?;
            if !unique.insert(&key.0) || buffers[id][index][1]["max_events"] != ENGINE_CAP {
                return Err(Error::Contract(Violation::Source));
            }
            groups.insert((id, &key.0));
            refs = refs
                .checked_add(buffer.len())
                .ok_or(Error::Contract(Violation::Limit))?;
            let events = buffer.refs();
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
            groups.insert((id, &key.0));
            times(std::iter::once(*at), now)?;
        }
    }
    if groups.len() > config.max_groups || entries > config.max_entries || refs > config.max_entries
    {
        return Err(Error::Contract(Violation::Limit));
    }
    Ok(())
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
