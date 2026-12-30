//! Keep RSigma snapshot v8's window, contributing inputs and display refs aligned.
use crate::{Error, Violation};
use rsigma_eval::{CorrelationSnapshot, GroupKey, WindowState};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

type Group = [Option<String>];

fn find<'a, T>(
    map: &'a mut HashMap<String, Vec<(GroupKey, T)>>,
    id: &str,
    key: &Group,
) -> Option<&'a mut T> {
    map.get_mut(id)?
        .iter_mut()
        .find(|(k, _)| k.0 == key)
        .map(|(_, v)| v)
}

fn invalid() -> Error {
    Error::Contract(Violation::Source)
}

/// In a sliding distinct count, only the last occurrence determines when a
/// value expires. Superseded witnesses can be discarded without losing count.
pub(super) fn compact(snapshot: &mut CorrelationSnapshot) -> Result<bool, Error> {
    let mut changed = false;
    for (id, groups) in &mut snapshot.windows {
        for (key, state) in groups {
            let WindowState::ValueCount { entries } = state else {
                continue;
            };
            let mut seen = BTreeSet::new();
            let duplicates: BTreeSet<_> = entries
                .iter()
                .enumerate()
                .rev()
                .filter_map(|(i, (_, value))| (!seen.insert(value)).then_some(i))
                .collect();
            let Some(buffer) = find(&mut snapshot.event_ref_buffers, id, &key.0) else {
                if entries.is_empty() {
                    continue;
                }
                return Err(invalid());
            };
            if duplicates.is_empty() && entries.len() == buffer.len() {
                continue;
            }
            // Missing fields do not establish a distinct value or a witness.
            // Rebuild references from the actual inputs, even at tied times.
            buffer.clear();
            if !entries.is_empty() {
                let contributions =
                    find(&mut snapshot.contributions, id, &key.0).ok_or_else(invalid)?;
                let mut document =
                    serde_json::to_value(&*contributions).map_err(enrichr::Error::from)?;
                let inputs = document["inputs"].as_array_mut().ok_or_else(invalid)?;
                if inputs.len() != entries.len() {
                    return Err(invalid());
                }
                for (i, input) in inputs.iter().enumerate() {
                    if !duplicates.contains(&i) {
                        let (at, id) = original(input)?;
                        buffer.push(at, &json!({"id":id}));
                    }
                }
                for index in duplicates.into_iter().rev() {
                    entries.remove(index);
                    inputs.remove(index);
                }
                *contributions = serde_json::from_value(document).map_err(enrichr::Error::from)?;
            }
            changed = true;
        }
    }
    Ok(changed)
}

// The profile forbids chained correlations. Each private v8 contribution
// therefore has one original whose display is Detectr's ReferenceEvent.
fn original(input: &Value) -> Result<(i64, &str), Error> {
    let [event] = input["events"].as_array().ok_or_else(invalid)?.as_slice() else {
        return Err(invalid());
    };
    Ok((
        input["timestamp"].as_i64().ok_or_else(invalid)?,
        event["display"]["event"]["id"]
            .as_str()
            .ok_or_else(invalid)?,
    ))
}

/// Retain a suffix of the reference queue. Numeric windows can have fewer
/// contributions than references, so timestamps alone cannot locate the cut.
pub(super) fn trim(
    snapshot: &mut CorrelationSnapshot,
    id: &str,
    key: &Group,
    keep: usize,
) -> Result<(), Error> {
    let buffer = find(&mut snapshot.event_ref_buffers, id, key).ok_or_else(invalid)?;
    let refs = buffer.refs();
    let cut = refs.len().checked_sub(keep).ok_or_else(invalid)?;
    buffer.clear();
    for event in &refs[cut..] {
        buffer.push(event.timestamp, &json!({"id":event.id}));
    }
    let Some(state) = find(&mut snapshot.windows, id, key) else {
        return Ok(());
    };
    if state.is_empty() {
        return Ok(());
    }
    let contributions = find(&mut snapshot.contributions, id, key).ok_or_else(invalid)?;
    let mut document = serde_json::to_value(&*contributions).map_err(enrichr::Error::from)?;
    let inputs = document["inputs"].as_array_mut().ok_or_else(invalid)?;
    if inputs.len() != state.entry_count() {
        return Err(invalid());
    }
    let mut n = 0;
    for event in &refs[..cut] {
        let Some(input) = inputs.get(n) else { break };
        let (at, id) = original(input)?;
        if event.timestamp != at || event.id.as_deref() != Some(id) {
            continue;
        }
        let removed = match state {
            WindowState::EventCount { timestamps } => timestamps.pop_front(),
            WindowState::ValueCount { entries } => entries.pop_front().map(|e| e.0),
            WindowState::NumericAgg { entries } => entries.pop_front().map(|e| e.0),
            WindowState::Temporal { rule_hits } => {
                let name = input["reference"].as_str().ok_or_else(invalid)?;
                let hits = rule_hits.get_mut(name).ok_or_else(invalid)?;
                let time = hits.pop_front();
                if hits.is_empty() {
                    rule_hits.remove(name);
                }
                time
            }
        };
        if removed != Some(at) {
            return Err(invalid());
        }
        n += 1;
    }
    inputs.drain(..n);
    *contributions = serde_json::from_value(document).map_err(enrichr::Error::from)?;
    Ok(())
}
