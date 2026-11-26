use crate::{Error, Violation};
use enrichr::valid_text;
use rsigma_eval::{
    CorrelationAction, CorrelationConfig, CorrelationEngine, CorrelationEventMode,
    TimestampFallback,
};
use rsigma_parser::{SigmaCollection, WindowMode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// Above the maximum accepted state plus one event's 32 x 8 updates. The
// adapter checks its smaller bounds after every event; these caps cannot trim
// an admitted window/reference buffer before the adapter refuses the step.
pub(super) const ENGINE_CAP: usize = 8193;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamConfig {
    pub max_groups: usize,
    pub max_entries: usize,
    pub suppress_seconds: u64,
    pub reset_on_match: bool,
}
impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            max_groups: 256,
            max_entries: 4096,
            suppress_seconds: 0,
            reset_on_match: false,
        }
    }
}
pub(super) fn engine(
    collection: &SigmaCollection,
    config: &StreamConfig,
) -> Result<CorrelationEngine, Error> {
    let mut engine = CorrelationEngine::new(CorrelationConfig {
        timestamp_fields: Vec::new(),
        timestamp_fallback: TimestampFallback::Skip,
        max_state_entries: ENGINE_CAP,
        max_group_entries: None,
        suppress: (config.suppress_seconds > 0).then_some(config.suppress_seconds),
        action_on_match: if config.reset_on_match {
            CorrelationAction::Reset
        } else {
            CorrelationAction::Alert
        },
        emit_detections: false,
        correlation_event_mode: CorrelationEventMode::Refs,
        max_correlation_events: ENGINE_CAP,
    });
    engine.add_collection(collection)?;
    Ok(engine)
}

pub(crate) fn validate_profile(
    collection: &SigmaCollection,
    config: &StreamConfig,
) -> Result<(), Error> {
    if !(1..=256).contains(&config.max_groups)
        || !(1..=4096).contains(&config.max_entries)
        || config.suppress_seconds > 86400
        || collection.correlations.len() > 8
    {
        return Err(Error::Contract(Violation::Limit));
    }
    let mut identities = BTreeMap::new();
    let mut detections = BTreeSet::new();
    for rule in &collection.rules {
        let id = rule
            .id
            .as_deref()
            .filter(|id| valid_text(id))
            .ok_or(Error::Contract(Violation::Rules))?;
        if identities.insert(id, id).is_some() || !rule.custom_attributes.is_empty() {
            return Err(Error::Contract(Violation::Rules));
        }
        detections.insert(id);
    }
    for rule in &collection.correlations {
        let id = rule
            .id
            .as_deref()
            .filter(|id| valid_text(id))
            .ok_or(Error::Contract(Violation::Rules))?;
        let refs: BTreeSet<_> = rule.rules.iter().map(String::as_str).collect();
        let groups: BTreeSet<_> = rule.group_by.iter().collect();
        if identities.insert(id, id).is_some()
            || !rule.custom_attributes.is_empty()
            || rule.window != WindowMode::Sliding
            || !rule.aliases.is_empty()
            || !(1..=86400).contains(&rule.timespan.seconds)
            || refs.is_empty()
            || refs.len() != rule.rules.len()
            || !refs.is_subset(&detections)
            || groups.len() != rule.group_by.len()
            || groups.len() > 8
            || groups.iter().any(|field| !valid_text(field))
        {
            return Err(Error::Contract(Violation::Rules));
        }
    }
    for (id, name) in collection
        .rules
        .iter()
        .map(|r| (&r.id, &r.name))
        .chain(collection.correlations.iter().map(|r| (&r.id, &r.name)))
    {
        if let Some(name) = name {
            let id = id.as_deref().ok_or(Error::Contract(Violation::Rules))?;
            if !valid_text(name)
                || identities
                    .get(name.as_str())
                    .is_some_and(|owner| *owner != id)
            {
                return Err(Error::Contract(Violation::Rules));
            }
            identities.insert(name, id);
        }
    }
    engine(collection, config)?;
    Ok(())
}
