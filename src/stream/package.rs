use crate::{Error, Violation};
use enrichr::valid_text;
use rsigma_eval::{
    CorrelationAction, CorrelationConfig, CorrelationEngine, CorrelationEventMode,
    TimestampFallback,
};
use rsigma_parser::{
    ConditionOperator, CorrelationCondition, CorrelationType, SigmaCollection, WindowMode,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

// Above the maximum accepted state plus one event's 32 x 8 updates. The
// adapter checks its smaller bounds after every event; these caps cannot trim
// an admitted window/reference buffer before the adapter refuses the step.
pub(super) const ENGINE_CAP: usize = 8193;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityPolicy {
    #[default]
    Refuse,
    EvictOldest,
}

impl CapacityPolicy {
    fn is_refuse(&self) -> bool {
        *self == Self::Refuse
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamConfig {
    #[serde(skip_serializing_if = "CapacityPolicy::is_refuse")]
    pub on_capacity: CapacityPolicy,
    pub max_groups: usize,
    pub max_entries: usize,
    /// Separate limit on each group's window and reference buffer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_entries_per_group: Option<usize>,
    pub suppress_seconds: u64,
    pub reset_on_match: bool,
}
impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            on_capacity: CapacityPolicy::Refuse,
            max_groups: 256,
            max_entries: 4096,
            max_entries_per_group: None,
            suppress_seconds: 0,
            reset_on_match: false,
        }
    }
}
impl StreamConfig {
    pub(super) fn group_limit(&self) -> usize {
        self.max_entries_per_group
            .unwrap_or(match self.on_capacity {
                CapacityPolicy::Refuse => self.max_entries,
                CapacityPolicy::EvictOldest => self.max_entries.min(1024),
            })
    }
}

/// RSigma's sliding windows compare integer timestamps to integer durations.
/// Keep their units identical for evaluation, eviction, suppression and restore.
pub(super) fn native_clock<'a>(
    collection: &'a SigmaCollection,
    config: &'a StreamConfig,
    ticks: u64,
) -> Result<(Cow<'a, SigmaCollection>, Cow<'a, StreamConfig>), Error> {
    if ticks == 1 {
        return Ok((Cow::Borrowed(collection), Cow::Borrowed(config)));
    }
    let scale = |seconds: u64| {
        seconds
            .checked_mul(ticks)
            .ok_or(Error::Contract(Violation::Limit))
    };
    let mut collection = collection.clone();
    for rule in &mut collection.correlations {
        rule.timespan.seconds = scale(rule.timespan.seconds)?;
        if let Some(gap) = &mut rule.gap {
            gap.seconds = scale(gap.seconds)?;
        }
    }
    let mut config = config.clone();
    config.suppress_seconds = scale(config.suppress_seconds)?;
    Ok((Cow::Owned(collection), Cow::Owned(config)))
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
        || !(1..=config.max_entries).contains(&config.group_limit())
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
        // Numeric aggregate thresholds measure values, not the number of inputs.
        if matches!(
            rule.correlation_type,
            CorrelationType::EventCount
                | CorrelationType::ValueCount
                | CorrelationType::Temporal
                | CorrelationType::TemporalOrdered
        ) && let CorrelationCondition::Threshold { predicates, .. } = &rule.condition
            && predicates.iter().any(|(op, n)| {
                let cap = config.group_limit() as u64;
                match op {
                    ConditionOperator::Gt => *n >= cap,
                    ConditionOperator::Gte | ConditionOperator::Eq => *n > cap,
                    _ => false,
                }
            })
        {
            return Err(Error::CountCapacity {
                rule_id: id.into(),
                limit: config.group_limit(),
            });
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
