//! Independent limits for the finite worker profile. Equal values need not evolve together.
pub const BATCH_EVENTS: usize = 256;
pub const EVENT_FIELDS: usize = 128;
pub const PACKAGE_RULES: usize = 32;
pub const PACKAGE_CHECKS: usize = 8;
pub const STREAM_CONTRIBUTORS: usize = 4096;
pub const ARTIFACT_BYTES: usize = enrichr::MAX_BYTES;

/// Independent evidence budgets for one occurrence and a correlation.
pub const SINGLE_EVIDENCE: usize = 8;
pub const MULTI_EVIDENCE: usize = 256;
pub const EVIDENCE_RECORDS: usize = 4096;
pub const EVIDENCE_SOURCES: usize = 8;
pub const RETAINED_SQL_EVENTS: usize = 256;
pub const MATCHES: usize = 256;
pub const JSON_DEPTH: usize = 32;
pub const JSON_VALUES: usize = 100_000;
pub const JSON_STRING_BYTES: usize = 262_144;

/// Absolute event/result ceiling. Byte, value, evidence and state limits still apply.
pub const MAX_TASK_EVENTS: usize = 4096;
pub const MAX_TASK_MATCHES: usize = 4096;

/// Finite budgets selected by the task host, normally Pipelinr. They grant no authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "TaskLimitsDocument")]
pub struct TaskLimits {
    max_events: usize,
    max_matches: usize,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskLimitsDocument {
    max_events: usize,
    max_matches: usize,
}

impl TaskLimits {
    pub fn new(max_events: usize, max_matches: usize) -> Result<Self, crate::Error> {
        if !(1..=MAX_TASK_EVENTS).contains(&max_events)
            || !(1..=MAX_TASK_MATCHES).contains(&max_matches)
        {
            return Err(crate::Error::Contract(crate::Violation::Limit));
        }
        Ok(Self {
            max_events,
            max_matches,
        })
    }
    pub fn max_events(self) -> usize {
        self.max_events
    }
    pub fn max_matches(self) -> usize {
        self.max_matches
    }
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}
impl Default for TaskLimits {
    fn default() -> Self {
        Self {
            max_events: BATCH_EVENTS,
            max_matches: MATCHES,
        }
    }
}
impl TryFrom<TaskLimitsDocument> for TaskLimits {
    type Error = crate::Error;
    fn try_from(value: TaskLimitsDocument) -> Result<Self, Self::Error> {
        Self::new(value.max_events, value.max_matches)
    }
}
