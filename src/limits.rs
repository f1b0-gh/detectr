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
