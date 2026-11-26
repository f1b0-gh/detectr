//! Independent limits for the finite worker profile. Equal values need not evolve together.
pub const BATCH_EVENTS: usize = 256;
pub const EVENT_FIELDS: usize = 128;
pub const PACKAGE_RULES: usize = 32;
pub const PACKAGE_CHECKS: usize = 8;
pub const STREAM_CONTRIBUTORS: usize = 4096;
pub const ARTIFACT_BYTES: usize = enrichr::MAX_BYTES;
