//! Shared wire-compatible values, independent of detection and host effects.
mod artifact;
mod time;
pub use artifact::{ArtifactDigest, DigestError, is_sha256};
pub use time::{TimeError, UnixMicros, UnixNanos, UnixSeconds};
mod identity;
pub use identity::{NormalizedRecordId, OccurrenceId};
