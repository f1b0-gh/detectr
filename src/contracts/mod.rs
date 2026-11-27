//! Shared wire-compatible values, independent of detection and host effects.
mod artifact;
mod time;
pub use artifact::{ArtifactDigest, DigestError, is_sha256};
pub use time::{TimeError, UnixMicros, UnixNanos, UnixSeconds};
mod identity;
pub use identity::{NormalizedRecordId, OccurrenceId};
mod values;
pub use values::validate_values;

/// One access boundary for the maintained artifact codec. Reuse its bounded
/// parser and typed errors rather than copying it or adding a second codec.
pub mod codec {
    pub use enrichr::{decode, digest, encode, read, verify, write_stdout};
}
