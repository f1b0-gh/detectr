//! Distinct domains prevent mixing a captured occurrence with its normalized representation.
use super::{ArtifactDigest, DigestError};
use serde::{Deserialize, Serialize};

macro_rules! identity {
    ($name:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(ArtifactDigest);
        impl $name {
            pub fn parse(value: &str) -> Result<Self, DigestError> {
                ArtifactDigest::parse(value).map(Self)
            }
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }
        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0.into()
            }
        }
    };
}
identity!(OccurrenceId);
identity!(NormalizedRecordId);
