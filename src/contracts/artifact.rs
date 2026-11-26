use serde::{Deserialize, Serialize};
/// Lowercase SHA-256 hex digest, encoded as the existing JSON string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ArtifactDigest(String);
#[derive(Debug, thiserror::Error)]
#[error("expected lowercase SHA-256 hex digest")]
pub struct DigestError;
pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl ArtifactDigest {
    pub fn parse(value: &str) -> Result<Self, DigestError> {
        if !is_sha256(value) {
            return Err(DigestError);
        }
        Ok(Self(value.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for ArtifactDigest {
    type Error = DigestError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !is_sha256(&value) {
            return Err(DigestError);
        }
        Ok(Self(value))
    }
}
impl From<ArtifactDigest> for String {
    fn from(value: ArtifactDigest) -> Self {
        value.0
    }
}
