//! Optional, bounded model advice. No transport, authorization or decision effects.
mod config;
mod contract;
mod features;
mod publications;
mod receipt;
mod response;
pub use config::{AdviceConfig, AdvicePreparation};
pub use contract::{AdviceRequest, ModelProfile};
pub use features::ProcessFeatures;
pub use receipt::RetainedMatches;
pub use response::UnavailableReason;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    Config,
    Profile,
    Context,
    Features,
    Request,
    Receipt,
    Response,
    Limit,
}
#[derive(Debug, thiserror::Error)]
pub enum AdviceError {
    #[error("invalid advice contract: {0:?}")]
    Contract(Violation),
    #[error("advice artifact failed")]
    Artifact(#[from] enrichr::Error),
    #[error("advice observation failed")]
    Detection(#[from] crate::Error),
}
pub const MAX_CONTEXT_ROWS: usize = 512;
pub const MAX_QUERY_ROWS: usize = 128;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
fn require(condition: bool, violation: Violation) -> Result<(), AdviceError> {
    if condition {
        Ok(())
    } else {
        Err(AdviceError::Contract(violation))
    }
}
fn admitted<T: serde::de::DeserializeOwned>(bytes: &[u8], pin: &str) -> Result<T, AdviceError> {
    require(bytes.len() <= enrichr::MAX_BYTES, Violation::Limit)?;
    crate::contracts::codec::verify(bytes, pin)?;
    Ok(crate::contracts::codec::decode(bytes)?)
}
