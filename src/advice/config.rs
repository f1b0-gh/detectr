use super::{AdviceError, AdviceRequest, Violation, admitted, require};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigDocument {
    format: String,
    enabled: bool,
}

/// Accepted per-task activation choice. This is not authorization to call a model.
#[derive(Debug)]
pub struct AdviceConfig {
    enabled: bool,
    pin: String,
}

/// Preparation result retaining the configuration that governed this task.
#[derive(Debug, Serialize)]
pub struct AdvicePreparation {
    format: &'static str,
    config_sha256: String,
    #[serde(flatten)]
    outcome: PreparationOutcome,
}

#[derive(Debug, Serialize)]
#[serde(tag = "outcome", content = "request", rename_all = "snake_case")]
enum PreparationOutcome {
    Disabled(()),
    Prepared(Box<AdviceRequest>),
}

impl AdviceConfig {
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, AdviceError> {
        let doc: ConfigDocument = admitted(bytes, accepted_sha256)?;
        require(doc.format == "detectr.advice-config/1", Violation::Config)?;
        Ok(Self {
            enabled: doc.enabled,
            pin: accepted_sha256.to_owned(),
        })
    }

    /// Disabled preparation never calls the supplied loader/evaluator.
    /// Enabled preparation preserves its errors; it does not dispatch inference.
    pub fn prepare(
        &self,
        prepare: impl FnOnce() -> Result<AdviceRequest, AdviceError>,
    ) -> Result<AdvicePreparation, AdviceError> {
        let outcome = if self.enabled {
            PreparationOutcome::Prepared(Box::new(prepare()?))
        } else {
            PreparationOutcome::Disabled(())
        };
        let result = AdvicePreparation {
            format: "detectr.advice-preparation/1",
            config_sha256: self.pin.clone(),
            outcome,
        };
        crate::contracts::codec::encode(&result)?;
        Ok(result)
    }
}

impl AdvicePreparation {
    pub fn request(&self) -> Option<&AdviceRequest> {
        match &self.outcome {
            PreparationOutcome::Disabled(()) => None,
            PreparationOutcome::Prepared(request) => Some(request),
        }
    }
}
