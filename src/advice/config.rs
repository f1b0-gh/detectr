use super::{AdviceError, AdviceRequest, Violation, admitted, require};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(tag = "format", deny_unknown_fields)]
enum ConfigDocument {
    #[serde(rename = "detectr.advice-config/1")]
    Legacy { enabled: bool },
    #[serde(rename = "detectr.advice-config/2")]
    Inference { enabled: bool, num_estimators: u8 },
}

/// Accepted per-task activation and estimator settings, not model-call authority.
#[derive(Debug)]
pub struct AdviceConfig {
    enabled: bool,
    num_estimators: Option<u8>,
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
        let (enabled, num_estimators) = match doc {
            ConfigDocument::Legacy { enabled } => (enabled, None),
            ConfigDocument::Inference {
                enabled,
                num_estimators,
            } => {
                require((1..=32).contains(&num_estimators), Violation::Config)?;
                (enabled, Some(num_estimators))
            }
        };
        Ok(Self {
            enabled,
            num_estimators,
            pin: accepted_sha256.to_owned(),
        })
    }

    /// File-selected estimator count; legacy v1 leaves the choice to the caller.
    pub fn num_estimators(&self) -> Option<u8> {
        self.num_estimators
    }

    /// Disabled preparation never calls the supplied loader/evaluator.
    /// Enabled preparation preserves its errors; it does not dispatch inference.
    pub fn prepare(
        &self,
        prepare: impl FnOnce() -> Result<AdviceRequest, AdviceError>,
    ) -> Result<AdvicePreparation, AdviceError> {
        let outcome = if self.enabled {
            let request = prepare()?;
            require(
                self.num_estimators
                    .is_none_or(|n| n == request.document.num_estimators),
                Violation::Config,
            )?;
            PreparationOutcome::Prepared(Box::new(request))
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
