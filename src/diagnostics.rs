//! Safe diagnostic views. Original typed errors and source chains remain authoritative.
use crate::{Error, Violation};
use serde::Serialize;
use std::error::Error as StdError;

#[derive(Debug, Serialize)]
pub struct Diagnostic {
    pub format: &'static str,
    pub code: &'static str,
    pub message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<&'static str>,
    pub causes: Vec<&'static str>,
    pub causes_truncated: bool,
}
impl Diagnostic {
    pub fn new(code: &'static str, message: &'static str, field: Option<&'static str>) -> Self {
        Self {
            format: "detectr.diagnostic/1",
            code,
            message,
            field,
            causes: Vec::new(),
            causes_truncated: false,
        }
    }
    /// Records bounded cause categories, never source Display text or input values.
    pub fn from_error(error: &(dyn StdError + 'static)) -> Self {
        let (code, message, field) = classify(error);
        let mut out = Self::new(code, message, field);
        let mut cause = error.source();
        while let Some(error) = cause {
            if out.causes.len() == 8 {
                out.causes_truncated = true;
                break;
            }
            out.causes.push(classify(error).0);
            cause = error.source();
        }
        out
    }
}
fn classify(
    error: &(dyn StdError + 'static),
) -> (&'static str, &'static str, Option<&'static str>) {
    if let Some(error) = error.downcast_ref::<crate::contracts::TimeError>() {
        return match error {
            crate::contracts::TimeError::PrecisionLoss => (
                "time.precision_loss",
                "native whole-second conversion would lose timestamp precision",
                None,
            ),
            _ => (
                "time.invalid",
                "timestamp is outside the admitted range",
                None,
            ),
        };
    }
    if error.is::<crate::advice::AdviceError>() {
        return (
            "advice.invalid",
            "advice preparation or validation failed",
            None,
        );
    }
    if let Some(error) = error.downcast_ref::<Error>() {
        return match error {
            Error::Contract(v) => match v {
                Violation::Version => (
                    "contract.version",
                    "unsupported contract version",
                    Some("format"),
                ),
                Violation::Mode => (
                    "contract.mode",
                    "execution mode is unavailable or incompatible with this operation",
                    Some("mode"),
                ),
                Violation::Limit => (
                    "contract.limit",
                    "input or result exceeds the finite operation profile",
                    None,
                ),
                Violation::Source => (
                    "contract.source",
                    "source identity, scope or retained state is inconsistent",
                    None,
                ),
                Violation::Rules => (
                    "contract.rules",
                    "rules are invalid or unsupported by the selected engine",
                    Some("rules"),
                ),
                Violation::Checks => (
                    "contract.checks",
                    "evidence checks are inconsistent with the package",
                    Some("checks"),
                ),
                Violation::Arguments => ("command.arguments", "invalid command arguments", None),
                Violation::Package => (
                    "contract.package",
                    "invalid package metadata or binding",
                    None,
                ),
                Violation::Batch => ("contract.batch", "invalid batch scope or identity", None),
                Violation::Event => (
                    "contract.event",
                    "invalid event identity, time or fields",
                    None,
                ),
                Violation::Evidence => (
                    "contract.evidence",
                    "evidence does not satisfy the retained scope",
                    None,
                ),
                Violation::Guidance => (
                    "contract.guidance",
                    "guide does not match its declared binding",
                    None,
                ),
            },
            Error::Evidence(source) => classify(source),
            #[cfg(feature = "ursus")]
            Error::Ursus(_) => ("ursus.snapshot", "Ursus snapshot execution failed", None),
            Error::Time(source) => classify(source),
            #[cfg(feature = "authoring")]
            Error::Authoring(source) => classify(source),
            #[cfg(feature = "publication")]
            Error::Storage(source) => classify(source),
            Error::Parse(_) => (
                "sigma.parse",
                "Sigma document could not be parsed",
                Some("rules"),
            ),
            Error::Compile(_) => (
                "sigma.compile",
                "Sigma document could not be compiled",
                Some("rules"),
            ),
            #[cfg(feature = "sql")]
            Error::Source(_) => ("sql.source", "SQL source admission failed", None),
            #[cfg(feature = "sql")]
            Error::Sql(_) => ("sql.prepare", "SQL preparation failed", None),
            _ => (
                "detection.failure",
                "detection operation failed; inspect typed source causes",
                None,
            ),
        };
    }
    if let Some(error) = error.downcast_ref::<enrichr::Error>() {
        return match error {
            enrichr::Error::Io(_) => ("artifact.io", "artifact could not be read or written", None),
            enrichr::Error::Integrity => (
                "artifact.integrity",
                "artifact bytes do not match the accepted digest",
                None,
            ),
            _ => (
                "artifact.contract",
                "artifact encoding or contract is invalid",
                None,
            ),
        };
    }
    #[cfg(feature = "authoring")]
    if let Some(error) = error.downcast_ref::<crate::BuildError>() {
        return match error {
            crate::BuildError::Invalid { reason, .. } => ("authoring.invalid", reason, None),
            crate::BuildError::Checker { .. } => (
                "authoring.checker",
                "external specification checker failed",
                Some("specs"),
            ),
            crate::BuildError::Io { .. } => (
                "authoring.io",
                "authored input or output could not be accessed",
                None,
            ),
            crate::BuildError::Contract { source, .. } => classify(source.as_ref()),
            _ => (
                "authoring.parse",
                "authored source could not be parsed",
                None,
            ),
        };
    }
    #[cfg(feature = "publication")]
    if let Some(error) = error.downcast_ref::<crate::publication::StorageError>() {
        return match error {
            crate::publication::StorageError::Limit => (
                "publication.limit",
                "publication exceeds the finite profile",
                None,
            ),
            crate::publication::StorageError::Artifact(source) => classify(source),
            _ => (
                "publication.contract",
                "publication metadata or retained artifacts are inconsistent",
                None,
            ),
        };
    }
    if error.is::<std::io::Error>() {
        return ("io.failure", "I/O operation failed", None);
    }
    ("source.failure", "underlying operation failed", None)
}
impl Error {
    pub fn diagnostic(&self) -> Diagnostic {
        Diagnostic::from_error(self)
    }
}
