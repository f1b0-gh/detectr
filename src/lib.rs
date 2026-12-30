//! Detection meaning and finite adapters; Pipelinr owns durable execution.
#![forbid(unsafe_code)]
#[cfg(all(test, feature = "authoring", unix))]
#[path = "../tests/support/mod.rs"]
mod test_support;
#[cfg(feature = "authoring")]
pub mod tooling;
#[cfg(feature = "authoring")]
pub use tooling::{BuildError, build_package, build_package_with_specs, check_package};
pub mod advice;
pub mod assessment;
pub mod coverage;
pub mod decision;
pub use decision::{
    DecisionDisposition, DecisionPolicy, GuardedDecision, RetainedDecisionEvidence, decide,
    decide_match, decide_stream,
};
#[cfg(feature = "sql")]
pub use decision::{decide_sql, decide_sql_correlation};
mod findings;
pub use findings::finding_publications;
pub mod guidance;
pub use guidance::{
    AnalystGuide, BoundGuide, GuideBinding, GuideIndex, GuideKind, GuideReference,
    GuideReferenceMetadata,
};
pub mod ioc;
pub mod matching;
pub mod projection;
#[cfg(feature = "registry")]
pub mod registry;
pub use projection::{
    NormalizedSource, ProjectedBatch, ProjectionPlan, ProjectionReceipt, RetainedNormalizedInput,
    TimestampPolicy, project_events,
};
#[cfg(feature = "authoring")]
pub use tooling::{qualify_runtime, runtime_specification_inventory};
pub mod specification;
#[cfg(feature = "authoring")]
pub use tooling::qualify_package;
#[cfg(feature = "sql")]
pub mod sql;
pub use specification::{
    DetectionSpecObservation, IocSpecObservation, IocSpecStep, SpecGuardObservation,
    SpecObservation, SpecProposalObservation, StreamSpecObservation, encode_specification_case,
    observe_detection_specification, observe_guard_specification, observe_ioc_specification,
    observe_specification, observe_specification_case, observe_stream_specification,
};
#[cfg(feature = "sql")]
mod corpus;
#[cfg(feature = "publication")]
pub mod publication;
/// Compatibility path for the publication contracts.
#[cfg(feature = "publication")]
pub use publication as storage;
pub mod contracts;
pub mod diagnostics;
pub mod inspection;
pub mod limits;
#[cfg(any(feature = "authoring", feature = "ursus"))]
mod process;
#[cfg(feature = "sql-admission")]
mod sql_profile;
#[cfg(feature = "ursus")]
pub mod ursus;
#[cfg(feature = "sql")]
pub use corpus::CorpusSelection;
pub use limits::TaskLimits;
pub mod stream;
pub use assessment::{
    Assessment, MatchAssessmentInput, MissingSubject, MultiAssessment, Status, assess,
};
pub use ioc::{
    FeedStatus, Indicator, IndicatorMatch, IocAlert, IocBinding, IocCoverage, IocKind, IocPackage,
    IocReceipt, IocSnapshot, PreparedIocs, match_iocs,
};
pub use matching::RuleStatusMismatch;
pub use matching::{
    Batch, Check, Event, LogSource, Mode, Observation, Package, Receipt, SubjectFrom, evaluate,
};
pub use rsigma_parser::Status as RuleStatus;
#[cfg(feature = "sql")]
pub use sql::{
    CoveredSqlRoles, RetainedSqlEvents, SqlAssessmentInput, SqlCompletion, SqlCorrelationAnchor,
    SqlCorrelationAssessmentInput, SqlCorrelationMatch, SqlCorrelationObservation,
    SqlCorrelationReceipt, SqlCoverageInput, SqlDescriptor, SqlEvidenceBinding, SqlEvidenceResult,
    SqlEvidenceTask, SqlMatch, SqlObservation, SqlPlan, SqlQuery, SqlReceipt, SqlResultBinding,
    SqlRoleSelection, SqlTask, assess_sql, assess_sql_correlation, plan_sql, prepare_sql,
    prepare_sql_evidence, prepare_sql_roles, prepare_sql_roles_covered, prepare_sql_selected,
};
pub use stream::{
    CapacityPolicy, MissingStreamSubject, RetainedStreamEvents, RetainedStreamReceipt,
    StreamAssessment, StreamAssessmentInput, StreamCheckpoint, StreamConfig, StreamCorrelation,
    StreamDegradation, StreamEvaluator, StreamEventRef, StreamMatch, StreamObservation,
    StreamReceipt, StreamResult, StreamTask, assess_stream, run_stream,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    Version,
    Package,
    Rules,
    Batch,
    Event,
    Checks,
    Evidence,
    Mode,
    Limit,
    Source,
    Arguments,
    Guidance,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("correlation {rule_id} requires a count above the per-group limit of {limit}")]
    CountCapacity { rule_id: String, limit: usize },
    #[cfg(feature = "ursus")]
    #[error("Ursus snapshot execution failed")]
    Ursus(#[from] ursus::UrsusError),
    #[cfg(feature = "registry")]
    #[error("registry admission failed")]
    Registry(#[from] rsigma_data::registry::RegistryError),
    #[cfg(feature = "registry")]
    #[error("operational clock failed")]
    Clock(#[from] std::time::SystemTimeError),
    #[error("native correlation snapshot import failed")]
    Snapshot(#[from] rsigma_eval::SnapshotImportError),
    #[cfg(feature = "publication")]
    #[error("storage admission failed")]
    Storage(#[from] storage::StorageError),
    #[cfg(feature = "authoring")]
    #[error(transparent)]
    Authoring(#[from] BuildError),
    #[error("invalid guide reference UTF-8")]
    GuideUtf8(#[from] std::str::Utf8Error),
    #[error("invalid normalized event timestamp")]
    Timestamp(#[from] time::error::Parse),
    #[error("normalized event timestamp formatting failed")]
    TimestampFormat(#[from] time::error::Format),
    #[error("invalid native timestamp: {0}")]
    Time(#[from] contracts::TimeError),
    #[error("invalid or unsupported detection contract: {0:?}")]
    Contract(Violation),
    #[error("evidence contract failed")]
    Evidence(#[from] enrichr::Error),
    #[error("Sigma parsing failed")]
    Parse(#[from] rsigma_parser::SigmaParserError),
    #[error("Sigma compilation failed")]
    Compile(#[from] rsigma_eval::EvalError),
    #[cfg(feature = "sql")]
    #[error("SQL source contract failed")]
    Source(#[from] rsigma_antalya_runner::source::SourceError),
    #[cfg(feature = "sql")]
    #[error("SQL preparation failed")]
    Sql(#[from] rsigma_antalya_runner::Error),
    #[error("invalid IP address or endpoint")]
    Address(#[from] std::net::AddrParseError),
    #[error("invalid IP prefix length")]
    PrefixLength(#[from] std::num::ParseIntError),
    #[cfg(feature = "sql")]
    #[error("Antalya request contract failed")]
    Antalya(#[from] antalya_rs::Error),
    #[cfg(feature = "sql")]
    #[error("SQL result decoding failed")]
    SqlResult(#[from] rsigma_antalya_runner::alerts::AlertError),
    #[cfg(feature = "sql")]
    #[error("SQL deployment binding failed")]
    SqlDeployment(#[from] rsigma_antalya_runner::deployment::DeploymentError),
    #[cfg(feature = "sql")]
    #[error("SQL interval planning failed")]
    SqlSchedule(#[from] rsigma_antalya_runner::scheduler::ScheduleError),
    #[cfg(feature = "sql")]
    #[error("SQL contribution output failed")]
    SqlOutput(#[from] rsigma_antalya_runner::output::OutputError),
}
