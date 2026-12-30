use crate::contracts::codec::{digest, encode};
use crate::{Error, Mode, Package, Violation};
use enrichr::valid_text;
use rsigma_antalya_runner::source::{SourceManifest, prepare_scan};
use serde::Serialize;
use serde_json::Value;
mod roles;
mod selection;
pub use crate::corpus::CorpusSelection;
pub use roles::{
    CoveredSqlRoles, SqlCoverageInput, SqlRoleSelection, prepare_sql_roles,
    prepare_sql_roles_covered,
};
mod execution;
pub use execution::{
    SqlCompletion, SqlCorrelationAnchor, SqlCorrelationMatch, SqlCorrelationReceipt, SqlDescriptor,
    SqlMatch, SqlReceipt, SqlResultBinding, SqlTask,
};
mod assessment;
pub use assessment::{RetainedSqlEvents, SqlAssessmentInput, SqlObservation, assess_sql};
mod evidence;
pub use evidence::{
    SqlCorrelationAssessmentInput, SqlCorrelationObservation, SqlEvidenceBinding,
    SqlEvidenceResult, SqlEvidenceTask, assess_sql_correlation, prepare_sql_evidence,
};

#[derive(Debug, Serialize)]
pub struct SqlQuery {
    pub rule_id: String,
    pub sql: String,
}
#[derive(Debug, Serialize)]
pub struct SqlPlan {
    pub format: &'static str,
    pub package_sha256: String,
    pub source_sha256: String,
    pub source: Value,
    pub queries: Vec<SqlQuery>,
}
/// Prepare real rsigma-antalya queries. This is not execution or a processing receipt.
pub fn plan_sql(package: &Package, manifest: &Value) -> Result<SqlPlan, Error> {
    let tasks = prepare_sql(package, manifest)?;
    let plan = SqlPlan {
        format: "detectr.sql-plan/1",
        package_sha256: package.pin.clone(),
        source_sha256: digest(&encode(manifest)?),
        source: manifest.clone(),
        queries: tasks
            .into_iter()
            .map(|task| SqlQuery {
                rule_id: task.query().rule_id().into(),
                sql: task.query().sql().into(),
            })
            .collect(),
    };
    encode(&plan)?;
    Ok(plan)
}

/// Prepare finite, parameterized tasks without I/O. The host retains the package
/// and source artifacts, authorizes each SELECT and owns its runner lifecycle.
pub fn prepare_sql(package: &Package, manifest: &Value) -> Result<Vec<SqlTask>, Error> {
    prepare_sql_inner(package, manifest, false)
}

/// Select a declared Normalizr profile and exact normalization version before
/// source identity checks and correlation. The host admits the projection plan
/// and normalization selection; physical field projection remains its contract.
/// A package must share one compatible semantic logsource in this first profile.
pub fn prepare_sql_selected(
    package: &Package,
    manifest: &Value,
    projection: &crate::ProjectionPlan,
    selection: &crate::CorpusSelection,
) -> Result<Vec<SqlTask>, Error> {
    selection.validate()?;
    let logsource = projection.sql_logsource(&selection.profile, &selection.schema_sha256)?;
    for rule in &package.collection.rules {
        if rule
            .logsource
            .product
            .as_ref()
            .is_some_and(|s| s != &logsource.product)
            || rule
                .logsource
                .category
                .as_ref()
                .is_some_and(|s| s != &logsource.category)
            || rule
                .logsource
                .service
                .as_ref()
                .is_some_and(|s| Some(s) != logsource.service.as_ref())
            || !rule.logsource.custom.is_empty()
        {
            return Err(Error::Contract(Violation::Source));
        }
    }
    // Validate the original scope through the same bounded admission as ordinary
    // tasks. No preexisting filter or unsupported source feature may be hidden.
    let _ = source_context(package, manifest, false)?;
    if manifest["version"] != 1 {
        return Err(Error::Contract(Violation::Source));
    }
    validate_occurrence_column(manifest)?;
    let reference = digest(&encode(&(
        "detectr.sql-corpus/1",
        projection.pin(),
        selection,
    ))?);
    let selected = selection::single(manifest, reference, roles::metadata(selection))?;
    prepare_sql_inner(package, &selected, true)
}

fn prepare_sql_inner(
    package: &Package,
    manifest: &Value,
    selected: bool,
) -> Result<Vec<SqlTask>, Error> {
    prepare_sql_collection(package, &package.collection, manifest, selected)
}
fn validate_occurrence_column(manifest: &Value) -> Result<(), Error> {
    if manifest["source"]["event_id"] == "normalized_record_id"
        || manifest["source"]["sources"]
            .as_array()
            .is_none_or(|sources| {
                sources.iter().any(|source| {
                    !matches!(
                        source["columns"]["normalized_record_id"].as_str(),
                        Some("String" | "LowCardinality(String)")
                    )
                })
            })
    {
        return Err(Error::Contract(Violation::Source));
    }
    Ok(())
}
fn prepare_sql_collection(
    package: &Package,
    collection: &rsigma_parser::SigmaCollection,
    manifest: &Value,
    selected: bool,
) -> Result<Vec<SqlTask>, Error> {
    if package.checks.iter().any(|check| {
        package
            .collection
            .correlations
            .iter()
            .any(|r| r.id.as_deref() == Some(check.rule_id.as_str()))
    }) {
        return Err(Error::Contract(Violation::Checks));
    }
    let (source, window, context) = source_context(package, manifest, selected)?;
    prepare_scan(collection, &source, window)?
        .into_iter()
        .map(|query| {
            if !matches!(
                query.hit_profile(),
                Some(
                    rsigma_antalya_runner::alerts::HitProfile::Detection { .. }
                        | rsigma_antalya_runner::alerts::HitProfile::Correlation { .. }
                )
            ) {
                return Err(Error::Contract(Violation::Mode));
            }
            let mut context = context.clone();
            if selected {
                let retained = query
                    .source_manifest()
                    .ok_or(Error::Contract(Violation::Source))?;
                context.source_sha256 = digest(&encode(retained)?);
                context.window = retained["window"].clone();
            }
            Ok(SqlTask { query, context })
        })
        .collect()
}

fn source_context(
    package: &Package,
    manifest: &Value,
    selected: bool,
) -> Result<
    (
        SourceManifest,
        rsigma_antalya_runner::source::ScanWindow,
        execution::Context,
    ),
    Error,
> {
    if package.mode != Mode::Sql {
        return Err(Error::Contract(Violation::Mode));
    }
    crate::contracts::validate_values(std::iter::once(manifest))?;
    let bytes = encode(manifest)?;
    if bytes.len() > 32_768
        || if selected {
            manifest["version"] != selection::VERSION
        } else {
            manifest["version"] != 1 && manifest["version"] != 5
        }
        || manifest["source"].get("swarm").is_some()
        || manifest["source"].get("lease").is_some()
        || manifest["source"]["sources"].as_array().is_none_or(|s| {
            s.is_empty()
                || s.iter().any(|v| {
                    !matches!(
                        v["version"]["kind"].as_str(),
                        Some("sealed_hot" | "iceberg")
                    ) || v.get("projection").is_some()
                        || v.get("column_mapping").is_some()
                })
        })
    {
        return Err(Error::Contract(Violation::Source));
    }
    let (source, window) = SourceManifest::restore(manifest)?;
    let text = |key: &str| {
        manifest["source"][key]
            .as_str()
            .filter(|s| valid_text(s))
            .map(str::to_owned)
            .ok_or(Error::Contract(Violation::Source))
    };
    let context = execution::Context {
        package_sha256: package.pin.clone(),
        source_sha256: digest(&bytes),
        tenant: text("tenant")?,
        dataset: text("dataset")?,
        window: manifest["window"].clone(),
        nanoseconds: window.is_nanoseconds(),
        from: window.from_ticks(),
        to: window.to_ticks(),
        limits: crate::TaskLimits::default(),
    };
    Ok((source, window, context))
}
