//! Rule-to-corpus binding without moving semantic policy into the SQL runner.
use super::*;
use crate::{CorpusSelection, ProjectionPlan};
use rsigma_parser::{
    ConditionExpr, Detection, DetectionItem, FieldSpec, Modifier, SelectorPattern, SigmaValue,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlRoleSelection {
    pub role: String,
    pub rule_ids: Vec<String>,
    pub selection: CorpusSelection,
}

/// Bind each base rule to one exact role before correlation. Distinct profiles
/// share a direct scalar source and snapshot; overlapping occurrence identities
/// with conflicting selected representations remain an explicit source refusal.
pub fn prepare_sql_roles(
    package: &Package,
    manifest: &Value,
    projection: &ProjectionPlan,
    roles: &[SqlRoleSelection],
) -> Result<Vec<SqlTask>, Error> {
    if !(2..=8).contains(&roles.len()) {
        return Err(Error::Contract(Violation::Limit));
    }
    let _ = source_context(package, manifest, false)?;
    if manifest["version"] != 1 {
        return Err(Error::Contract(Violation::Source));
    }
    validate_occurrence_column(manifest)?;
    let mut ordered: Vec<_> = roles.iter().collect();
    ordered.sort_by(|a, b| a.role.cmp(&b.role));
    let mut names = BTreeSet::new();
    let mut profiles = BTreeSet::new();
    let mut bindings = BTreeMap::new();
    let mut scopes = Vec::new();
    for role in &ordered {
        role.selection.validate()?;
        if !valid_text(&role.role)
            || !names.insert(&role.role)
            || !profiles.insert(&role.selection.profile)
            || role.rule_ids.is_empty()
            || role.rule_ids.len() > 32
        {
            return Err(Error::Contract(Violation::Source));
        }
        let logsource =
            projection.sql_logsource(&role.selection.profile, &role.selection.schema_sha256)?;
        for id in &role.rule_ids {
            let rule = package
                .collection
                .rules
                .iter()
                .find(|r| r.id.as_ref() == Some(id))
                .ok_or(Error::Contract(Violation::Rules))?;
            if bindings.insert(id, role.selection.clone()).is_some() {
                return Err(Error::Contract(Violation::Rules));
            }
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
        scopes.push(metadata(&role.selection));
    }
    if bindings.len() != package.collection.rules.len() {
        return Err(Error::Contract(Violation::Rules));
    }
    let reference = digest(&encode(&(
        "detectr.sql-roles/1",
        package.pin(),
        projection.pin(),
        &ordered,
    ))?);
    let selected = selection::multiple(manifest, reference, scopes)?;
    let mut collection = package.collection.clone();
    for rule in &mut collection.rules {
        let id = rule.id.as_ref().ok_or(Error::Contract(Violation::Rules))?;
        let selection = bindings.get(id).ok_or(Error::Contract(Violation::Rules))?;
        // Preserve selector membership, including private selections and N-of,
        // by moving user names under separate public/private prefixes.
        rule.detection.named = std::mem::take(&mut rule.detection.named)
            .into_iter()
            .map(|(name, value)| (rename(&name), value))
            .collect();
        let guard = "_detectr_scope";
        rule.detection.named.insert(
            guard.into(),
            Detection::AllOf(
                metadata(selection)
                    .into_iter()
                    .map(|(name, value)| DetectionItem {
                        field: FieldSpec::new(Some(name), vec![Modifier::Cased]),
                        values: vec![SigmaValue::from_raw_string(&value)],
                    })
                    .collect(),
            ),
        );
        for condition in &mut rule.detection.conditions {
            rename_condition(condition);
            *condition = ConditionExpr::And(vec![
                condition.clone(),
                ConditionExpr::Identifier(guard.into()),
            ]);
        }
        rule.detection.condition_strings = rule
            .detection
            .conditions
            .iter()
            .map(ToString::to_string)
            .collect();
    }
    prepare_sql_collection(package, &collection, &selected, true)
}
pub(super) fn metadata(s: &CorpusSelection) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("profile".into(), s.profile.clone()),
        ("mapping".into(), s.mapping.clone()),
        ("schema_sha256".into(), s.schema_sha256.clone()),
        (
            "implementation_sha256".into(),
            s.implementation_sha256.clone(),
        ),
    ])
}
fn rename(s: &str) -> String {
    format!(
        "{}{s}",
        if s.starts_with('_') {
            "_detectr_original_"
        } else {
            "detectr_original_"
        }
    )
}
fn rename_condition(c: &mut ConditionExpr) {
    match c {
        ConditionExpr::Identifier(name) => *name = rename(name),
        ConditionExpr::And(v) | ConditionExpr::Or(v) => {
            for c in v {
                rename_condition(c);
            }
        }
        ConditionExpr::Not(c) => rename_condition(c),
        ConditionExpr::Selector { pattern, .. } => {
            *pattern = match pattern {
                SelectorPattern::Them => SelectorPattern::Pattern("detectr_original_*".into()),
                SelectorPattern::Pattern(s) => SelectorPattern::Pattern(rename(s)),
            }
        }
    }
}

/// Requirements are checked against the ACTUAL admitted rule-role bindings.
pub struct SqlCoverageInput<'a> {
    pub requirements: &'a [crate::coverage::CoverageRequirement],
    pub sources: &'a [crate::coverage::SourceCoverage],
    pub evaluated_at_us: i64,
}
pub struct CoveredSqlRoles {
    pub tasks: Vec<SqlTask>,
    pub coverage: crate::coverage::CoverageReport,
    pub temporal_uncertainty: bool,
    pub role_selection_pins: BTreeMap<String, String>,
}
/// Conservative admission for covered role evaluations. No executable tasks are
/// returned with missing source coverage or nonzero/unknown correlation clock
/// error. Planning without this claim remains available via prepare_sql_roles.
pub fn prepare_sql_roles_covered(
    package: &Package,
    manifest: &Value,
    projection: &ProjectionPlan,
    roles: &[SqlRoleSelection],
    input: &SqlCoverageInput<'_>,
) -> Result<CoveredSqlRoles, Error> {
    let mut tasks = prepare_sql_roles(package, manifest, projection, roles)?;
    let expected: BTreeSet<_> = roles.iter().map(|r| r.role.as_str()).collect();
    let supplied: BTreeSet<_> = input.requirements.iter().map(|r| r.role.as_str()).collect();
    if expected != supplied {
        return Err(Error::Contract(Violation::Source));
    }
    let from = manifest["window"]["scan_from"]
        .as_i64()
        .ok_or(Error::Contract(Violation::Source))?;
    let to = manifest["window"]["to"]
        .as_i64()
        .ok_or(Error::Contract(Violation::Source))?;
    // Coverage receipts use microseconds. Require the complete enclosing interval,
    // including the last partial microsecond of a nanosecond scan.
    let (from, to) = if manifest["window"]["unit"] == "nanoseconds" {
        (
            from.div_euclid(1000),
            to.div_euclid(1000) + i64::from(to.rem_euclid(1000) != 0),
        )
    } else {
        (from, to)
    };
    let tenant = manifest["source"]["tenant"]
        .as_str()
        .ok_or(Error::Contract(Violation::Source))?;
    for r in input.requirements {
        if r.tenant != tenant || r.window != (crate::coverage::Interval { from, to }) {
            return Err(Error::Contract(Violation::Source));
        }
    }
    let coverage =
        crate::coverage::assess_coverage(input.requirements, input.sources, input.evaluated_at_us)?;
    let temporal_uncertainty = !package.collection.correlations.is_empty()
        && input.requirements.iter().any(|r| {
            input
                .sources
                .iter()
                .find(|s| s.tenant == r.tenant && s.source == r.source)
                .is_none_or(|s| s.clock_error_us != Some(0))
        });
    if !coverage.sufficient() || temporal_uncertainty {
        tasks.clear();
    }
    let role_selection_pins = roles
        .iter()
        .map(|r| Ok((r.role.clone(), r.selection.pin()?)))
        .collect::<Result<_, Error>>()?;
    Ok(CoveredSqlRoles {
        tasks,
        coverage,
        temporal_uncertainty,
        role_selection_pins,
    })
}
