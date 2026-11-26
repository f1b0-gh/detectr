//! Host-only association of independently accepted runtime specifications and reports.
//! lo-spec owns Markdown interpretation and execution; this module checks custody.
use super::artifacts::{Files, file, text};
use crate::BuildError;
use crate::contracts::codec::{decode, digest, encode};
use crate::tooling::authoring::{invalid, io, read_source, relative};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const FILE_LIMIT: usize = 2 * 1024 * 1024;
const COMPONENT_LIMIT: usize = 4 * 1024 * 1024;
const TREE_LIMIT: usize = 16 * 1024 * 1024;
const COMPONENT_PROFILE: &str = "bounded-analysis-v1";
const PROFILE: &str = "detectr.runtime-specification/1";

fn contract(source: enrichr::Error) -> BuildError {
    BuildError::Contract {
        path: "runtime-specs".into(),
        source: Box::new(source.into()),
    }
}
fn value(bytes: &[u8]) -> Result<Value, BuildError> {
    decode(bytes).map_err(contract)
}
fn pin(value: &impl Serialize) -> Result<String, BuildError> {
    Ok(digest(&encode(value).map_err(contract)?))
}
use crate::contracts::is_sha256 as hash;
fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    format: u8,
    spec_digest: String,
    bindings_digest: String,
    coverage: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bindings {
    format: u8,
    bindings: BTreeMap<String, Binding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    target: String,
    component: String,
    export: String,
    component_profile: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    cases: Vec<Value>,
}
fn bindings(bytes: &[u8]) -> Result<Bindings, BuildError> {
    let bindings: Bindings = decode(bytes).map_err(contract)?;
    if bindings.format != 1 || bindings.bindings.len() != 1 {
        return Err(invalid(
            "bindings.json",
            "expected one pure runtime binding",
        ));
    }
    for (name, binding) in &bindings.bindings {
        relative(&binding.component)?;
        if !label(name)
            || binding.target != "wasip3"
            || binding.export != "evaluate"
            || binding.component_profile != COMPONENT_PROFILE
        {
            return Err(invalid(
                "bindings.json",
                "expected bounded-analysis-v1 wasip3 evaluate binding",
            ));
        }
    }
    Ok(bindings)
}

// Separate from guard custody: only the exact declared component may exceed 2 MiB.
fn snapshot(root: &Path) -> Result<Files, BuildError> {
    let metadata = fs::symlink_metadata(root).map_err(|error| io(root, error))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid(
            "runtime-specs",
            "expected directory without symlinks",
        ));
    }
    let declaration = read_source(root, "bindings.json", FILE_LIMIT)?;
    if declaration.len() > FILE_LIMIT {
        return Err(invalid("bindings.json", "file limit exceeded"));
    }
    let bindings = bindings(&declaration)?;
    let component = &bindings
        .bindings
        .first_key_value()
        .ok_or_else(|| invalid("bindings.json", "missing binding"))?
        .1
        .component;
    fn visit(
        root: &Path,
        directory: &Path,
        depth: usize,
        component: &str,
        budget: &mut (usize, usize),
        files: &mut Files,
    ) -> Result<(), BuildError> {
        if depth > 8 {
            return Err(invalid("runtime-specs", "directory depth exceeds 8"));
        }
        for entry in fs::read_dir(directory).map_err(|error| io(directory, error))? {
            let entry = entry.map_err(|error| io(directory, error))?;
            budget.0 = budget
                .0
                .checked_sub(1)
                .ok_or_else(|| invalid("runtime-specs", "directory entry limit exceeded"))?;
            let path = entry.path();
            let name = path
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .ok_or_else(|| invalid("runtime-specs", "invalid relative UTF-8 path"))?;
            relative(name)?;
            let kind = entry.file_type().map_err(|error| io(&path, error))?;
            if kind.is_dir() {
                visit(root, &path, depth + 1, component, budget, files)?;
            } else if kind.is_file() {
                let limit = if name == component {
                    COMPONENT_LIMIT
                } else {
                    FILE_LIMIT
                }
                .min(budget.1);
                let bytes = read_source(root, name, limit)?;
                if bytes.len() > limit || files.len() == 128 {
                    return Err(invalid(name, "file or aggregate limit exceeded"));
                }
                budget.1 -= bytes.len();
                files.insert(name.into(), bytes);
            } else {
                return Err(invalid(name, "symlinks and special files are not allowed"));
            }
        }
        Ok(())
    }
    let mut files = Files::new();
    visit(root, root, 0, component, &mut (256, TREE_LIMIT), &mut files)?;
    if file(&files, "bindings.json")? != declaration {
        return Err(invalid("bindings.json", "binding changed during snapshot"));
    }
    Ok(files)
}

struct Inventory {
    public: Value,
    cases: BTreeMap<String, Value>,
}
fn inventory(files: &Files) -> Result<Inventory, BuildError> {
    let baseline: Baseline = decode(file(files, "lo-spec.lock.json")?).map_err(contract)?;
    let declarations = value(file(files, "bindings.json")?)?;
    let bindings = bindings(file(files, "bindings.json")?)?;
    let (name, binding) = bindings
        .bindings
        .first_key_value()
        .ok_or_else(|| invalid("bindings.json", "missing runtime binding"))?;
    let sources: BTreeMap<_, _> = files
        .iter()
        .filter(|(name, _)| name.ends_with(".md") || name.as_str() == "domain.json")
        .map(|(name, bytes)| (name, digest(bytes)))
        .collect();
    if baseline.format != 1
        || baseline.spec_digest != pin(&sources)?
        || baseline.bindings_digest != pin(&declarations)?
        || baseline.coverage.is_empty()
        || baseline.coverage.len() > 128
        || files.contains_key("domain.json")
    {
        return Err(invalid(
            "runtime-specs",
            "stale baseline or unsupported runtime coverage",
        ));
    }
    let component_pin = digest(file(files, &binding.component)?);
    let implementation_bytes = file(files, "references/implementation.json")?;
    let implementation = value(implementation_bytes)?;
    let implementation_pin = digest(implementation_bytes);
    if implementation["format"] != "detectr.spec-implementation/1"
        || implementation["profile"] != PROFILE
        || implementation["lo_spec_target"] != "wasip3"
        || implementation["component_sha256"] != component_pin
        || implementation["guest_lock_sha256"] != digest(file(files, "references/Cargo.lock")?)
    {
        return Err(invalid(
            "implementation",
            "runtime component, profile or guest lock identity mismatch",
        ));
    }
    let recorded_sources = implementation["sources"]
        .as_object()
        .ok_or_else(|| invalid("implementation", "source record missing"))?;
    if recorded_sources.is_empty() || recorded_sources.len() > 4096 {
        return Err(invalid("implementation", "invalid source record size"));
    }
    for (name, pin) in recorded_sources {
        relative(name)?;
        if !pin.as_str().is_some_and(hash) {
            return Err(invalid(name, "invalid recorded source hash"));
        }
    }
    let manifest: Manifest = decode(file(files, "references/cases.json")?).map_err(contract)?;
    if manifest.format != "detectr.runtime-cases/1"
        || manifest.cases.len() != baseline.coverage.len()
    {
        return Err(invalid("cases", "manifest does not cover baseline"));
    }
    let mut cases = BTreeMap::new();
    for case in manifest.cases {
        let id = text(&case, "id")?;
        let key = format!("{id}:wasip3");
        let source = text(&case, "source")?;
        if !label(id)
            || case.as_object().is_none_or(|map| map.len() != 7)
            || case["target"] != "wasip3"
            || case["binding"] != *name
            || !source.ends_with(".md")
            || !files.contains_key(source)
            || !case["line"].as_u64().is_some_and(|line| line > 0)
            || baseline.coverage.get(&key) != Some(&pin(&case)?)
            || cases.contains_key(&key)
        {
            return Err(invalid(
                "cases",
                "case coverage, source or binding mismatch",
            ));
        }
        observation(&case, &implementation_pin)?;
        cases.insert(key, case);
    }
    let artifacts = BTreeMap::from([(&binding.component, component_pin)]);
    let all_files: BTreeMap<_, _> = files
        .iter()
        .map(|(name, bytes)| (name, digest(bytes)))
        .collect();
    let public = json!({"format":"detectr.runtime-specification-inventory/1","profile":PROFILE,"target":"wasip3",
        "component_profile":COMPONENT_PROFILE,"specs_sha256":pin(&all_files)?,"specs_files_sha256":all_files,
        "spec_digest":baseline.spec_digest,"baseline_sha256":digest(file(files,"lo-spec.lock.json")?),"coverage":baseline.coverage,
        "binding":name,"binding_digest":pin(&declarations["bindings"][name])?,"artifact_digest":pin(&artifacts)?,"files_sha256":artifacts,
        "implementation_sha256":implementation_pin,"implementation":implementation});
    Ok(Inventory { public, cases })
}

// This checks association fields, not runtime semantics. Genuine execution is
// established by the independently accepted report, never by replaying here.
fn observation<'a>(
    case: &'a Value,
    implementation_pin: &str,
) -> Result<(&'a str, &'static str, String), BuildError> {
    let input = &case["input"];
    let observed = &case["expect"];
    if input["implementation_sha256"] != implementation_pin
        || observed["implementation_sha256"] != implementation_pin
        || observed["input_sha256"] != pin(input)?
        || encode(input).map_err(contract)?.len() > 64 * 1024
        || encode(observed).map_err(contract)?.len() > 128 * 1024
    {
        return Err(invalid(
            "observation",
            "input or implementation identity mismatch",
        ));
    }
    let profile = text(observed, "format")?;
    let package_pin = pin(&input["package"])?;
    let (input_profile, kind, receipt_format) = match profile {
        "detectr.detection-spec-observation/1" => (
            "detectr.detection-spec-case/1",
            "sigma",
            "detectr.matches/1",
        ),
        "detectr.stream-spec-observation/1" => (
            "detectr.stream-spec-case/1",
            "sigma",
            "detectr.stream-receipt/1",
        ),
        "detectr.ioc-spec-observation/1" => {
            ("detectr.ioc-spec-case/1", "ioc", "detectr.ioc-alerts/2")
        }
        _ => {
            return Err(invalid(
                "observation",
                "unsupported runtime observation profile",
            ));
        }
    };
    if input["format"] != input_profile
        || (kind == "ioc"
            && !matches!(
                input["package"]["format"].as_str(),
                Some("detectr.ioc-package/1" | "detectr.ioc-package/2")
            ))
        || (kind == "sigma"
            && !matches!(
                input["package"]["format"].as_str(),
                Some("detectr.package/1" | "detectr.package/2")
            ))
    {
        return Err(invalid(
            "observation",
            "input and package profiles disagree",
        ));
    }
    let check_receipt = |receipt: &Value| -> Result<(), BuildError> {
        if receipt["format"] != receipt_format || receipt["package_sha256"] != package_pin {
            return Err(invalid(
                "observation",
                "receipt package identity or profile mismatch",
            ));
        }
        Ok(())
    };
    if kind == "sigma" && input_profile == "detectr.detection-spec-case/1" {
        check_receipt(&observed["receipt"])?;
    } else {
        let steps = observed["steps"]
            .as_array()
            .ok_or_else(|| invalid("observation", "steps missing"))?;
        let inputs = input["steps"]
            .as_array()
            .ok_or_else(|| invalid("observation", "input steps missing"))?;
        if steps.is_empty() || steps.len() > 16 || steps.len() != inputs.len() {
            return Err(invalid("observation", "step coverage mismatch"));
        }
        for step in steps {
            check_receipt(&step["receipt"])?;
            if kind == "sigma"
                && (step["checkpoint"]["format"] != "detectr.stream-checkpoint/1"
                    || step["checkpoint"]["package_sha256"] != package_pin
                    || !step["receipt"]["checkpoint_sha256"]
                        .as_str()
                        .is_some_and(hash))
            {
                return Err(invalid("observation", "checkpoint identity mismatch"));
            }
        }
    }
    Ok((profile, kind, package_pin))
}

/// Inventory retained runtime specs without accepting them or executing cases.
/// The caller must independently accept `specs_sha256`, the digest of the complete
/// canonical file-hash map. Keep the caller-owned tree stable during this call.
pub fn runtime_specification_inventory(root: &Path) -> Result<Value, BuildError> {
    Ok(inventory(&snapshot(root)?)?.public)
}

/// Associate an independently accepted genuine lo-spec report with exact retained
/// runtime inputs/artifacts. Digests bind bytes; they neither authenticate the
/// verifier nor authorize deployment. Source provenance is the retained historical
/// implementation record, not a claim that this host was built from those sources.
pub fn qualify_runtime(
    root: &Path,
    accepted_specs_sha256: &str,
    report_bytes: &[u8],
    accepted_report_sha256: &str,
) -> Result<Value, BuildError> {
    qualify_files(
        &snapshot(root)?,
        accepted_specs_sha256,
        report_bytes,
        accepted_report_sha256,
    )
}
fn qualify_files(
    files: &Files,
    accepted_specs_sha256: &str,
    report_bytes: &[u8],
    accepted_report_sha256: &str,
) -> Result<Value, BuildError> {
    if !hash(accepted_specs_sha256)
        || !hash(accepted_report_sha256)
        || report_bytes.len() > FILE_LIMIT
        || digest(report_bytes) != accepted_report_sha256
    {
        return Err(invalid("report", "accepted report digest or size mismatch"));
    }
    let inventory = inventory(files)?;
    if inventory.public["specs_sha256"] != accepted_specs_sha256 {
        return Err(invalid(
            "runtime-specs",
            "accepted specification inventory digest mismatch",
        ));
    }
    let report = value(report_bytes)?;
    if report["format"] != 1
        || report["verifier_profile"] != "lo-spec-native/1"
        || report["status"] != "passed"
        || report["target"] != "wasip3"
        || report["component_profile_approval"] != COMPONENT_PROFILE
        || report["spec_digest"] != inventory.public["spec_digest"]
        || !hash(text(&report, "worker_digest")?)
        || !hash(text(&report, "bridge_digest")?)
    {
        return Err(invalid(
            "report",
            "not a passing runtime report for this specification and profile",
        ));
    }
    let rows = report["results"]
        .as_array()
        .ok_or_else(|| invalid("report", "results missing"))?;
    let mut seen = BTreeSet::new();
    let mut groups: BTreeMap<(&str, &str, String), Vec<String>> = BTreeMap::new();
    for row in rows {
        let key = format!("{}:wasip3", text(row, "id")?);
        let case = inventory
            .cases
            .get(&key)
            .ok_or_else(|| invalid("report", "unexpected case"))?;
        if !seen.insert(key.clone())
            || row["status"] != "passed"
            || row["component_profile"] != COMPONENT_PROFILE
            || row.get("input").is_some()
            || row.get("observed").is_none()
            || row["expected"] != row["observed"]
            || row["expected"] != case["expect"]
            || ["id", "target", "source", "line", "binding"]
                .iter()
                .any(|name| row[name] != case[name])
            || [
                "spec_digest",
                "binding_digest",
                "artifact_digest",
                "files_sha256",
            ]
            .iter()
            .any(|name| row[name] != inventory.public[name])
        {
            return Err(invalid(
                "report",
                "case coverage, observation or implementation identity mismatch",
            ));
        }
        let identity = observation(case, text(&inventory.public, "implementation_sha256")?)?;
        groups.entry(identity).or_default().push(key);
    }
    if seen.len() != inventory.cases.len() {
        return Err(invalid("report", "missing required cases"));
    }
    let observations: Vec<_> = groups
        .into_iter()
        .map(|((profile, kind, package), cases)| {
            json!({
        "observation_profile":profile,"package_kind":kind,"package_sha256":package,"cases":cases})
        })
        .collect();
    Ok(
        json!({"format":"detectr.runtime-qualification/1","status":"passed","profile":PROFILE,
        "specification":inventory.public,"report_sha256":accepted_report_sha256,
        "worker_sha256":report["worker_digest"],"bridge_sha256":report["bridge_digest"],"verifier":report["verifier"],
        "cases":seen,"observations":observations,
        "scope":"Exact retained runtime observations and package associations only. No verifier authentication, deployment authorization, hermetic build attestation, or live provider qualification."}),
    )
}

#[cfg(test)]
#[path = "runtime_qualification_tests.rs"]
mod tests;
