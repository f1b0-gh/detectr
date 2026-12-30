//! Host-side custody and report association. lo-spec owns Markdown semantics and execution.
use crate::contracts::codec::{decode, digest, encode};
use crate::tooling::authoring::{invalid, io, read_source, relative};
use crate::{BuildError, DecisionPolicy, Package, SpecObservation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Duration,
};

pub(crate) use super::artifacts::Files;
use super::artifacts::{file, text};
const FILE_LIMIT: usize = 2 * 1024 * 1024;
const PROFILE: &str = "detectr.guard-spec-observation/1";
fn contract(e: enrichr::Error) -> BuildError {
    BuildError::Contract {
        path: "specs".into(),
        source: Box::new(e.into()),
    }
}
fn value(bytes: &[u8]) -> Result<Value, BuildError> {
    decode(bytes).map_err(contract)
}
fn pin(v: &impl Serialize) -> Result<String, BuildError> {
    Ok(digest(&encode(v).map_err(contract)?))
}
use crate::contracts::is_sha256 as hash;

/// Snapshot a stable caller-owned tree, without following symlinks. Bounds cover
/// raw bytes, entries and depth, not the upstream parser's internal allocations.
pub(crate) fn snapshot(
    root: &Path,
    max_files: usize,
    max_bytes: usize,
) -> Result<Files, BuildError> {
    snapshot_tree(root, max_files, max_bytes, false)
}

fn snapshot_tree(
    root: &Path,
    max_files: usize,
    max_bytes: usize,
    separate_specs: bool,
) -> Result<Files, BuildError> {
    let meta = fs::symlink_metadata(root).map_err(|e| io(root, e))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(invalid("specs", "expected a directory without symlinks"));
    }
    fn visit(
        root: &Path,
        dir: &Path,
        depth: usize,
        budget: &mut (usize, usize),
        files: &mut Files,
        separate_specs: bool,
    ) -> Result<(), BuildError> {
        if depth > 8 {
            return Err(invalid("specs", "directory depth exceeds 8"));
        }
        for entry in fs::read_dir(dir).map_err(|e| io(dir, e))? {
            let entry = entry.map_err(|e| io(dir, e))?;
            budget.0 = budget
                .0
                .checked_sub(1)
                .ok_or_else(|| invalid("specs", "too many directory entries"))?;
            let path = entry.path();
            let name = path
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .ok_or_else(|| invalid("specs", "invalid UTF-8 relative path"))?;
            relative(name)?;
            let ty = entry.file_type().map_err(|e| io(&path, e))?;
            if ty.is_dir() {
                if separate_specs && depth == 0 && name == "specs" {
                    continue;
                }
                visit(root, &path, depth + 1, budget, files, separate_specs)?;
            } else if ty.is_file() {
                let limit = FILE_LIMIT.min(budget.1);
                let bytes = read_source(root, name, limit)?;
                if bytes.len() > limit {
                    return Err(invalid(name, "file or aggregate byte limit exceeded"));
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
    visit(
        root,
        root,
        0,
        &mut (max_files * 2, max_bytes),
        &mut files,
        separate_specs,
    )?;
    if files.len() > max_files {
        return Err(invalid("specs", "too many files"));
    }
    Ok(files)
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
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    target: String,
    component: String,
    export: String,
}

/// Initial qualification supports one async guard binding and WASIp3 cases only.
/// The upstream checker still loads/expands all Markdown, setup and table syntax.
pub(crate) fn specification_inventory(files: &Files) -> Result<Value, BuildError> {
    let baseline: Baseline = decode(file(files, "lo-spec.lock.json")?).map_err(contract)?;
    let declarations = value(file(files, "bindings.json")?)?;
    let bindings: Bindings = decode(file(files, "bindings.json")?).map_err(contract)?;
    let sources: BTreeMap<_, _> = files
        .iter()
        .filter(|(n, _)| n.ends_with(".md") || n.as_str() == "domain.json")
        .map(|(n, b)| (n, digest(b)))
        .collect();
    if baseline.format != 1
        || baseline.spec_digest != pin(&sources)?
        || baseline.bindings_digest != pin(&declarations)?
        || baseline.coverage.is_empty()
        || baseline.coverage.len() > 128
        || baseline
            .coverage
            .iter()
            .any(|(n, h)| !n.ends_with(":wasip3") || n.len() <= 7 || !hash(h))
        || bindings.format != 1
        || bindings.bindings.len() != 1
    {
        return Err(invalid(
            "specs",
            "stale baseline or unsupported qualification coverage; expected 1..128 wasip3 cases and one guard binding",
        ));
    }
    let (name, binding) = bindings
        .bindings
        .first_key_value()
        .ok_or_else(|| invalid("bindings.json", "missing guard binding"))?;
    relative(&binding.component)?;
    if binding.target != "wasip3" || binding.export != "evaluate" {
        return Err(invalid(
            "bindings.json",
            "expected the async wasip3 evaluate guard binding",
        ));
    }
    let component_pin = digest(file(files, &binding.component)?);
    let implementation = value(file(files, "references/implementation.json")?)?;
    if implementation["format"] != "detectr.spec-implementation/1"
        || implementation["profile"] != PROFILE
        || implementation["component_sha256"] != component_pin
        || implementation["guest_lock_sha256"] != digest(file(files, "references/Cargo.lock")?)
    {
        return Err(invalid(
            "specs",
            "implementation/component/lock identity mismatch",
        ));
    }
    let artifact_files = BTreeMap::from([(&binding.component, component_pin)]);
    Ok(
        json!({"format":"detectr.specification/1", "status":"checked", "profile":PROFILE,
        "target":"wasip3", "spec_digest":baseline.spec_digest, "baseline_sha256":digest(file(files,"lo-spec.lock.json")?),
        "coverage":baseline.coverage, "binding":name, "binding_digest":pin(&declarations["bindings"][name])?,
        "artifact_digest":pin(&artifact_files)?, "files_sha256":artifact_files,
        "implementation_sha256":digest(file(files,"references/implementation.json")?)}),
    )
}

fn check(executable: &Path, root: &Path) -> Result<Value, BuildError> {
    check_with_timeout(executable, root, Duration::from_secs(10))
}

fn check_with_timeout(
    executable: &Path,
    root: &Path,
    timeout: Duration,
) -> Result<Value, BuildError> {
    use crate::process::{ProcessError, run};
    let mut command = std::process::Command::new(executable);
    command
        .args(["--json", "check"])
        .arg(root)
        .args(["--target", "wasip3"]);
    let (status, output, errors) =
        run(&mut command, &[], 65_536, timeout).map_err(|error| match error {
            ProcessError::Io(source) => io(executable, source),
            ProcessError::OutputLimit => invalid("lo-spec", "checker output exceeds 64 KiB"),
            other => BuildError::Checker {
                reason: other.to_string(),
            },
        })?;
    if !status.success() {
        return Err(BuildError::Checker {
            reason: String::from_utf8_lossy(&output).into_owned()
                + &String::from_utf8_lossy(&errors),
        });
    }
    let reply = value(&output)?;
    if reply["format"] != "lo-spec-cli/1" || reply["status"] != "ok" || reply["code"] != "ok" {
        return Err(invalid(
            "lo-spec",
            "checker did not return a known successful check",
        ));
    }
    Ok(reply)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "qualification_tests.rs"]
mod tests;

pub(crate) fn prepare_specs(root: &Path, executable: &Path) -> Result<(Files, Value), BuildError> {
    let files = snapshot(root, 128, 16 * 1024 * 1024)?;
    let inventory = specification_inventory(&files)?;
    let reply = check(executable, root)?;
    if reply["result"]["spec_digest"] != inventory["spec_digest"]
        || reply["result"]["selected"].as_u64()
            != inventory["coverage"].as_object().map(|c| c.len() as u64)
        || snapshot(root, 128, 16 * 1024 * 1024)? != files
    {
        return Err(invalid(
            "specs",
            "checker inventory mismatch or source changed during check",
        ));
    }
    Ok((files, inventory))
}

/// Associate independently accepted build and genuine lo-spec report identities with exact retained
/// artifacts. A caller-supplied digest binds bytes; it does not authenticate the
/// verifier, authorize deployment, or establish hermetic build provenance.
pub fn qualify_package(
    root: &Path,
    accepted_build_sha256: &str,
    report_bytes: &[u8],
    accepted_sha256: &str,
) -> Result<Value, BuildError> {
    if !hash(accepted_build_sha256)
        || report_bytes.len() > FILE_LIMIT
        || !hash(accepted_sha256)
        || digest(report_bytes) != accepted_sha256
    {
        return Err(invalid("report", "accepted report digest or size mismatch"));
    }
    // Runtime artifacts and specs retain their own relative-path/depth budgets.
    // A maximum authored package has 16 guides × 16 references, 16 policies,
    // guide documents, the package and inventory records (under 320 files).
    let mut files = snapshot_tree(root, 320, 8 * 1024 * 1024, true)?;
    let specs = snapshot(&root.join("specs"), 128, 16 * 1024 * 1024)?;
    files.extend(specs.iter().map(|(n, b)| (format!("specs/{n}"), b.clone())));
    let lock_bytes = file(&files, "package.lock")?;
    if digest(lock_bytes) != accepted_build_sha256 {
        return Err(invalid("package.lock", "accepted build digest mismatch"));
    }
    let lock = value(lock_bytes)?;
    let actual: BTreeMap<_, _> = files
        .iter()
        .filter(|(n, _)| n.as_str() != "package.lock")
        .map(|(n, b)| (n, digest(b)))
        .collect();
    if lock["format"] != "detectr.authoring-lock/1" || lock["artifacts"] != json!(actual) {
        return Err(invalid(
            "package.lock",
            "artifact inventory differs from retained build",
        ));
    }
    let inventory = specification_inventory(&specs)?;
    if value(file(&files, "specification.json")?)? != inventory {
        return Err(invalid(
            "specification.json",
            "specification inventory mismatch",
        ));
    }
    let package =
        Package::admit(file(&files, "package.json")?).map_err(|e| BuildError::Contract {
            path: "package.json".into(),
            source: Box::new(e),
        })?;
    let mut policy_pins = BTreeSet::new();
    for (name, bytes) in files
        .iter()
        .filter(|(n, _)| n.starts_with("policies/") && n.ends_with(".json"))
    {
        let policy = DecisionPolicy::admit(&package, bytes, &digest(bytes)).map_err(|e| {
            BuildError::Contract {
                path: name.clone(),
                source: Box::new(e),
            }
        })?;
        policy_pins.insert(policy.pin().to_owned());
    }
    let report = value(report_bytes)?;
    if report["format"] != 1
        || report["verifier_profile"] != "lo-spec-native/1"
        || report["status"] != "passed"
        || report["target"] != "wasip3"
        || report["spec_digest"] != inventory["spec_digest"]
        || !hash(text(&report, "worker_digest")?)
        || !hash(text(&report, "bridge_digest")?)
    {
        return Err(invalid(
            "report",
            "not a passing report for this specification and target",
        ));
    }
    let rows = report["results"]
        .as_array()
        .ok_or_else(|| invalid("report", "results missing"))?;
    let coverage = inventory["coverage"]
        .as_object()
        .ok_or_else(|| invalid("specs", "coverage missing"))?;
    let mut seen = BTreeSet::new();
    let mut qualified_policies = BTreeSet::new();
    for row in rows {
        let key = format!("{}:wasip3", text(row, "id")?);
        if !coverage.contains_key(&key)
            || !seen.insert(key)
            || row["target"] != "wasip3"
            || row["status"] != "passed"
            || row.get("observed").is_none()
            || row["expected"] != row["observed"]
            || [
                "spec_digest",
                "binding",
                "binding_digest",
                "artifact_digest",
                "files_sha256",
            ]
            .iter()
            .any(|key| row[key] != inventory[key])
        {
            return Err(invalid(
                "report",
                "case coverage, result or implementation identity mismatch",
            ));
        }
        let observation: SpecObservation =
            decode(&encode(&row["observed"]).map_err(contract)?).map_err(contract)?;
        if observation.format != PROFILE
            || observation.implementation_sha256 != inventory["implementation_sha256"]
            || observation.package_sha256 != package.pin()
            || !policy_pins.contains(&observation.policy_sha256)
        {
            return Err(invalid(
                "report",
                "observation does not qualify this package and policy",
            ));
        }
        qualified_policies.insert(observation.policy_sha256);
    }
    if seen.len() != coverage.len() {
        return Err(invalid("report", "missing required cases"));
    }
    Ok(
        json!({"format":"detectr.qualification/1", "status":"passed", "profile":PROFILE,
        "package_sha256":package.pin(), "package_lock_sha256":digest(lock_bytes), "policy_sha256":qualified_policies,
        "specification":inventory, "report_sha256":accepted_sha256, "worker_sha256":report["worker_digest"],
        "bridge_sha256":report["bridge_digest"], "verifier":report["verifier"], "cases":seen,
        "scope":"Shared decision guard, evidence resolution and exact requests. Sigma admission/matching, SQL, full citation output and live providers require separate qualification."}),
    )
}
