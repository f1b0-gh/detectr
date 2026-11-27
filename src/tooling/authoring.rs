//! Human-authored files compile into the existing runtime contracts; no task execution.
use crate::Error;
use crate::contracts::codec::{digest, encode};
use serde::Serialize;
use serde_json::json;
use std::{collections::BTreeMap, fs, io::Write, path::Path};
mod assembly;
mod manifest;
mod source;
use assembly::{Bundle, compile};
pub(crate) use source::{read_source, relative};

const DOCUMENT_LIMIT: usize = 65_536;
const RULE_LIMIT: usize = 262_144;
const TOTAL_LIMIT: usize = 4 * 1024 * 1024;
const MANIFEST: &str = "detection.yml";

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("lo-spec check failed: {reason}")]
    Checker { reason: String },
    #[error("{path}: {reason}")]
    Invalid { path: String, reason: &'static str },
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {diagnostic}")]
    Sigma {
        path: String,
        diagnostic: rsigma_parser::CollectionDiagnostic,
    },
    #[error("{path}: {source}")]
    Yaml {
        path: String,
        #[source]
        source: serde_yaml_bw::Error,
    },
    #[error("{path}: {source}")]
    RuleYaml {
        path: String,
        #[source]
        source: yaml_serde::Error,
    },
    #[error("{path}: {source}")]
    Utf8 {
        path: String,
        #[source]
        source: std::str::Utf8Error,
    },
    #[error("{path}: {source}")]
    Contract {
        path: String,
        #[source]
        source: Box<Error>,
    },
}
pub(crate) fn invalid(path: &str, reason: &'static str) -> BuildError {
    BuildError::Invalid {
        path: path.into(),
        reason,
    }
}
fn contract(path: &str, source: Error) -> BuildError {
    BuildError::Contract {
        path: path.into(),
        source: Box::new(source),
    }
}
fn utf8<'a>(path: &str, bytes: &'a [u8]) -> Result<&'a str, BuildError> {
    std::str::from_utf8(bytes).map_err(|source| BuildError::Utf8 {
        path: path.into(),
        source,
    })
}
pub(crate) fn io(path: &Path, source: std::io::Error) -> BuildError {
    BuildError::Io {
        path: path.display().to_string(),
        source,
    }
}
fn encoded(path: &str, value: &impl Serialize) -> Result<Vec<u8>, BuildError> {
    encode(value).map_err(|e| contract(path, e.into()))
}

/// Prepare and validate all declared inputs, then write into a new directory.
/// Local trees must remain stable during preparation. An I/O failure can leave
/// an incomplete new directory; the inventory lock is written last.
pub fn build_package(source: &Path, output: &Path) -> Result<(), BuildError> {
    build_package_with_specs(source, output, None)
}

/// A declared specification requires an explicit provisioned lo-spec checker.
/// This checks/retains the baseline; it neither accepts it nor executes cases.
pub fn build_package_with_specs(
    source: &Path,
    output: &Path,
    lo_spec: Option<&Path>,
) -> Result<(), BuildError> {
    let bundle = prepare(source, lo_spec)?;
    fs::create_dir(output).map_err(|e| io(output, e))?;
    for (name, bytes) in bundle
        .artifacts
        .iter()
        .map(|(p, b)| (p.as_str(), b))
        .chain(std::iter::once(("package.lock", &bundle.lock)))
    {
        let path = output.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| io(&path, e))?;
        file.write_all(bytes).map_err(|e| io(&path, e))?;
    }
    Ok(())
}

fn prepare(source: &Path, lo_spec: Option<&Path>) -> Result<Bundle, BuildError> {
    let metadata = fs::symlink_metadata(source).map_err(|e| io(source, e))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid(
            MANIFEST,
            "source must be a directory, not a symlink",
        ));
    }
    let mut bundle =
        compile(|path, limit| read_source(source, path, limit)).map_err(|error| match error {
            BuildError::Io { path, source } => BuildError::Io {
                path: format!("{MANIFEST} -> {path}"),
                source,
            },
            other => other,
        })?;
    if let Some(specs) = &bundle.specs {
        let checker = lo_spec
            .ok_or_else(|| invalid(MANIFEST, "declared specs require --lo-spec EXECUTABLE"))?;
        // Inspect each declared directory ancestor too, before walking its closure.
        let mut directory = source.to_path_buf();
        for component in specs.split('/') {
            directory.push(component);
            let metadata = fs::symlink_metadata(&directory).map_err(|e| io(&directory, e))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(invalid(specs, "specs directory must not traverse symlinks"));
            }
        }
        let (files, inventory) = crate::tooling::qualification::prepare_specs(&directory, checker)?;
        let mut lock: serde_json::Value = crate::contracts::codec::decode(&bundle.lock)
            .map_err(|e| contract(MANIFEST, e.into()))?;
        for (name, bytes) in files {
            lock["sources"][format!("{specs}/{name}")] = json!(digest(&bytes));
            bundle.artifacts.insert(format!("specs/{name}"), bytes);
        }
        bundle
            .artifacts
            .insert("specification.json".into(), encoded("specs", &inventory)?);
        lock["artifacts"] = json!(
            bundle
                .artifacts
                .iter()
                .map(|(n, b)| (n, digest(b)))
                .collect::<BTreeMap<_, _>>()
        );
        bundle.lock = encoded(MANIFEST, &lock)?;
    }
    Ok(bundle)
}

/// Admit the same artifacts as `build_package_with_specs`, without writing them.
/// A specification checker validates syntax only; this does not qualify cases.
pub fn check_package(
    source: &Path,
    lo_spec: Option<&Path>,
) -> Result<serde_json::Value, BuildError> {
    let bundle = prepare(source, lo_spec)?;
    let package = bundle
        .artifacts
        .get("package.json")
        .ok_or_else(|| invalid(MANIFEST, "missing compiled package"))?;
    Ok(
        json!({"format":"detectr.check-result/1", "package_sha256":digest(package),
        "package_lock_sha256":digest(&bundle.lock), "artifacts":bundle.artifacts.len(),
        "execution_performed":false, "specification_qualified":false}),
    )
}
