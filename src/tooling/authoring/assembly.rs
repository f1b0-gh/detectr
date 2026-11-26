use super::manifest::{AuthoredCheck, Manifest, frontmatter, yaml};
use super::source::{Sources, relative};
use super::{
    BuildError, DOCUMENT_LIMIT, MANIFEST, RULE_LIMIT, TOTAL_LIMIT, contract, encoded, invalid, utf8,
};
use crate::contracts::codec::digest;
use crate::{AnalystGuide, Check, DecisionPolicy, Package};
use serde::Deserialize;
use serde_json::json;
use std::{borrow::Cow, collections::BTreeMap, io::Write};
// Normalize each YAML document through the same Value implementation as RSigma.
// This preserves scalar contents at EOF while retaining collection action order.
fn assemble_rules<'a>(
    paths: &'a [String],
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(String, Vec<&'a str>), BuildError> {
    struct RuleBuffer(Vec<u8>);
    impl Write for RuleBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > RULE_LIMIT.saturating_sub(self.0.len()) {
                return Err(std::io::Error::other(
                    "combined rule byte limit exceeds 256 KiB",
                ));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = RuleBuffer(Vec::new());
    let mut documents = Vec::new();
    for path in paths {
        let bytes = files
            .get(path)
            .ok_or_else(|| invalid(path, "missing retained rule source"))?;
        for document in yaml_serde::Deserializer::from_str(utf8(path, bytes)?) {
            let value = yaml_serde::Value::deserialize(document).map_err(|source| {
                BuildError::RuleYaml {
                    path: path.clone(),
                    source,
                }
            })?;
            if !documents.is_empty() {
                output
                    .write_all(b"---\n")
                    .map_err(|source| BuildError::Io {
                        path: path.clone(),
                        source,
                    })?;
            }
            yaml_serde::to_writer(&mut output, &value).map_err(|source| BuildError::RuleYaml {
                path: path.clone(),
                source,
            })?;
            documents.push(path.as_str());
        }
    }
    let rules = String::from_utf8(output.0).map_err(|source| BuildError::Utf8 {
        path: MANIFEST.into(),
        source: source.utf8_error(),
    })?;
    Ok((rules, documents))
}
fn retain_artifact(
    files: &mut BTreeMap<String, Vec<u8>>,
    total: &mut usize,
    path: String,
    bytes: Cow<'_, [u8]>,
) -> Result<(), BuildError> {
    if bytes.len() > TOTAL_LIMIT.saturating_sub(*total) {
        return Err(invalid(MANIFEST, "artifacts exceed 4 MiB"));
    }
    if files.contains_key(&path) {
        return Err(invalid(MANIFEST, "duplicate artifact id"));
    }
    *total += bytes.len();
    // A referenced source is copied only after charging its complete retained size.
    files.insert(path, bytes.into_owned());
    Ok(())
}

pub(super) struct Bundle {
    pub(super) specs: Option<String>,
    pub(super) artifacts: BTreeMap<String, Vec<u8>>,
    pub(super) lock: Vec<u8>,
}
pub(super) fn compile(
    read: impl FnMut(&str, usize) -> Result<Vec<u8>, BuildError>,
) -> Result<Bundle, BuildError> {
    let mut sources = Sources {
        read,
        files: BTreeMap::new(),
        total: 0,
    };
    let manifest: Manifest = yaml(MANIFEST, sources.get(MANIFEST, DOCUMENT_LIMIT)?)?;
    if manifest.api_version != "detectr.authoring/1" {
        return Err(invalid(
            MANIFEST,
            "unsupported apiVersion; expected detectr.authoring/1",
        ));
    }
    if manifest.rules.is_empty()
        || manifest.rules.len() > 32
        || manifest.checks.len() > 8
        || manifest.guides.len() > 16
        || manifest.policies.len() > 16
    {
        return Err(invalid(
            MANIFEST,
            "expected 1..32 rule files, at most 8 checks, 16 guides and 16 policies",
        ));
    }
    let checks: Vec<Check> = manifest
        .checks
        .into_iter()
        .map(AuthoredCheck::lower)
        .collect::<Result<_, _>>()?;
    // Account for every raw file before parsing any Sigma content.
    let mut raw_bytes = 0;
    for path in &manifest.rules {
        raw_bytes += sources.get(path, RULE_LIMIT - raw_bytes)?.len();
    }
    let (rules, documents) = assemble_rules(&manifest.rules, &sources.files)?;
    let collection =
        rsigma_parser::parse_sigma_yaml(&rules).map_err(|e| contract(MANIFEST, e.into()))?;
    if let Some(diagnostic) = collection.diagnostics.first() {
        let path = diagnostic
            .document
            .and_then(|index| documents.get(index))
            .copied()
            .unwrap_or(MANIFEST);
        return Err(BuildError::Sigma {
            path: path.into(),
            diagnostic: diagnostic.clone(),
        });
    }
    let stateful = manifest.stream.is_some() || !collection.correlations.is_empty();
    let mut artifacts = BTreeMap::new();
    let mut artifact_bytes = 0;
    let mut guides = Vec::new();
    let mut bindings = Vec::new();
    for definition in manifest.guides {
        if definition.references.len() > 16 {
            return Err(invalid(&definition.skill, "more than 16 references"));
        }
        let skill = utf8(
            &definition.skill,
            sources.get(&definition.skill, DOCUMENT_LIMIT)?,
        )?;
        let (metadata, body) = frontmatter(&definition.skill, skill)?;
        let mut document = json!({"format":"detectr.analyst-guide/1", "id":definition.id,
            "name":metadata.name, "description":metadata.description, "type":metadata.kind,
            "version":metadata.version, "body":body, "required_roles":definition.required_roles, "references":[]});
        let mut references = Vec::new();
        for reference in &definition.references {
            let bytes = sources.get(&reference.file, DOCUMENT_LIMIT)?;
            references.push(json!({"id":reference.id,"title":reference.title,"description":reference.description,"sha256":digest(bytes)}));
        }
        document["references"] = json!(references);
        let bytes = encoded(&definition.skill, &document)?;
        let guide = AnalystGuide::admit(&bytes, &digest(&bytes))
            .map_err(|e| contract(&definition.skill, e))?;
        // Validated guide IDs are safe artifact path components.
        let path = format!("guides/{}.json", definition.id);
        retain_artifact(&mut artifacts, &mut artifact_bytes, path, Cow::Owned(bytes))?;
        bindings.push(json!({"rule_id":definition.rule_id,"guide_sha256":guide.pin()}));
        guides.push((definition, guide));
    }
    let mut document = json!({"format":if stateful {"detectr.package/2"} else {"detectr.package/1"},
        "id":manifest.id,"revision":manifest.revision,"mode":manifest.mode,"rules":rules,"checks":checks,"guidance":bindings});
    if let Some(stream) = manifest.stream {
        document["stream"] = json!(stream);
    }
    let bytes = encoded(MANIFEST, &document)?;
    let package = Package::admit(&bytes).map_err(|e| contract(MANIFEST, e))?;
    retain_artifact(
        &mut artifacts,
        &mut artifact_bytes,
        "package.json".into(),
        Cow::Owned(bytes),
    )?;
    for (definition, guide) in guides {
        let bound = guide
            .bind(&package, &definition.rule_id)
            .map_err(|e| contract(&definition.skill, e))?;
        for reference in definition.references {
            let bytes = sources.get(&reference.file, DOCUMENT_LIMIT)?;
            bound
                .reference(&reference.id, bytes)
                .map_err(|e| contract(&reference.file, e))?;
            retain_artifact(
                &mut artifacts,
                &mut artifact_bytes,
                format!("references/{}/{}.md", definition.id, reference.id),
                Cow::Borrowed(bytes),
            )?;
        }
    }
    for (index, policy) in manifest.policies.into_iter().enumerate() {
        let path = format!("policies/{index}.json");
        let bytes = encoded(
            MANIFEST,
            &json!({"format":"detectr.decision-policy/1", "id":policy.id,
            "revision":policy.revision,"rule_id":policy.rule_id,"profile":policy.profile,"review":policy.review,"package_sha256":package.pin()}),
        )?;
        DecisionPolicy::admit(&package, &bytes, &digest(&bytes))
            .map_err(|e| contract(MANIFEST, e))?;
        retain_artifact(&mut artifacts, &mut artifact_bytes, path, Cow::Owned(bytes))?;
    }
    let source_pins: BTreeMap<_, _> = sources
        .files
        .iter()
        .map(|(name, bytes)| (name, digest(bytes)))
        .collect();
    let artifact_pins: BTreeMap<_, _> = artifacts
        .iter()
        .map(|(name, bytes)| (name, digest(bytes)))
        .collect();
    let lock = encoded(
        MANIFEST,
        &json!({"format":"detectr.authoring-lock/1","sources":source_pins,"artifacts":artifact_pins}),
    )?;
    let specs = manifest
        .specs
        .map(|path| {
            let path = path.strip_suffix('/').unwrap_or(&path).to_owned();
            relative(&path)?;
            Ok::<_, BuildError>(path)
        })
        .transpose()?;
    Ok(Bundle {
        specs,
        artifacts,
        lock,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_limit_does_not_retain_the_rejected_reference() {
        let mut files = BTreeMap::new();
        let mut total = TOTAL_LIMIT;
        assert!(
            retain_artifact(&mut files, &mut total, "ref.md".into(), Cow::Borrowed(b"x")).is_err()
        );
        assert!(files.is_empty());
        assert_eq!(total, TOTAL_LIMIT);
    }

    #[test]
    fn source_reader_receives_remaining_aggregate_allowance() -> Result<(), BuildError> {
        let mut sources = Sources {
            read: |_: &str, limit: usize| {
                assert_eq!(limit, 1);
                Ok(vec![b'a'])
            },
            files: BTreeMap::new(),
            total: TOTAL_LIMIT - 1,
        };
        assert_eq!(sources.get("last.md", DOCUMENT_LIMIT)?, b"a");
        Ok(())
    }
}
