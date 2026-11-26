use super::{BuildError, DOCUMENT_LIMIT, MANIFEST, invalid, utf8};
use crate::{Check, GuideKind, Mode, StreamConfig, SubjectFrom};
use enrichr::Role;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    #[serde(rename = "apiVersion")]
    pub(super) api_version: String,
    pub(super) id: String,
    pub(super) revision: String,
    pub(super) mode: Mode,
    pub(super) rules: Vec<String>,
    #[serde(default)]
    pub(super) checks: Vec<AuthoredCheck>,
    #[serde(default)]
    pub(super) stream: Option<StreamConfig>,
    #[serde(default)]
    pub(super) guides: Vec<Guide>,
    #[serde(default)]
    pub(super) policies: Vec<Policy>,
    #[serde(default)]
    pub(super) specs: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuthoredCheck {
    pub(super) rule_id: String,
    pub(super) role: Role,
    pub(super) source: String,
    #[serde(default)]
    pub(super) subject_field: Option<String>,
    #[serde(default)]
    pub(super) subject_from: Option<SubjectFrom>,
    pub(super) max_age: String,
}
impl AuthoredCheck {
    pub(super) fn lower(self) -> Result<Check, BuildError> {
        let age = &self.max_age;
        let (digits, unit) = age
            .split_at_checked(age.len().saturating_sub(1))
            .ok_or_else(|| {
                invalid(
                    MANIFEST,
                    "max_age must use ASCII digits and a unit: s, m, h or d",
                )
            })?;
        let multiplier = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            _ => 0,
        };
        let seconds = (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| digits.parse::<u64>().ok()).flatten()
            .and_then(|n| n.checked_mul(multiplier)).filter(|n| *n > 0)
            .ok_or_else(|| invalid(MANIFEST, "max_age must be a positive whole duration such as 30s, 5m, 1h or 1d (within u64 seconds)"))?;
        Ok(Check {
            rule_id: self.rule_id,
            role: self.role,
            source: self.source,
            subject_field: self.subject_field,
            subject_from: self.subject_from,
            max_age: seconds,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Guide {
    pub(super) id: String,
    pub(super) rule_id: String,
    pub(super) skill: String,
    #[serde(default)]
    pub(super) required_roles: Vec<Role>,
    #[serde(default)]
    pub(super) references: Vec<Reference>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reference {
    pub(super) id: String,
    pub(super) title: String,
    pub(super) description: String,
    pub(super) file: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    pub(super) name: String,
    pub(super) description: String,
    #[serde(rename = "type")]
    pub(super) kind: GuideKind,
    pub(super) version: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub(super) id: String,
    pub(super) revision: String,
    pub(super) rule_id: String,
    pub(super) profile: String,
    pub(super) review: Review,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    pub(super) status: String,
    pub(super) reviewer: String,
    pub(super) reference: String,
    pub(super) reviewed_at: u64,
    pub(super) valid_until: u64,
}

pub(super) fn yaml<T: DeserializeOwned>(path: &str, bytes: &[u8]) -> Result<T, BuildError> {
    if bytes.len() > DOCUMENT_LIMIT {
        return Err(invalid(path, "YAML exceeds 64 KiB"));
    }
    let options = serde_yaml_bw::DeserializerOptions {
        recursion_limit: 24,
        budget: Some(serde_yaml_bw::budget::Budget {
            max_events: 8192,
            max_aliases: 0,
            max_anchors: 0,
            max_depth: 24,
            max_documents: 1,
            max_nodes: 4096,
            max_total_scalar_bytes: DOCUMENT_LIMIT,
            ..Default::default()
        }),
        ..Default::default()
    };
    let value = serde_yaml_bw::Value::deserialize(
        serde_yaml_bw::Deserializer::from_str_with_options(utf8(path, bytes)?, &options),
    )
    .map_err(|source| BuildError::Yaml {
        path: path.into(),
        source,
    })?;
    fn valid_yaml(value: &serde_yaml_bw::Value) -> bool {
        use serde_yaml_bw::Value;
        match value {
            Value::Number(number, _) => number.is_finite(),
            Value::Mapping(map) => map.iter().all(|(key, value)| {
                key.as_str().is_some_and(|key| key != "<<") && valid_yaml(value)
            }),
            Value::Sequence(sequence) => sequence.iter().all(valid_yaml),
            Value::Tagged(_) | Value::Alias(_) => false,
            _ => true,
        }
    }
    if !valid_yaml(&value) {
        return Err(invalid(
            path,
            "nonfinite numbers, custom tags, aliases, merge keys and non-string keys are not supported",
        ));
    }
    serde_yaml_bw::from_value(value).map_err(|source| BuildError::Yaml {
        path: path.into(),
        source,
    })
}
pub(super) fn frontmatter<'a>(
    path: &str,
    text: &'a str,
) -> Result<(Metadata, &'a str), BuildError> {
    let text = text
        .strip_prefix("---\r\n")
        .or_else(|| text.strip_prefix("---\n"))
        .ok_or_else(|| invalid(path, "SKILL.md must start with YAML frontmatter (---)"))?;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_end_matches(['\r', '\n']) == "---" {
            let metadata = yaml(path, &text.as_bytes()[..offset])?;
            return Ok((metadata, &text[offset + line.len()..]));
        }
        offset += line.len();
    }
    Err(invalid(
        path,
        "SKILL.md is missing the closing frontmatter delimiter (---)",
    ))
}
