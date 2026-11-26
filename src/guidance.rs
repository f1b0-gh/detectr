//! Pinned analyst guidance is data. Reading it grants no execution or decision authority.
use crate::contracts::codec::{decode, digest};
use crate::{Error, Package, Violation};
use enrichr::Role;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_BYTES: usize = 65_536;
const MAX_BODY: usize = 32_768;
const MAX_ENTRIES: usize = 16;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuideBinding {
    pub rule_id: String,
    pub guide_sha256: String,
}

pub(crate) fn validate_bindings(
    bindings: &[GuideBinding],
    rules: &BTreeSet<&str>,
) -> Result<(), Error> {
    if bindings.len() > MAX_ENTRIES {
        return Err(Error::Contract(Violation::Limit));
    }
    let mut seen = BTreeSet::new();
    for binding in bindings {
        if !rules.contains(binding.rule_id.as_str())
            || !valid_digest(&binding.guide_sha256)
            || !seen.insert((&binding.rule_id, &binding.guide_sha256))
        {
            return Err(Error::Contract(Violation::Guidance));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuideKind {
    Triage,
    Investigation,
    Tuning,
}
impl GuideKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Triage => "triage",
            Self::Investigation => "investigation",
            Self::Tuning => "tuning",
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuideReferenceMetadata {
    pub id: String,
    pub title: String,
    pub description: String,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    id: String,
    name: String,
    description: String,
    version: String,
    #[serde(rename = "type")]
    kind: GuideKind,
    body: String,
    required_roles: Vec<Role>,
    references: Vec<GuideReferenceMetadata>,
}

/// Immutable guide bytes admitted against an independently accepted digest.
/// The caller authenticates package acceptance and authorship; hashes identify bytes.
pub struct AnalystGuide {
    document: Document,
    pin: String,
}
impl AnalystGuide {
    /// Refuses mismatched pins, unsupported schema, duplicate entries or excess size.
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Contract(Violation::Limit));
        }
        let pin = digest(bytes);
        if pin != accepted_sha256 {
            return Err(Error::Contract(Violation::Guidance));
        }
        let document: Document = decode(bytes)?;
        if document.format != "detectr.analyst-guide/1" {
            return Err(Error::Contract(Violation::Version));
        }
        if document.body.len() > MAX_BODY
            || document.references.len() > MAX_ENTRIES
            || document.required_roles.len() > 6
        {
            return Err(Error::Contract(Violation::Limit));
        }
        if !valid_id(&document.id)
            || !single_line(&document.name, 120)
            || !single_line(&document.description, 1024)
            || !valid_version(&document.version)
            || !markdown(&document.body)
            || document
                .required_roles
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != document.required_roles.len()
        {
            return Err(Error::Contract(Violation::Guidance));
        }
        let mut references = BTreeSet::new();
        for entry in &document.references {
            if !valid_id(&entry.id)
                || !single_line(&entry.title, 256)
                || !single_line(&entry.description, 1024)
                || !valid_digest(&entry.sha256)
                || !references.insert(&entry.id)
            {
                return Err(Error::Contract(Violation::Guidance));
            }
        }
        Ok(Self { document, pin })
    }

    pub fn pin(&self) -> &str {
        &self.pin
    }

    /// Bind to the exact package attachment and verify the guide's required roles.
    /// A specialist guide can require a subset of checks; it never replaces policy.
    pub fn bind<'a>(
        &'a self,
        package: &'a Package,
        rule_id: &str,
    ) -> Result<BoundGuide<'a>, Error> {
        let binding = package
            .guidance()
            .iter()
            .find(|binding| binding.rule_id == rule_id && binding.guide_sha256 == self.pin)
            .ok_or(Error::Contract(Violation::Guidance))?;
        if self.document.required_roles.iter().any(|role| {
            !package
                .checks
                .iter()
                .any(|check| check.rule_id == rule_id && check.role == *role)
        }) {
            return Err(Error::Contract(Violation::Guidance));
        }
        Ok(BoundGuide {
            package,
            guide: self,
            rule_id: &binding.rule_id,
        })
    }
}

/// A borrowed guide attached to one rule. No reference files are opened implicitly.
pub struct BoundGuide<'a> {
    package: &'a Package,
    guide: &'a AnalystGuide,
    rule_id: &'a str,
}

#[derive(Debug, Serialize)]
pub struct GuideIndex<'a> {
    pub format: &'static str,
    pub package_sha256: &'a str,
    pub rule_id: &'a str,
    pub guide_sha256: &'a str,
    pub id: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub version: &'a str,
    #[serde(rename = "type")]
    pub kind: GuideKind,
    pub required_roles: &'a [Role],
    pub references: &'a [GuideReferenceMetadata],
    pub execution_admitted: bool,
}

#[derive(Debug, Serialize)]
pub struct GuideReference<'a> {
    pub format: &'static str,
    pub package_sha256: &'a str,
    pub rule_id: &'a str,
    pub guide_sha256: &'a str,
    pub reference_id: &'a str,
    pub sha256: &'a str,
    pub text: &'a str,
    pub execution_admitted: bool,
}

impl BoundGuide<'_> {
    /// Metadata and reference index only; body and reference contents stay separate.
    pub fn index(&self) -> GuideIndex<'_> {
        let doc = &self.guide.document;
        GuideIndex {
            format: "detectr.guide-index/1",
            package_sha256: self.package.pin(),
            rule_id: self.rule_id,
            guide_sha256: self.guide.pin(),
            id: &doc.id,
            name: &doc.name,
            description: &doc.description,
            version: &doc.version,
            kind: doc.kind,
            required_roles: &doc.required_roles,
            references: &doc.references,
            execution_admitted: false,
        }
    }

    /// Export Detection Skills frontmatter followed by the unchanged Markdown body.
    /// This is text for inspection or an explicitly authorized external consumer.
    pub fn skill_markdown(&self) -> Result<String, Error> {
        let doc = &self.guide.document;
        let quote = |s: &str| serde_json::to_string(s).map_err(enrichr::Error::from);
        Ok(format!(
            "---\nname: {}\ndescription: {}\ntype: {}\nversion: {}\n---\n{}",
            quote(&doc.name)?,
            quote(&doc.description)?,
            doc.kind.as_str(),
            quote(&doc.version)?,
            doc.body
        ))
    }

    /// Validate one caller-supplied reference against this guide's retained index.
    /// Refuses unknown IDs, substituted bytes, invalid UTF-8 and empty/oversized text.
    pub fn reference<'a>(&'a self, id: &str, bytes: &'a [u8]) -> Result<GuideReference<'a>, Error> {
        let entry = self
            .guide
            .document
            .references
            .iter()
            .find(|entry| entry.id == id)
            .ok_or(Error::Contract(Violation::Guidance))?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::Contract(Violation::Limit));
        }
        if digest(bytes) != entry.sha256 {
            return Err(Error::Contract(Violation::Guidance));
        }
        let text = std::str::from_utf8(bytes)?;
        if !markdown(text) {
            return Err(Error::Contract(Violation::Guidance));
        }
        Ok(GuideReference {
            format: "detectr.guide-reference/1",
            package_sha256: self.package.pin(),
            rule_id: self.rule_id,
            guide_sha256: self.guide.pin(),
            reference_id: &entry.id,
            sha256: &entry.sha256,
            text,
            execution_admitted: false,
        })
    }
}

use crate::contracts::is_sha256 as valid_digest;
fn valid_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn single_line(s: &str, max: usize) -> bool {
    !s.trim().is_empty()
        && s.len() <= max
        && s.chars().all(|c| {
            !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}')
        })
}
fn markdown(s: &str) -> bool {
    !s.trim().is_empty()
        && s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}
fn valid_version(s: &str) -> bool {
    s.len() <= 64
        && s.split('.').count() == 3
        && s.split('.').all(|part| {
            !part.is_empty()
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
        })
}
