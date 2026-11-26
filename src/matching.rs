use crate::{Error, Violation};
use enrichr::{Role, decode, digest, encode, valid_text};
use rsigma_eval::{Engine, JsonEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Streaming,
    Sql,
}

/// A closed, one-hop subject selector. Source authorization remains with the host.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SubjectFrom {
    ProcessSha256 { source: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub rule_id: String,
    pub role: Role,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_from: Option<SubjectFrom>,
    pub max_age: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageDocument {
    format: String,
    id: String,
    revision: String,
    mode: Mode,
    rules: String,
    checks: Vec<Check>,
    #[serde(default)]
    stream: Option<crate::StreamConfig>,
    #[serde(default)]
    guidance: Vec<crate::GuideBinding>,
}

/// Immutable admitted package and compiled evaluator. Admission grants no authority.
pub struct Package {
    pub(crate) mode: Mode,
    pub(crate) pin: String,
    pub(crate) collection: rsigma_parser::SigmaCollection,
    #[cfg(feature = "sql")]
    pub(crate) rules_yaml: String,
    pub(crate) engine: Option<Engine>,
    pub(crate) checks: Vec<Check>,
    pub(crate) stream: Option<crate::StreamConfig>,
    guidance: Vec<crate::GuideBinding>,
}
impl Package {
    pub fn admit(bytes: &[u8]) -> Result<Self, Error> {
        let doc: PackageDocument = decode(bytes)?;
        #[cfg(not(feature = "sql"))]
        if doc.mode == Mode::Sql {
            return Err(Error::Contract(Violation::Mode));
        }
        if doc.format != "detectr.package/1" && doc.format != "detectr.package/2" {
            return Err(Error::Contract(Violation::Version));
        }
        if !valid_text(&doc.id) || !valid_text(&doc.revision) {
            return Err(Error::Contract(Violation::Package));
        }
        if doc.rules.is_empty()
            || doc.rules.len() > 262_144
            || doc.checks.len() > crate::limits::PACKAGE_CHECKS
        {
            return Err(Error::Contract(Violation::Limit));
        }
        let collection = rsigma_parser::parse_sigma_yaml(&doc.rules)?;
        let stateful = doc.format == "detectr.package/2";
        if collection.rules.is_empty()
            || collection.rules.len() > crate::limits::PACKAGE_RULES
            || !collection.diagnostics.is_empty()
            || (!stateful && !collection.correlations.is_empty())
            || !collection.filters.is_empty()
        {
            return Err(Error::Contract(Violation::Rules));
        }
        let stream = if stateful && doc.mode == Mode::Streaming {
            let config = doc.stream.unwrap_or_default();
            crate::stream::validate_profile(&collection, &config)?;
            Some(config)
        } else {
            if doc.stream.is_some() {
                return Err(Error::Contract(Violation::Version));
            }
            None
        };
        #[cfg(feature = "sql")]
        if stateful && doc.mode == Mode::Sql {
            crate::sql::validate_profile(&collection)?;
        }
        let mut ids = BTreeSet::new();
        for rule in &collection.rules {
            if !rule.logsource.custom.is_empty() {
                return Err(Error::Contract(Violation::Rules));
            }
            let id = rule
                .id
                .as_deref()
                .ok_or(Error::Contract(Violation::Rules))?;
            if !valid_text(id) || !ids.insert(id) {
                return Err(Error::Contract(Violation::Rules));
            }
        }
        for rule in &collection.correlations {
            let id = rule
                .id
                .as_deref()
                .filter(|id| valid_text(id))
                .ok_or(Error::Contract(Violation::Rules))?;
            if !ids.insert(id) {
                return Err(Error::Contract(Violation::Rules));
            }
        }
        validate_checks(&doc.checks, &ids)?;
        crate::guidance::validate_bindings(&doc.guidance, &ids)?;
        let engine = if doc.mode == Mode::Streaming {
            let mut engine = Engine::new();
            engine.add_collection(&collection)?;
            Some(engine)
        } else {
            None
        };
        Ok(Self {
            mode: doc.mode,
            pin: digest(bytes),
            collection,
            #[cfg(feature = "sql")]
            rules_yaml: doc.rules,
            engine,
            checks: doc.checks,
            stream,
            guidance: doc.guidance,
        })
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
    pub fn guidance(&self) -> &[crate::GuideBinding] {
        &self.guidance
    }
}

pub(crate) fn validate_checks(checks_input: &[Check], ids: &BTreeSet<&str>) -> Result<(), Error> {
    if checks_input.len() > crate::limits::PACKAGE_CHECKS {
        return Err(Error::Contract(Violation::Limit));
    }
    let mut checks = BTreeSet::new();
    for check in checks_input {
        if !ids.contains(check.rule_id.as_str())
            || !valid_text(&check.source)
            || !valid_selector(check, checks_input)
            || check.max_age == 0
            || !checks.insert((
                &check.rule_id,
                check.role,
                &check.source,
                &check.subject_field,
                &check.subject_from,
            ))
        {
            return Err(Error::Contract(Violation::Checks));
        }
    }
    Ok(())
}

// This reads the finite guard fixture only. It does not admit a Sigma package.
pub(crate) fn guard_fixture_checks(bytes: &[u8], rule: &str) -> Result<Vec<Check>, Error> {
    let doc: PackageDocument = decode(bytes)?;
    if doc.format != "detectr.package/1"
        || doc.mode != Mode::Streaming
        || doc.stream.is_some()
        || !valid_text(&doc.id)
        || !valid_text(&doc.revision)
        || !valid_text(rule)
    {
        return Err(Error::Contract(Violation::Package));
    }
    validate_checks(&doc.checks, &BTreeSet::from([rule]))?;
    Ok(doc.checks)
}

fn valid_selector(check: &Check, checks: &[Check]) -> bool {
    match (&check.subject_field, &check.subject_from) {
        (Some(field), None) => valid_text(field),
        (None, Some(SubjectFrom::ProcessSha256 { source })) => {
            check.role == Role::HashReputation
                && valid_text(source)
                && checks
                    .iter()
                    .filter(|parent| {
                        parent.rule_id == check.rule_id
                            && parent.source == *source
                            && parent.role == Role::ProcessProvenance
                            && parent.subject_from.is_none()
                            && parent.subject_field.as_ref().is_some_and(|f| valid_text(f))
                    })
                    .count()
                    == 1
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSource {
    pub product: String,
    pub category: String,
    pub service: Option<String>,
}
impl LogSource {
    pub(crate) fn as_sigma(&self) -> rsigma_parser::LogSource {
        rsigma_parser::LogSource {
            product: Some(self.product.clone()),
            category: Some(self.category.clone()),
            service: self.service.clone(),
            ..Default::default()
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub at: u64,
    pub logsource: LogSource,
    pub fields: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub format: String,
    pub tenant: String,
    pub evaluated_at: u64,
    pub events: Vec<Event>,
}
impl Batch {
    pub fn validate(&self) -> Result<(), Error> {
        if self.format != "detectr.batch/1" || !valid_text(&self.tenant) {
            return Err(Error::Contract(Violation::Batch));
        }
        if self.events.len() > crate::limits::BATCH_EVENTS {
            return Err(Error::Contract(Violation::Limit));
        }
        // Also constrain callers using the Rust API, not just the JSON boundary.
        decode::<Value>(&encode(self)?)?;
        let mut ids = BTreeSet::new();
        for event in &self.events {
            if !valid_text(&event.id)
                || event.at > self.evaluated_at
                || !ids.insert(&event.id)
                || !valid_text(&event.logsource.product)
                || !valid_text(&event.logsource.category)
                || event
                    .logsource
                    .service
                    .as_ref()
                    .is_some_and(|s| !valid_text(s))
                || !valid_fields(&event.fields)
            {
                return Err(Error::Contract(Violation::Event));
            }
        }
        Ok(())
    }
}

pub(crate) fn valid_fields(fields: &Map<String, Value>) -> bool {
    fields.len() <= crate::limits::EVENT_FIELDS
        && fields
            .iter()
            .all(|(key, value)| valid_text(key) && !value.is_object())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub package_sha256: String,
    pub batch_sha256: String,
    pub rule_id: String,
    pub event_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub format: String,
    pub package_sha256: String,
    pub batch_sha256: String,
    pub mode: Mode,
    pub processed: usize,
    pub matches: Vec<Observation>,
}
pub(crate) fn match_ids(package: &Package, event: &Event) -> Result<Vec<String>, Error> {
    let value = Value::Object(event.fields.clone());
    package
        .engine
        .as_ref()
        .ok_or(Error::Contract(Violation::Mode))?
        .evaluate_with_logsource(&JsonEvent::borrow(&value), &event.logsource.as_sigma())
        .into_iter()
        .map(|r| r.header.rule_id.ok_or(Error::Contract(Violation::Rules)))
        .collect()
}
pub fn evaluate(package: &Package, batch: &Batch) -> Result<Receipt, Error> {
    if package.mode != Mode::Streaming || package.stream.is_some() {
        return Err(Error::Contract(Violation::Mode));
    }
    batch.validate()?;
    let batch_sha256 = digest(&encode(batch)?);
    let mut matches = Vec::new();
    for event in &batch.events {
        for rule_id in match_ids(package, event)? {
            if matches.len() >= 256 {
                return Err(Error::Contract(Violation::Limit));
            }
            matches.push(Observation {
                package_sha256: package.pin.clone(),
                batch_sha256: batch_sha256.clone(),
                rule_id,
                event_id: event.id.clone(),
            });
        }
    }
    Ok(Receipt {
        format: "detectr.matches/1".into(),
        package_sha256: package.pin.clone(),
        batch_sha256,
        mode: package.mode,
        processed: batch.events.len(),
        matches,
    })
}
