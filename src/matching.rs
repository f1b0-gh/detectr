use crate::contracts::codec::{decode, digest, encode};
use crate::contracts::{TimeError, UnixNanos};
use crate::{Error, Violation};
use enrichr::{Role, valid_text};
use rsigma_eval::{Engine, JsonEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeSet;

pub(crate) const BATCH_SECONDS: &str = "detectr.batch/1";
pub(crate) const BATCH_NANOS: &str = "detectr.batch/2";
pub(crate) const SOURCE_TIMESTAMP_NS: &str = "detectr.timestamp_ns";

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

/// A rule in the admitted package differs from the lifecycle status required by its caller.
#[derive(Debug, thiserror::Error)]
#[error("rule {rule} has status {actual:?}, expected {expected:?}")]
pub struct RuleStatusMismatch {
    pub rule: String,
    pub expected: rsigma_parser::Status,
    pub actual: Option<rsigma_parser::Status>,
}

/// Immutable admitted package and compiled evaluator. Admission grants no authority.
pub struct Package {
    pub(crate) trusted_site: bool,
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
        #[cfg(not(feature = "sql-admission"))]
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
        Self::build(doc, collection, digest(bytes), false)
    }
    fn build(
        doc: PackageDocument,
        collection: rsigma_parser::SigmaCollection,
        pin: String,
        trusted_site: bool,
    ) -> Result<Self, Error> {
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
        #[cfg(feature = "sql-admission")]
        if stateful && doc.mode == Mode::Sql {
            crate::sql_profile::validate_profile(&collection)?;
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
            trusted_site,
            mode: doc.mode,
            pin,
            collection,
            #[cfg(feature = "sql")]
            rules_yaml: doc.rules,
            engine,
            checks: doc.checks,
            stream,
            guidance: doc.guidance,
        })
    }
    #[cfg(feature = "registry")]
    pub(crate) fn from_registry(
        collection: rsigma_parser::SigmaCollection,
        pin: String,
        config: crate::registry::NativeConfig,
    ) -> Result<Self, Error> {
        if config.checks.len() > crate::limits::PACKAGE_CHECKS {
            return Err(Error::Contract(Violation::Limit));
        }
        let doc = PackageDocument {
            format: if config.stream.is_some() {
                "detectr.package/2"
            } else {
                "detectr.package/1"
            }
            .into(),
            id: pin.clone(),
            revision: pin.clone(),
            mode: Mode::Streaming,
            rules: String::new(),
            checks: config.checks,
            stream: config.stream,
            guidance: Vec::new(),
        };
        Self::build(doc, collection, pin, true)
    }
    /// The exact rule collection compiled during admission.
    pub fn rules(&self) -> &rsigma_parser::SigmaCollection {
        &self.collection
    }

    /// Check every detection and correlation in this revision.
    ///
    /// # Errors
    /// Returns the first rule with an absent or differing status.
    pub fn require_rule_status(
        &self,
        expected: rsigma_parser::Status,
    ) -> Result<(), RuleStatusMismatch> {
        let rules = self
            .collection
            .rules
            .iter()
            .map(|r| (&r.id, &r.title, r.status))
            .chain(
                self.collection
                    .correlations
                    .iter()
                    .map(|r| (&r.id, &r.title, r.status)),
            );
        for (id, title, actual) in rules {
            if actual != Some(expected) {
                return Err(RuleStatusMismatch {
                    rule: id.as_ref().unwrap_or(title).clone(),
                    expected,
                    actual,
                });
            }
        }
        Ok(())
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
    /// Unix seconds in batch/1 and Unix nanoseconds in batch/2.
    pub at: u64,
    pub logsource: LogSource,
    pub fields: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub format: String,
    pub tenant: String,
    /// Uses the same time unit as the event timestamps.
    pub evaluated_at: u64,
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "crate::TaskLimits::is_default")]
    pub limits: crate::TaskLimits,
}
impl Batch {
    /// Validate a legacy whole-second batch.
    pub fn validate(&self) -> Result<(), Error> {
        if self.format != BATCH_SECONDS {
            return Err(Error::Contract(Violation::Batch));
        }
        self.validate_native_input()
    }

    /// Validate a native input in its declared unit, while retaining its time precision.
    pub fn validate_native_input(&self) -> Result<(), Error> {
        self.validated_native_bytes().map(drop)
    }

    fn validated_native_bytes(&self) -> Result<Vec<u8>, Error> {
        let precise = match self.format.as_str() {
            BATCH_SECONDS => false,
            BATCH_NANOS => true,
            _ => return Err(Error::Contract(Violation::Batch)),
        };
        if !valid_text(&self.tenant) {
            return Err(Error::Contract(Violation::Batch));
        }
        if self.events.len() > self.limits.max_events() {
            return Err(Error::Contract(Violation::Limit));
        }
        // Also constrain callers using the Rust API, not just the JSON boundary.
        crate::contracts::validate_values(
            self.events.iter().flat_map(|event| event.fields.values()),
        )?;
        let bytes = encode(self)?;
        decode::<serde::de::IgnoredAny>(&bytes)?;
        if precise {
            UnixNanos::try_from(self.evaluated_at)?;
        }
        let mut ids = BTreeSet::new();
        for event in &self.events {
            if precise {
                UnixNanos::try_from(event.at)?;
                if event.at > self.evaluated_at {
                    return Err(TimeError::Future.into());
                }
                if event
                    .fields
                    .get(SOURCE_TIMESTAMP_NS)
                    .is_some_and(|value| value.as_u64() != Some(event.at))
                {
                    return Err(Error::Contract(Violation::Event));
                }
            }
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
        Ok(bytes)
    }

    /// Validate the original input, then convert to the seconds used by native
    /// matching and evidence. Callers bind custody to the original batch.
    pub(crate) fn native_seconds(&self) -> Result<Cow<'_, Self>, Error> {
        self.validate_native_input()?;
        self.seconds_after_validation()
    }

    fn seconds_after_validation(&self) -> Result<Cow<'_, Self>, Error> {
        if self.format == BATCH_SECONDS {
            return Ok(Cow::Borrowed(self));
        }
        let evaluated_at = UnixNanos::try_from(self.evaluated_at)?
            .exact_seconds()?
            .get();
        let events = self
            .events
            .iter()
            .map(|event| {
                let at = UnixNanos::try_from(event.at)?.exact_seconds()?.get();
                Ok(Event {
                    at,
                    ..event.clone()
                })
            })
            .collect::<Result<Vec<_>, TimeError>>()?;
        Ok(Cow::Owned(Self {
            format: BATCH_SECONDS.into(),
            tenant: self.tenant.clone(),
            evaluated_at,
            events,
            limits: self.limits,
        }))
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
    #[serde(default, skip_serializing_if = "crate::TaskLimits::is_default")]
    pub limits: crate::TaskLimits,
}
pub(crate) fn match_ids(package: &Package, event: &Event) -> Result<Vec<String>, Error> {
    let value = Value::Object(event.fields.clone());
    package
        .engine
        .as_ref()
        .ok_or(Error::Contract(Violation::Mode))?
        .evaluate_with_logsource(
            &RuleEvent::new(&value, package.trusted_site),
            &event.logsource.as_sigma(),
        )
        .into_iter()
        .map(|r| r.header.rule_id.ok_or(Error::Contract(Violation::Rules)))
        .collect()
}
pub fn evaluate(package: &Package, batch: &Batch) -> Result<Receipt, Error> {
    if package.mode != Mode::Streaming || package.stream.is_some() {
        return Err(Error::Contract(Violation::Mode));
    }
    let batch_sha256 = digest(&batch.validated_native_bytes()?);
    // Stateless Sigma predicates read the event fields. The original clock
    // stays in the admitted batch and its digest, including fractional instants.
    let mut matches = Vec::new();
    for event in &batch.events {
        for rule_id in match_ids(package, event)? {
            if matches.len() >= batch.limits.max_matches() {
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
    let receipt = Receipt {
        format: "detectr.matches/1".into(),
        package_sha256: package.pin.clone(),
        batch_sha256,
        mode: package.mode,
        processed: batch.events.len(),
        matches,
        limits: batch.limits,
    };
    // Raised count budgets must still produce an artifact the bounded consumer
    // can admit. The Rust API has the same output boundary as the CLI.
    decode::<serde::de::IgnoredAny>(&encode(&receipt)?)?;
    Ok(receipt)
}

/// Field-only view: trusted site lookup has no fallback to caller-authored aliases.
pub(crate) struct RuleEvent<'a> {
    inner: JsonEvent<'a>,
    trusted_site: bool,
}
impl<'a> RuleEvent<'a> {
    pub(crate) fn new(value: &'a Value, trusted_site: bool) -> Self {
        Self {
            inner: JsonEvent::borrow(value),
            trusted_site,
        }
    }
}
impl rsigma_eval::Event for RuleEvent<'_> {
    fn get_field(&self, path: &str) -> Option<rsigma_eval::EventValue<'_>> {
        self.inner
            .get_field(if self.trusted_site && path == "site.id" {
                "ecspect.target.ingestion_site.id"
            } else {
                path
            })
    }
    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.inner.any_string_value(pred)
    }
    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.inner.all_string_values()
    }
    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        let mut keys = self.inner.field_keys();
        if self.trusted_site {
            keys.push(Cow::Borrowed("site.id"));
        }
        keys
    }
    fn to_json(&self) -> Value {
        self.inner.to_json()
    }
}
