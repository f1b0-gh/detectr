//! Explicit, bounded projection of host-verified Normalizr slices into detection events.
use crate::contracts::codec::{decode, digest, encode, verify};
use crate::contracts::{TimeError, UnixNanos, UnixSeconds};
use crate::limits::ARTIFACT_BYTES as MAX_BYTES;
use crate::matching::{BATCH_NANOS, BATCH_SECONDS, SOURCE_TIMESTAMP_NS};
use crate::{Batch, Error, Event, LogSource, Violation};
use enrichr::valid_text;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

mod schema;
pub use schema::NormalizedSchema;
use schema::valid_key;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampPolicy {
    ExactSeconds,
    FloorSeconds,
    PreserveNanos,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum FieldKind {
    Text,
    Integer,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    path: Vec<String>,
    field: String,
    kind: FieldKind,
    required: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    profile: String,
    logsource: LogSource,
    fields: Vec<Binding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanDocument {
    format: String,
    id: String,
    revision: String,
    schema_id: String,
    schema_sha256: String,
    timestamp_policy: TimestampPolicy,
    profiles: Vec<Profile>,
}

/// Immutable field mappings. The caller authorizes the plan for its rule packages.
pub struct ProjectionPlan {
    document: PlanDocument,
    pin: String,
    schema: NormalizedSchema,
}
impl ProjectionPlan {
    /// Refuses malformed, ambiguous, reserved or oversized mappings.
    pub fn admit(bytes: &[u8]) -> Result<Self, Error> {
        let document: PlanDocument = decode(bytes)?;
        if !matches!(
            (document.format.as_str(), document.timestamp_policy),
            (
                "detectr.projection-plan/1",
                TimestampPolicy::ExactSeconds | TimestampPolicy::FloorSeconds
            ) | ("detectr.projection-plan/2", TimestampPolicy::PreserveNanos)
        ) {
            return Err(Error::Contract(Violation::Version));
        }
        let schema = NormalizedSchema::admit(&document.schema_id)?;
        if !valid_text(&document.id)
            || !valid_text(&document.revision)
            || !valid_pin(&document.schema_sha256)
        {
            return Err(Error::Contract(Violation::Source));
        }
        if document.profiles.is_empty() || document.profiles.len() > 16 {
            return Err(Error::Contract(Violation::Limit));
        }
        let mut names = BTreeSet::new();
        let mut total = 0;
        for profile in &document.profiles {
            if !valid_text(&profile.profile)
                || !names.insert(&profile.profile)
                || !valid_text(&profile.logsource.product)
                || !valid_text(&profile.logsource.category)
                || profile
                    .logsource
                    .service
                    .as_ref()
                    .is_some_and(|v| !valid_text(v))
            {
                return Err(Error::Contract(Violation::Source));
            }
            total += profile.fields.len();
            let explicit_limit = if schema == NormalizedSchema::WindowsZeekV4 {
                125
            } else {
                126
            };
            if profile.fields.len() > explicit_limit || total > 512 {
                return Err(Error::Contract(Violation::Limit));
            }
            let mut fields = BTreeSet::new();
            for binding in &profile.fields {
                if !valid_text(&binding.field)
                    || binding.field.starts_with("detectr.")
                    || binding.field == "ecspect.target.ingestion_site"
                    || binding.field.starts_with("ecspect.target.ingestion_site.")
                    || (schema == NormalizedSchema::WindowsZeekV4 && binding.field == "site.id")
                    || !fields.insert(&binding.field)
                    || binding.path.is_empty()
                    || binding.path.len() > 32
                    || !binding.path.iter().all(|s| valid_key(s))
                {
                    return Err(Error::Contract(Violation::Checks));
                }
            }
        }
        Ok(Self {
            document,
            pin: digest(bytes),
            schema,
        })
    }
    pub fn schema(&self) -> NormalizedSchema {
        self.schema
    }

    pub fn pin(&self) -> &str {
        &self.pin
    }
    #[cfg(feature = "sql")]
    pub(crate) fn sql_logsource(&self, profile: &str, schema: &str) -> Result<&LogSource, Error> {
        if schema != self.document.schema_sha256 {
            return Err(Error::Contract(Violation::Source));
        }
        self.document
            .profiles
            .iter()
            .find(|p| p.profile == profile)
            .map(|p| &p.logsource)
            .ok_or(Error::Contract(Violation::Source))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizedSource {
    pub object_id: String,
    pub receipt_sha256: String,
    pub output_sha256: String,
    pub outcomes_sha256: String,
    pub layout_sha256: String,
    pub schema_id: String,
    pub schema_sha256: String,
    pub records: u64,
    pub accepted: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    ordinal: u64,
    profile: String,
    payload: Map<String, Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputDocument {
    format: String,
    tenant: String,
    source: NormalizedSource,
    accepted_offset: u64,
    rows: Vec<Row>,
}

/// A host-accepted slice, not an authentication of the Normalizr publication.
/// The host verifies artifacts and joins accepted outcomes to payloads before admission.
pub struct RetainedNormalizedInput {
    document: InputDocument,
    pin: String,
    schema: NormalizedSchema,
}
impl RetainedNormalizedInput {
    /// Checks the accepted byte pin, bounded structure and ordered slice identity.
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        let document: InputDocument = decode(bytes)?;
        verify(bytes, accepted_sha256)?;
        if document.format != "detectr.normalized-input/1" {
            return Err(Error::Contract(Violation::Version));
        }
        let schema = NormalizedSchema::admit(&document.source.schema_id)?;
        let source = &document.source;
        if !valid_text(&document.tenant)
            || [
                &source.object_id,
                &source.receipt_sha256,
                &source.output_sha256,
                &source.outcomes_sha256,
                &source.layout_sha256,
                &source.schema_sha256,
            ]
            .iter()
            .any(|pin| !valid_pin(pin))
            || source.accepted > source.records
        {
            return Err(Error::Contract(Violation::Source));
        }
        if document.rows.len() > crate::limits::BATCH_EVENTS {
            return Err(Error::Contract(Violation::Limit));
        }
        let count = document.rows.len() as u64;
        if document
            .accepted_offset
            .checked_add(count)
            .is_none_or(|end| end > source.accepted)
        {
            return Err(Error::Contract(Violation::Source));
        }
        let mut previous = None;
        for (position, row) in document.rows.iter().enumerate() {
            let accepted_position = document.accepted_offset + position as u64;
            if row.ordinal >= source.records
                || row.ordinal < accepted_position
                || row.ordinal.saturating_sub(accepted_position) > source.records - source.accepted
                || previous.is_some_and(|ordinal| ordinal >= row.ordinal)
                || !valid_text(&row.profile)
                || !schema.valid_payload(&row.payload)
            {
                return Err(Error::Contract(Violation::Event));
            }
            previous = Some(row.ordinal);
        }
        Ok(Self {
            document,
            pin: accepted_sha256.to_owned(),
            schema,
        })
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
}

#[derive(Serialize)]
pub struct ProjectionReceipt {
    pub format: &'static str,
    pub plan_sha256: String,
    pub input_sha256: String,
    pub batch_sha256: String,
    pub source: NormalizedSource,
    pub accepted_from: u64,
    pub accepted_to: u64,
    pub timestamp_policy: TimestampPolicy,
    pub evaluated_at: u64,
    pub emitted: usize,
    pub rounded_events: usize,
}
#[derive(Serialize)]
pub struct ProjectedBatch {
    pub batch: Batch,
    pub receipt: ProjectionReceipt,
}

/// Copy explicitly selected scalars without coercion, reordering or path rewriting.
/// The cutoff uses Unix seconds for plan/1 and Unix nanoseconds for plan/2.
/// Refuses the entire step on a missing required field, wrong type, unknown profile,
/// schema mismatch, inadmissible timestamp or input/output limit violation.
pub fn project_events(
    plan: &ProjectionPlan,
    input: &RetainedNormalizedInput,
    evaluated_at: u64,
) -> Result<ProjectedBatch, Error> {
    let source = &input.document.source;
    if input.schema != plan.schema || source.schema_sha256 != plan.document.schema_sha256 {
        return Err(Error::Contract(Violation::Source));
    }
    let policy = plan.document.timestamp_policy;
    let exact_cutoff = match policy {
        TimestampPolicy::PreserveNanos => Some(UnixNanos::try_from(evaluated_at)?),
        TimestampPolicy::ExactSeconds | TimestampPolicy::FloorSeconds => None,
    };
    let mut events = Vec::with_capacity(input.document.rows.len());
    let mut rounded_events = 0;
    // Bound alias expansion before cloning values; final encoding also accounts for envelopes.
    let mut copied_bytes = 0usize;
    for row in &input.document.rows {
        let profile = plan
            .document
            .profiles
            .iter()
            .find(|p| p.profile == row.profile)
            .ok_or(Error::Contract(Violation::Source))?;
        let nanos = plan.schema.timestamp(&row.payload)?;
        let at = if let Some(cutoff) = exact_cutoff {
            if nanos > cutoff {
                return Err(TimeError::Future.into());
            }
            u64::try_from(nanos.get()).map_err(|_| TimeError::Negative)?
        } else {
            let rounded = !nanos.is_whole_second();
            if rounded && matches!(policy, TimestampPolicy::ExactSeconds) {
                return Err(Error::Contract(Violation::Event));
            }
            rounded_events += usize::from(rounded);
            nanos
                .floor_seconds_at(UnixSeconds::new(evaluated_at))
                .map_err(|_| Error::Contract(Violation::Event))?
                .get()
        };
        let id = format!("{}:{}", source.object_id, row.ordinal);
        let mut fields = Map::new();
        if plan.schema == NormalizedSchema::WindowsZeekV4
            && let Some(site) = schema::site(&row.payload)
        {
            fields.insert("ecspect.target.ingestion_site.id".into(), site.clone());
            copied_bytes = copied_bytes
                .checked_add(encode(site)?.len() + 40)
                .filter(|size| *size <= MAX_BYTES)
                .ok_or(Error::Contract(Violation::Limit))?;
        }
        fields.insert("detectr.occurrence_id".into(), Value::String(id.clone()));
        fields.insert(SOURCE_TIMESTAMP_NS.into(), Value::from(nanos.get()));
        for binding in &profile.fields {
            match select(&row.payload, &binding.path)? {
                None if binding.required => return Err(Error::Contract(Violation::Event)),
                None => {}
                Some(value) => {
                    if !matches!((&binding.kind, value), (FieldKind::Text, Value::String(_)))
                        && !(matches!(binding.kind, FieldKind::Integer) && value.as_i64().is_some())
                    {
                        return Err(Error::Contract(Violation::Event));
                    }
                    let size = encode(value)?.len() + encode(&binding.field)?.len() + 2;
                    copied_bytes = copied_bytes
                        .checked_add(size)
                        .filter(|size| *size <= MAX_BYTES)
                        .ok_or(Error::Contract(Violation::Limit))?;
                    fields.insert(binding.field.clone(), value.clone());
                }
            }
        }
        events.push(Event {
            id,
            at,
            logsource: profile.logsource.clone(),
            fields,
        });
    }
    let (batch_format, receipt_format) = if exact_cutoff.is_some() {
        (BATCH_NANOS, "detectr.projection-receipt/2")
    } else {
        (BATCH_SECONDS, "detectr.projection-receipt/1")
    };
    let batch = Batch {
        format: batch_format.into(),
        tenant: input.document.tenant.clone(),
        evaluated_at,
        events,
        limits: crate::TaskLimits::default(),
    };
    batch.validate_native_input()?;
    let receipt = ProjectionReceipt {
        format: receipt_format,
        plan_sha256: plan.pin.clone(),
        input_sha256: input.pin.clone(),
        batch_sha256: digest(&encode(&batch)?),
        source: source.clone(),
        accepted_from: input.document.accepted_offset,
        accepted_to: input.document.accepted_offset + batch.events.len() as u64,
        timestamp_policy: policy,
        evaluated_at,
        emitted: batch.events.len(),
        rounded_events,
    };
    let result = ProjectedBatch { batch, receipt };
    let bytes = encode(&result)?;
    // Keep the CLI framing newline inside the shared input/output byte limit.
    if bytes.len() >= MAX_BYTES {
        return Err(Error::Contract(Violation::Limit));
    }
    decode::<Value>(&bytes)?;
    Ok(result)
}

use crate::contracts::is_sha256 as valid_pin;
fn select<'a>(object: &'a Map<String, Value>, path: &[String]) -> Result<Option<&'a Value>, Error> {
    let Some((first, rest)) = path.split_first() else {
        return Err(Error::Contract(Violation::Checks));
    };
    let Some(value) = object.get(first) else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Ok(Some(value));
    }
    let nested = value.as_object().ok_or(Error::Contract(Violation::Event))?;
    select(nested, rest)
}
