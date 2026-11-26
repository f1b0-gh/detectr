use super::{
    AdviceError, MAX_CONTEXT_ROWS, MAX_QUERY_ROWS, ProcessFeatures, RetainedMatches, Violation,
    admitted,
    features::{COLUMNS, Fields},
    require,
};
use crate::{Batch, Package, contracts::is_sha256, evaluate};
use enrichr::{digest, encode, valid_text};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileDocument {
    format: String,
    resource_server: String,
    model_revision: String,
    device: String,
    model_size: String,
    recipe: String,
    target: String,
    classes: Vec<String>,
    fields: Fields,
}
/// Accepted deployment description, not a GNAP grant or model attestation.
#[derive(Debug, Clone)]
pub struct ModelProfile {
    document: ProfileDocument,
    pin: String,
}
impl ModelProfile {
    pub fn admit(bytes: &[u8], accepted_sha256: &str) -> Result<Self, AdviceError> {
        let doc: ProfileDocument = admitted(bytes, accepted_sha256)?;
        let fields = [
            &doc.fields.image,
            &doc.fields.command_line,
            &doc.fields.user,
            &doc.fields.integrity,
        ];
        require(
            doc.format == "detectr.model-profile/1"
                && doc.recipe == "process_summary_v1"
                && logical_rs(&doc.resource_server)
                && valid_text(&doc.model_revision)
                && matches!(doc.device.as_str(), "cpu" | "cuda")
                && matches!(doc.model_size.as_str(), "small" | "medium" | "large")
                && valid_text(&doc.target)
                && !COLUMNS.contains(&doc.target.as_str())
                && (2..=16).contains(&doc.classes.len())
                && doc.classes.iter().all(|s| valid_text(s) && s.len() <= 64)
                && doc.classes.iter().collect::<BTreeSet<_>>().len() == doc.classes.len()
                && fields.iter().all(|s| valid_text(s))
                && fields.into_iter().collect::<BTreeSet<_>>().len() == 4,
            Violation::Profile,
        )?;
        Ok(Self {
            document: doc,
            pin: accepted_sha256.to_owned(),
        })
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
    /// The same bounded recipe for both current observations and historical rows.
    pub fn project_process(
        &self,
        fields: &serde_json::Map<String, Value>,
    ) -> Result<ProcessFeatures, AdviceError> {
        require(
            fields.len() <= crate::limits::EVENT_FIELDS,
            Violation::Limit,
        )?;
        ProcessFeatures::project(&self.document.fields, fields)
    }
    pub(super) fn model_revision(&self) -> &str {
        &self.document.model_revision
    }
    pub(super) fn classes(&self) -> &[String] {
        &self.document.classes
    }
    pub(super) fn matches_backend(&self, device: &str, size: &str) -> bool {
        self.document.device == device && self.document.model_size == size
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextRow {
    event_id: String,
    event_at: u64,
    known_at: u64,
    label: String,
    features: ProcessFeatures,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextDocument {
    format: String,
    tenant: String,
    profile_sha256: String,
    rows: Vec<ContextRow>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Candidate {
    pub id: String,
    pub rule_id: String,
    pub event_id: String,
    pub event_at: u64,
    pub features: ProcessFeatures,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestDocument {
    pub format: String,
    pub tenant: String,
    pub evaluated_at: u64,
    pub profile_sha256: String,
    pub package_sha256: String,
    pub batch_sha256: String,
    pub context_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha256: Option<String>,
    context: ContextDocument,
    // All batch IDs, including non-matches, exclude current events from historical labels.
    batch_event_ids: Vec<String>,
    pub candidates: Vec<Candidate>,
    num_estimators: u8,
}
/// Immutable request. Restore only using an independently retained accepted pin.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct AdviceRequest {
    pub(super) document: RequestDocument,
    #[serde(skip)]
    pub(super) pin: String,
    #[serde(skip)]
    pub(super) profile: ModelProfile,
}
impl AdviceRequest {
    pub fn prepare(
        profile: &ModelProfile,
        package: &Package,
        batch: &Batch,
        context: &[u8],
        context_sha256: &str,
        num_estimators: u8,
    ) -> Result<Self, AdviceError> {
        let context = admitted(context, context_sha256)?;
        bounded_batch_values(batch)?;
        let receipt = evaluate(package, batch)?;
        let bytes = encode(&receipt)?;
        let retained = RetainedMatches::admit(&bytes, &digest(&bytes), batch)?;
        Self::prepared(
            profile,
            &retained,
            batch,
            context,
            context_sha256,
            num_estimators,
        )
    }

    /// Prepare from host-accepted matching output without loading rules or
    /// rerunning Sigma. The host owns receipt provenance and disclosure policy.
    pub fn prepare_from_receipt(
        profile: &ModelProfile,
        retained: &RetainedMatches,
        batch: &Batch,
        context: &[u8],
        context_sha256: &str,
        num_estimators: u8,
    ) -> Result<Self, AdviceError> {
        retained.validate(batch)?;
        let context = admitted(context, context_sha256)?;
        Self::prepared(
            profile,
            retained,
            batch,
            context,
            context_sha256,
            num_estimators,
        )
    }

    fn prepared(
        profile: &ModelProfile,
        retained: &RetainedMatches,
        batch: &Batch,
        context: ContextDocument,
        context_sha256: &str,
        num_estimators: u8,
    ) -> Result<Self, AdviceError> {
        let receipt = &retained.receipt;
        let mut candidates = Vec::with_capacity(receipt.matches.len());
        for observation in &receipt.matches {
            let event = batch
                .events
                .iter()
                .find(|e| e.id == observation.event_id)
                .ok_or(AdviceError::Contract(Violation::Request))?;
            require(
                event.logsource.category == "process_creation",
                Violation::Features,
            )?;
            candidates.push(Candidate {
                id: candidate_id(
                    &batch.tenant,
                    &receipt.package_sha256,
                    &observation.rule_id,
                    &event.id,
                    event.at,
                )?,
                rule_id: observation.rule_id.clone(),
                event_id: event.id.clone(),
                event_at: event.at,
                features: ProcessFeatures::project(&profile.document.fields, &event.fields)?,
            });
        }
        let doc = RequestDocument {
            format: "detectr.advice-request/2".into(),
            tenant: batch.tenant.clone(),
            evaluated_at: batch.evaluated_at,
            profile_sha256: profile.pin.clone(),
            package_sha256: receipt.package_sha256.clone(),
            batch_sha256: receipt.batch_sha256.clone(),
            context_sha256: context_sha256.to_owned(),
            receipt_sha256: Some(retained.pin.clone()),
            context,
            batch_event_ids: batch.events.iter().map(|e| e.id.clone()).collect(),
            candidates,
            num_estimators,
        };
        Self::validated(doc, profile, None)
    }
    pub fn admit(
        bytes: &[u8],
        accepted_sha256: &str,
        profile: &ModelProfile,
    ) -> Result<Self, AdviceError> {
        Self::validated(
            admitted(bytes, accepted_sha256)?,
            profile,
            Some(accepted_sha256),
        )
    }
    fn validated(
        doc: RequestDocument,
        profile: &ModelProfile,
        pin: Option<&str>,
    ) -> Result<Self, AdviceError> {
        let bytes = encode(&doc)?;
        require(
            match (doc.format.as_str(), doc.receipt_sha256.as_deref()) {
                ("detectr.advice-request/1", None) => true,
                ("detectr.advice-request/2", Some(pin)) => is_sha256(pin),
                _ => false,
            } && valid_text(&doc.tenant)
                && doc.profile_sha256 == profile.pin
                && [&doc.package_sha256, &doc.batch_sha256, &doc.context_sha256]
                    .iter()
                    .all(|s| is_sha256(s))
                && (1..=32).contains(&doc.num_estimators),
            Violation::Request,
        )?;
        require(
            doc.candidates.len() <= MAX_QUERY_ROWS
                && doc.batch_event_ids.len() <= crate::limits::BATCH_EVENTS
                && doc.context.rows.len() <= MAX_CONTEXT_ROWS,
            Violation::Limit,
        )?;
        let batch_ids: BTreeSet<_> = doc.batch_event_ids.iter().collect();
        require(
            batch_ids.len() == doc.batch_event_ids.len() && batch_ids.iter().all(|s| valid_text(s)),
            Violation::Request,
        )?;
        let mut ids = BTreeSet::new();
        for c in &doc.candidates {
            require(
                valid_text(&c.rule_id)
                    && batch_ids.contains(&c.event_id)
                    && c.event_at <= doc.evaluated_at
                    && c.id
                        == candidate_id(
                            &doc.tenant,
                            &doc.package_sha256,
                            &c.rule_id,
                            &c.event_id,
                            c.event_at,
                        )?
                    && ids.insert(&c.id),
                Violation::Request,
            )?;
            c.features.validate()?;
            require(c.features.has_observations(), Violation::Features)?;
        }
        require(
            doc.context.format == "detectr.advice-context/1"
                && doc.context.tenant == doc.tenant
                && doc.context.profile_sha256 == profile.pin,
            Violation::Context,
        )?;
        let mut historical_ids = BTreeSet::new();
        let mut labels = BTreeSet::new();
        for row in &doc.context.rows {
            require(
                valid_text(&row.event_id)
                    && !batch_ids.contains(&row.event_id)
                    && historical_ids.insert(&row.event_id)
                    && row.event_at <= row.known_at
                    && row.known_at <= doc.evaluated_at
                    && profile.document.classes.contains(&row.label),
                Violation::Context,
            )?;
            row.features.validate()?;
            labels.insert(&row.label);
        }
        // A successful zero-match batch needs no model context.
        require(
            doc.candidates.is_empty() || labels.len() == profile.document.classes.len(),
            Violation::Context,
        )?;
        Ok(Self {
            document: doc,
            pin: pin.map(str::to_owned).unwrap_or_else(|| digest(&bytes)),
            profile: profile.clone(),
        })
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
    /// No endpoint selection or authorization is performed. Null payload means no dispatch.
    pub fn wire(&self) -> Result<Value, AdviceError> {
        let payload = if self.document.candidates.is_empty() {
            Value::Null
        } else {
            let mut context = Vec::with_capacity(self.document.context.rows.len());
            for row in &self.document.context.rows {
                let mut fields: serde_json::Map<String, Value> =
                    enrichr::decode(&encode(&row.features)?)?;
                fields.insert(self.profile.document.target.clone(), json!(row.label));
                context.push(fields);
            }
            json!({"task":"classification","target":self.profile.document.target,"num_estimators":self.document.num_estimators,"context":context,"query":self.document.candidates.iter().map(|c| &c.features).collect::<Vec<_>>()})
        };
        let wire = json!({"format":"detectr.advice-wire/2","resource_server":self.profile.document.resource_server,"model_revision":self.profile.document.model_revision,"device":self.profile.document.device,"model_size":self.profile.document.model_size,"classes":self.profile.document.classes,"candidate_ids":self.document.candidates.iter().map(|c| &c.id).collect::<Vec<_>>(),"profile_sha256":self.profile.pin,"request_sha256":self.pin,"execution_authorized":false,"outcome":if payload.is_null() {"no_candidates"} else {"prepared"},"payload":payload});
        encode(&wire)?;
        Ok(wire)
    }
}
fn candidate_id(
    tenant: &str,
    package: &str,
    rule: &str,
    event: &str,
    at: u64,
) -> Result<String, AdviceError> {
    Ok(digest(&encode(&(
        "detectr.advice-candidate/1",
        tenant,
        package,
        rule,
        event,
        at,
    ))?))
}

// This is a logical deployment name, not a URL parser. Host configuration owns endpoints.
fn logical_rs(value: &str) -> bool {
    let atom = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    valid_text(value)
        && match value.strip_prefix("urn:") {
            Some(name) => name.contains(':') && name.split(':').all(atom),
            None => atom(value),
        }
}

// Rust callers already own Values. Refuse excessive shape iteratively before
// evaluate() reaches the existing recursive JSON encoder. The byte decoder then
// enforces its complete document bounds; this preflight is stack protection.
pub(super) fn bounded_batch_values(batch: &Batch) -> Result<(), AdviceError> {
    require(
        batch.events.len() <= crate::limits::BATCH_EVENTS,
        Violation::Limit,
    )?;
    let mut seen = 0usize;
    for event in &batch.events {
        require(
            event.fields.len() <= crate::limits::EVENT_FIELDS,
            Violation::Limit,
        )?;
        let mut pending: Vec<_> = event.fields.values().map(|value| (value, 0usize)).collect();
        while let Some((value, depth)) = pending.pop() {
            seen += 1;
            require(depth <= 32 && seen <= 100_000, Violation::Limit)?;
            let available = 100_000usize.saturating_sub(seen + pending.len());
            match value {
                Value::Array(values) => {
                    require(values.len() <= available, Violation::Limit)?;
                    pending.extend(values.iter().map(|v| (v, depth + 1)));
                }
                Value::Object(values) => {
                    require(values.len() <= available, Violation::Limit)?;
                    pending.extend(values.values().map(|v| (v, depth + 1)));
                }
                _ => {}
            }
        }
    }
    Ok(())
}
