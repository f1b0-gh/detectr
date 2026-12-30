use crate::contracts::UnixNanos;
use crate::matching::{BATCH_NANOS, BATCH_SECONDS};
mod assessment;
pub use assessment::{
    MissingStreamSubject, RetainedStreamEvents, RetainedStreamReceipt, StreamAssessment,
    StreamAssessmentInput, StreamObservation, assess_stream,
};
mod history;
mod package;
mod retention;
mod snapshot;
pub(crate) use package::validate_profile;
pub use package::{CapacityPolicy, StreamConfig};

use crate::contracts::codec::{decode, digest, encode};
use crate::{Batch, Error, Package, Violation};
use enrichr::valid_text;
use rsigma_eval::ResultBody;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::BTreeSet;

const PROFILE: &str = "detectr.stream/1-rsigma-snapshot/8";
const STRICT_PROFILE: &str = "detectr.stream/2-rsigma-snapshot/8";
const NANO_PROFILE: &str = "detectr.stream/3-unix-nanos-rsigma-snapshot/8";
const NANOS_PER_SECOND: u64 = 1_000_000_000;
const MAX_TIME: u64 = (i64::MAX / 2) as u64;

fn stream_match_id(nanos: bool, identity: impl Serialize) -> Result<String, Error> {
    // Equal numeric ticks from different time units identify different matches.
    if nanos {
        Ok(digest(&encode(&(NANO_PROFILE, identity))?))
    } else {
        Ok(digest(&encode(&identity)?))
    }
}

fn watermark_limit(profile: &str) -> u64 {
    match profile {
        STRICT_PROFILE => UnixNanos::MAX_WHOLE_SECOND.get(),
        _ => MAX_TIME,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamTask {
    pub format: String,
    pub stream_id: String,
    pub from_offset: u64,
    pub predecessor_sha256: Option<String>,
    /// Minimum event time admitted by a subsequent step, in the batch time unit.
    pub watermark: u64,
    pub batch: Batch,
}

impl StreamTask {
    /// Pairs with `detectr.batch/2` and evaluates Unix nanoseconds without conversion.
    pub const NANOSECOND_FORMAT: &'static str = "detectr.stream-task/3";
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointDocument {
    format: String,
    state_profile: String,
    package_sha256: String,
    tenant: String,
    stream_id: String,
    next_offset: u64,
    watermark: u64,
    last_event: Option<(u64, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    degraded: Option<StreamDegradation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_eviction_at: Option<u64>,
    #[serde(default, skip_serializing_if = "history::Clocks::is_empty")]
    degraded_rules: history::Clocks,
    state: Value,
}

/// Loss affecting this step or still active at the checkpoint. Offsets are zero-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamDegradation {
    pub first_eviction_offset: u64,
    pub evicted_groups: u64,
}

impl StreamDegradation {
    fn record(loss: &mut Option<Self>, offset: u64, count: u64) -> Result<(), Error> {
        let loss = loss.get_or_insert(Self {
            first_eviction_offset: offset,
            evicted_groups: 0,
        });
        loss.evicted_groups = loss
            .evicted_groups
            .checked_add(count)
            .ok_or(Error::Contract(Violation::Limit))?;
        Ok(())
    }
}

/// Immutable state artifact. The coordinator, not this type, accepts successors.
#[derive(Serialize)]
#[serde(transparent)]
pub struct StreamCheckpoint {
    document: CheckpointDocument,
    #[serde(skip)]
    pin: String,
}
impl StreamCheckpoint {
    /// Restore only against a digest obtained independently from accepted custody.
    /// Package-specific state validation occurs before `run_stream` imports it.
    pub fn restore(bytes: &[u8], accepted_sha256: &str) -> Result<Self, Error> {
        Self::from_bytes(bytes, Some(accepted_sha256))
    }

    fn from_bytes(bytes: &[u8], accepted_sha256: Option<&str>) -> Result<Self, Error> {
        let document: CheckpointDocument = decode(bytes)?;
        let pin = digest(bytes);
        if accepted_sha256.is_some_and(|expected| pin != expected)
            || !document.valid_history()
            || !matches!(
                document.state_profile.as_str(),
                PROFILE | STRICT_PROFILE | NANO_PROFILE
            )
            || !valid_pin(&document.package_sha256)
            || !valid_text(&document.tenant)
            || !valid_text(&document.stream_id)
            || document.watermark > watermark_limit(&document.state_profile)
            || document
                .last_event
                .as_ref()
                .is_some_and(|(at, id)| *at > document.watermark || !valid_text(id))
            || (document.next_offset == 0) != document.last_event.is_none()
        {
            return Err(Error::Contract(Violation::Source));
        }
        Ok(Self { document, pin })
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamEventRef {
    pub event_id: String,
    pub at: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamCorrelation {
    pub correlation_type: rsigma_parser::CorrelationType,
    pub group: Vec<(String, String)>,
    pub aggregate: f64,
    pub timespan_seconds: u64,
    /// Matches retained by RSigma. Missing aggregation values need not contribute
    /// numerically; repeated references are preserved, not silently deduplicated.
    pub matching_events: Vec<StreamEventRef>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamMatch {
    pub id: String,
    pub rule_id: String,
    pub trigger_event_id: String,
    pub at: u64,
    pub emission: usize,
    pub correlation: Option<StreamCorrelation>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamReceipt {
    pub format: String,
    pub package_sha256: String,
    pub task_sha256: String,
    pub evaluated_at: u64,
    pub tenant: String,
    pub stream_id: String,
    pub from_offset: u64,
    pub to_offset: u64,
    pub predecessor_sha256: Option<String>,
    pub checkpoint_sha256: String,
    pub watermark: u64,
    pub processed: usize,
    pub matches: Vec<StreamMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded: Option<StreamDegradation>,
    /// Correlation IDs whose matches are ineligible for assessment in this step.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub degraded_rules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "crate::TaskLimits::is_default")]
    pub limits: crate::TaskLimits,
}
#[derive(Serialize)]
pub struct StreamResult {
    pub receipt: StreamReceipt,
    pub checkpoint: StreamCheckpoint,
}

/// Reuses compiled RSigma rules across finite steps of the same stream and clock.
/// Each continuation still restores the independently accepted predecessor.
/// A genesis step starts fresh, and a refused step discards the prepared engine.
pub struct StreamEvaluator<'a> {
    package: &'a Package,
    prepared: Option<PreparedCorrelation<'a>>,
}

struct PreparedCorrelation<'a> {
    tenant: String,
    stream_id: String,
    profile: &'static str,
    collection: Cow<'a, rsigma_parser::SigmaCollection>,
    config: Cow<'a, StreamConfig>,
    engine: rsigma_eval::CorrelationEngine,
}

impl<'a> StreamEvaluator<'a> {
    pub fn new(package: &'a Package) -> Self {
        Self {
            package,
            prepared: None,
        }
    }

    pub fn run(
        &mut self,
        task: &StreamTask,
        predecessor: Option<&StreamCheckpoint>,
    ) -> Result<StreamResult, Error> {
        let result = run_prepared(self.package, task, predecessor, &mut self.prepared);
        if result.is_err() {
            self.prepared = None;
        }
        result
    }
}

/// Evaluate one finite step from an immutable accepted predecessor. Returning a
/// successor is a proposal; Pipelinr must atomically accept it against the original
/// predecessor/cursor before advancing or delivering any of its observations.
pub fn run_stream(
    package: &Package,
    task: &StreamTask,
    predecessor: Option<&StreamCheckpoint>,
) -> Result<StreamResult, Error> {
    StreamEvaluator::new(package).run(task, predecessor)
}

fn run_prepared<'a>(
    package: &'a Package,
    task: &StreamTask,
    predecessor: Option<&StreamCheckpoint>,
    prepared: &mut Option<PreparedCorrelation<'a>>,
) -> Result<StreamResult, Error> {
    let config = package
        .stream
        .as_ref()
        .ok_or(Error::Contract(Violation::Mode))?;
    let task_bytes = encode(task)?;
    decode::<serde::de::IgnoredAny>(&task_bytes)?;
    let (profile, watermark) = match (task.format.as_str(), task.batch.format.as_str()) {
        ("detectr.stream-task/1", BATCH_SECONDS) => (PROFILE, task.watermark),
        ("detectr.stream-task/2", BATCH_NANOS) => (
            STRICT_PROFILE,
            UnixNanos::try_from(task.watermark)?.exact_seconds()?.get(),
        ),
        (StreamTask::NANOSECOND_FORMAT, BATCH_NANOS) => (NANO_PROFILE, task.watermark),
        _ => return Err(Error::Contract(Violation::Batch)),
    };
    let (batch, ticks) = if profile == NANO_PROFILE {
        task.batch.validate_native_input()?;
        (Cow::Borrowed(&task.batch), NANOS_PER_SECOND)
    } else {
        (task.batch.native_seconds()?, 1)
    };
    // RSigma clamps event timestamps to this bound, including explicit source times.
    // Reject before evaluating so the retained event and its native reference always agree.
    if profile == NANO_PROFILE && watermark > MAX_TIME {
        return Err(crate::contracts::TimeError::NativeRange {
            nanos: watermark,
            max_nanos: MAX_TIME,
        }
        .into());
    }
    if !valid_text(&task.stream_id)
        || watermark > watermark_limit(profile)
        || watermark > batch.evaluated_at
    {
        return Err(Error::Contract(Violation::Batch));
    }
    let to_offset = task
        .from_offset
        .checked_add(
            u64::try_from(batch.events.len()).map_err(|_| Error::Contract(Violation::Limit))?,
        )
        .ok_or(Error::Contract(Violation::Limit))?;
    if predecessor.is_none()
        || prepared.as_ref().is_none_or(|previous| {
            previous.profile != profile
                || previous.tenant != batch.tenant
                || previous.stream_id != task.stream_id
        })
    {
        let (collection, config) = package::native_clock(&package.collection, config, ticks)?;
        let mut engine = package::engine(&collection, &config)?;
        engine.bind_source_snapshot(rsigma_eval::SourceIdentity {
            namespace: batch.tenant.clone(),
            stream: task.stream_id.clone(),
            generation: package.pin.clone(),
        });
        engine.bind_input_snapshot(rsigma_eval::InputSnapshotPolicy::default());
        engine.bind_event_snapshot(rsigma_eval::EventSnapshotPolicy::new([reference_identity(
            package.trusted_site,
        )]));
        engine.bind_detection_producer_snapshot(rsigma_eval::DetectionProducerIdentity {
            contract: "detectr.native-logsource".into(),
            revision: "1".into(),
            configuration: encode(&(package.pin(), package.trusted_site, &config))?,
        });
        *prepared = Some(PreparedCorrelation {
            tenant: batch.tenant.clone(),
            stream_id: task.stream_id.clone(),
            profile,
            collection,
            config,
            engine,
        });
    }
    let PreparedCorrelation {
        collection,
        config,
        engine,
        ..
    } = prepared.as_mut().ok_or(Error::Contract(Violation::Mode))?;
    let (mut last_event, lower_bound) = if let Some(previous) = predecessor {
        let doc = &previous.document;
        if task.predecessor_sha256.as_deref() != Some(previous.pin())
            || (doc.degraded.is_some() && config.on_capacity != CapacityPolicy::EvictOldest)
            || doc.package_sha256 != package.pin()
            || doc.state_profile != profile
            || doc.tenant != batch.tenant
            || doc.stream_id != task.stream_id
            || doc.next_offset != task.from_offset
            || watermark < doc.watermark
            || (batch.events.is_empty() && watermark == doc.watermark)
        {
            return Err(Error::Contract(Violation::Source));
        }
        let restored = snapshot::restore(
            collection,
            config,
            &doc.state,
            doc.watermark,
            doc.last_event.as_ref(),
        )?;
        engine.try_import_state(restored)?;
        (doc.last_event.clone(), doc.watermark)
    } else {
        if task.from_offset != 0 || task.predecessor_sha256.is_some() {
            return Err(Error::Contract(Violation::Source));
        }
        (None, 0)
    };
    // Validate all ordering before running any detection, including late rows.
    for event in &batch.events {
        if event.at < lower_bound
            || event.at > watermark
            || last_event
                .as_ref()
                .is_some_and(|(at, id)| (event.at, event.id.as_str()) <= (*at, id.as_str()))
        {
            return Err(Error::Contract(Violation::Event));
        }
        last_event = Some((event.at, event.id.clone()));
    }
    let mut matches = Vec::new();
    let mut history = history::History::resume(predecessor, collection)?;
    for (index, event) in batch.events.iter().enumerate() {
        let at = i64::try_from(event.at).map_err(|_| Error::Contract(Violation::Event))?;
        engine.evict_expired(at);
        let payload = Value::Object(event.fields.clone());
        let mut detections = package
            .engine
            .as_ref()
            .ok_or(Error::Contract(Violation::Mode))?
            .evaluate_with_logsource(
                &crate::matching::RuleEvent::new(&payload, package.trusted_site),
                &event.logsource.as_sigma(),
            );
        detections.sort_by(|a, b| a.header.rule_id.cmp(&b.header.rule_id));
        let reference = ReferenceEvent {
            payload: crate::matching::RuleEvent::new(&payload, package.trusted_site),
            trusted_site: package.trusted_site,
            id: &event.id,
        };
        let can_grow = !detections.is_empty() && !collection.correlations.is_empty();
        history.before_event(
            event.at,
            collection,
            config,
            detections
                .iter()
                .filter_map(|d| d.header.rule_id.as_deref()),
        );
        let emitted = engine.process_with_detections(&reference, detections, at);
        // Expiration alone cannot increase any of the three capacity counters.
        if can_grow {
            let losses = snapshot::enforce_capacity(collection, config, engine, event.at)?;
            // The checked to_offset above bounds every event offset.
            history.record(event.at, task.from_offset + index as u64, losses)?;
        }
        for (emission, result) in emitted.into_iter().enumerate() {
            if matches.len() >= batch.limits.max_matches() {
                return Err(Error::Contract(Violation::Limit));
            }
            let rule_id = result
                .header
                .rule_id
                .ok_or(Error::Contract(Violation::Rules))?;
            let correlation = match result.body {
                ResultBody::Detection(_) => None,
                ResultBody::Correlation(body) => {
                    if !body.aggregated_value.is_finite() {
                        return Err(Error::Contract(Violation::Event));
                    }
                    let refs = body
                        .event_refs
                        .ok_or(Error::Contract(Violation::Evidence))?;
                    let matching_events = refs
                        .into_iter()
                        .map(|r| {
                            Ok(StreamEventRef {
                                event_id: r.id.ok_or(Error::Contract(Violation::Evidence))?,
                                at: u64::try_from(r.timestamp)
                                    .map_err(|_| Error::Contract(Violation::Event))?,
                            })
                        })
                        .collect::<Result<Vec<_>, Error>>()?;
                    Some(StreamCorrelation {
                        correlation_type: body.correlation_type,
                        group: body.group_key,
                        aggregate: body.aggregated_value,
                        timespan_seconds: body.timespan_secs / ticks,
                        matching_events,
                    })
                }
            };
            let identity = (
                package.pin(),
                &batch.tenant,
                &task.stream_id,
                event,
                emission,
                &rule_id,
                &correlation,
            );
            let id = stream_match_id(profile == NANO_PROFILE, identity)?;
            matches.push(StreamMatch {
                id,
                rule_id,
                trigger_event_id: event.id.clone(),
                at: event.at,
                emission,
                correlation,
            });
        }
    }
    engine.evict_expired(i64::try_from(watermark).map_err(|_| Error::Contract(Violation::Event))?);
    let state = snapshot::freeze(collection, config, engine.export_state(), watermark)?;
    history.finish(watermark, collection, config);
    let degraded = history.receipt;
    let document = CheckpointDocument {
        format: if history.active.is_some() {
            "detectr.stream-checkpoint/4"
        } else {
            "detectr.stream-checkpoint/1"
        }
        .into(),
        degraded: history.active,
        degraded_rules: history.clocks,
        last_eviction_at: None,
        state_profile: profile.into(),
        package_sha256: package.pin().into(),
        tenant: batch.tenant.clone(),
        stream_id: task.stream_id.clone(),
        next_offset: to_offset,
        watermark,
        last_event,
        state,
    };
    let bytes = encode(&document)?;
    let checkpoint = StreamCheckpoint::from_bytes(&bytes, None)?;
    let receipt = StreamReceipt {
        format: match (profile == NANO_PROFILE, degraded.is_some()) {
            (false, false) => "detectr.stream-receipt/1",
            (true, false) => "detectr.stream-receipt/2",
            (false, true) => "detectr.stream-receipt/5",
            (true, true) => "detectr.stream-receipt/6",
        }
        .into(),
        degraded,
        degraded_rules: history.affected,
        package_sha256: package.pin().into(),
        task_sha256: digest(&task_bytes),
        evaluated_at: batch.evaluated_at,
        tenant: batch.tenant.clone(),
        stream_id: task.stream_id.clone(),
        from_offset: task.from_offset,
        to_offset,
        predecessor_sha256: task.predecessor_sha256.clone(),
        checkpoint_sha256: checkpoint.pin().into(),
        watermark,
        processed: batch.events.len(),
        matches,
        limits: batch.limits,
    };
    let result = StreamResult {
        receipt,
        checkpoint,
    };
    decode::<serde::de::IgnoredAny>(&encode(&result)?)?;
    Ok(result)
}

struct ReferenceEvent<'a> {
    payload: crate::matching::RuleEvent<'a>,
    trusted_site: bool,
    id: &'a str,
}
impl rsigma_eval::Event for ReferenceEvent<'_> {
    fn snapshot_identity(&self) -> Option<rsigma_eval::EventIdentity> {
        Some(reference_identity(self.trusted_site))
    }
    fn matches_snapshot_identity(&self, identity: &rsigma_eval::EventIdentity) -> bool {
        matches!(identity, rsigma_eval::EventIdentity::Custom {contract, revision, configuration}
            if contract == "detectr.reference-event" && revision == "2"
                && configuration.as_slice() == [u8::from(self.trusted_site)])
    }
    fn get_field(&self, path: &str) -> Option<rsigma_eval::EventValue<'_>> {
        self.payload.get_field(path)
    }
    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.payload.any_string_value(pred)
    }
    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.payload.all_string_values()
    }
    // This view is used only by the enforced Refs profile; rule matching uses the
    // unmodified payload and correlation field lookup delegates to it above.
    fn to_json(&self) -> Value {
        json!({"id":self.id})
    }
}
use crate::contracts::is_sha256 as valid_pin;

fn reference_identity(trusted_site: bool) -> rsigma_eval::EventIdentity {
    rsigma_eval::EventIdentity::Custom {
        contract: "detectr.reference-event".into(),
        revision: "2".into(),
        configuration: vec![u8::from(trusted_site)],
    }
}
