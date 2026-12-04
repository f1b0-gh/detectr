//! Compile physical storage once; publication never selects a detection corpus.
use super::{
    Capture, PartitionPlan, Publication, RawPublication, Result, StorageError, StoredEvent,
    TimePartition, parse_timestamp_ns, pin, text,
};
use crate::contracts::codec::{decode, digest, encode, verify};
use enrichr::valid_text;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Normalized,
    Raw,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    format: String,
    id: String,
    namespace: String,
    table: String,
    kind: Kind,
    partition: InitialPartition,
    iceberg_format_version: Option<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialPartition {
    time: TimePartition,
    tenant_buckets: u32,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Partition {
    spec_id: u32,
    time: TimePartition,
    tenant_buckets: u32,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PartitionIds {
    time: u32,
    tenant: u32,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SchemaRef {
    id: String,
    sha256: String,
    layout_sha256: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Field {
    id: u32,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    logical_type: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    id: String,
    revision: u32,
    namespace: String,
    table: String,
    kind: Kind,
    schema: Option<SchemaRef>,
    time_basis: String,
    timestamp_policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    iceberg_format_version: Option<u8>,
    tenant_field: String,
    partition_time_field: String,
    fields: Vec<Field>,
    partition: Partition,
    partition_field_ids: PartitionIds,
    sort_order: Vec<String>,
}
/// Admitted input variants; they share one publication interface and output.
pub enum AdmittedBatch {
    Normalized(Publication),
    Raw(RawPublication),
}
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Origin {
    Normalized {
        capture: Capture,
        receipt_sha256: String,
        records: u64,
        rejected: u64,
        unsupported: u64,
    },
    Raw {
        capture: Capture,
        input_sha256: String,
    },
}
/// Typed physical rows, one table contract and retained input provenance. No commit claim.
#[derive(Debug, Serialize)]
pub struct PublicationPlan {
    format: &'static str,
    table_contract_sha256: String,
    source: Origin,
    rows: Vec<Map<String, Value>>,
}
/// A retained deployment-owned contract. Catalog conformance remains a writer duty.
pub struct TableContract {
    document: Document,
    pin: String,
}

fn common(kind: Kind) -> &'static [(&'static str, &'static str)] {
    match kind {
        Kind::Normalized => &[
            ("event_id", "string"),
            ("tenant", "string"),
            ("ts", "timestamptz"),
            ("timestamp_ns", "long"),
            ("normalized_record_id", "string"),
            ("profile", "string"),
            ("mapping", "string"),
            ("schema_sha256", "string"),
            ("implementation_sha256", "string"),
            ("publication_id", "string"),
            ("ordinal", "long"),
        ],
        Kind::Raw => &[
            ("source_occurrence_id", "string"),
            ("tenant", "string"),
            ("received_at", "timestamptz"),
            ("received_at_ns", "long"),
            ("body", "string"),
            ("encoding", "string"),
            ("reason", "string"),
            ("ordinal", "long"),
        ],
    }
}
fn timestamp_type(kind: &str, nanos: bool) -> &str {
    if kind == "timestamptz" && nanos {
        "timestamptz_ns"
    } else {
        kind
    }
}
fn physical(logical: &str) -> Result<&'static str> {
    match logical {
        "keyword" | "wildcard" | "ip" | "date" => Ok("string"),
        "long" => Ok("long"),
        _ => Err(StorageError::Contract),
    }
}
fn logical_name(s: &str) -> bool {
    valid_text(s) && s.split('.').all(|p| !p.is_empty())
}
impl TableContract {
    /// Bootstrap revision 1/spec 0 from an accepted layout, assigning IDs once.
    /// Retain this output. Do not recompile it to evolve an existing table.
    pub fn compile(profile: &[u8], layout: Option<(&[u8], &str)>) -> Result<Value> {
        let p: Profile = decode(profile)?;
        let nanos = p.iceberg_format_version == Some(3);
        if p.format != "pipeline.storage-profile/1"
            || !matches!(p.iceberg_format_version, None | Some(2 | 3))
        {
            return Err(StorageError::Contract);
        }
        let mut fields = common(p.kind)
            .iter()
            .enumerate()
            .map(|(i, (name, kind))| Field {
                id: (i + 1) as u32,
                name: (*name).into(),
                kind: timestamp_type(kind, nanos).into(),
                required: true,
                logical_type: None,
            })
            .collect::<Vec<_>>();
        let schema = match (p.kind, layout) {
            (Kind::Normalized, Some((bytes, accepted))) => {
                if !pin(accepted) {
                    return Err(StorageError::Contract);
                }
                verify(bytes, accepted)?;
                let layout: Value = decode(bytes)?;
                if layout["format"] != "normalizr-artifact-layout/1"
                    || layout["encoding"] != "jsonl"
                {
                    return Err(StorageError::Contract);
                }
                let logical: BTreeMap<String, String> =
                    serde_json::from_value(layout["fields"].clone())?;
                if logical.is_empty() || logical.len() + fields.len() > 64 {
                    return Err(StorageError::Limit);
                }
                for (name, kind) in logical {
                    fields.push(Field {
                        id: fields.len() as u32 + 1,
                        name,
                        kind: physical(&kind)?.into(),
                        required: false,
                        logical_type: Some(kind),
                    });
                }
                Some(SchemaRef {
                    id: text(&layout, "schema_id")?.into(),
                    sha256: text(&layout, "schema_sha256")?.into(),
                    layout_sha256: accepted.into(),
                })
            }
            (Kind::Raw, None) => None,
            _ => return Err(StorageError::Contract),
        };
        let (basis, time, identity) = match p.kind {
            Kind::Normalized => ("event_time", "ts", "event_id"),
            Kind::Raw => ("reception_time", "received_at", "source_occurrence_id"),
        };
        let d = Document {
            format: if nanos {
                "pipeline.table-contract/3"
            } else {
                "pipeline.table-contract/2"
            }
            .into(),
            id: p.id,
            revision: 1,
            namespace: p.namespace,
            table: p.table,
            kind: p.kind,
            schema,
            time_basis: basis.into(),
            timestamp_policy: if nanos {
                "preserve_nanoseconds"
            } else {
                "floor_microseconds_preserve_original_ns"
            }
            .into(),
            iceberg_format_version: nanos.then_some(3),
            tenant_field: "tenant".into(),
            partition_time_field: time.into(),
            fields,
            partition: Partition {
                spec_id: 0,
                time: p.partition.time,
                tenant_buckets: p.partition.tenant_buckets,
            },
            partition_field_ids: PartitionIds {
                time: 1000,
                tenant: 1001,
            },
            sort_order: vec!["tenant".into(), time.into(), identity.into()],
        };
        let bytes = encode(&d)?;
        Self::admit(&bytes)?;
        Ok(serde_json::to_value(d)?)
    }
    pub fn admit(bytes: &[u8]) -> Result<Self> {
        let d: Document = decode(bytes)?;
        let nanos = match (
            d.format.as_str(),
            d.iceberg_format_version,
            d.timestamp_policy.as_str(),
        ) {
            ("pipeline.table-contract/2", None, "floor_microseconds_preserve_original_ns") => false,
            ("pipeline.table-contract/3", Some(3), "preserve_nanoseconds") => true,
            _ => return Err(StorageError::Contract),
        };
        if d.revision == 0
            || ![&d.id, &d.namespace, &d.table]
                .iter()
                .all(|s| valid_text(s))
            || d.tenant_field != "tenant"
        {
            return Err(StorageError::Contract);
        }
        PartitionPlan::new(
            d.partition.spec_id,
            d.partition.time,
            d.partition.tenant_buckets,
        )?;
        if d.partition_field_ids.time < 1000
            || d.partition_field_ids.tenant < 1000
            || d.partition_field_ids.time == d.partition_field_ids.tenant
            || d.partition_field_ids.time > i32::MAX as u32
            || d.partition_field_ids.tenant > i32::MAX as u32
        {
            return Err(StorageError::Contract);
        }
        match (&d.kind, &d.schema) {
            (Kind::Normalized, Some(s))
                if valid_text(&s.id)
                    && pin(&s.sha256)
                    && pin(&s.layout_sha256)
                    && d.time_basis == "event_time"
                    && d.partition_time_field == "ts" => {}
            (Kind::Raw, None)
                if d.time_basis == "reception_time" && d.partition_time_field == "received_at" => {}
            _ => return Err(StorageError::Contract),
        }
        if d.fields.is_empty() || d.fields.len() > 64 || d.sort_order.len() > 8 {
            return Err(StorageError::Limit);
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for f in &d.fields {
            if f.id == 0
                || f.id > i32::MAX as u32
                || !ids.insert(f.id)
                || !names.insert(f.name.as_str())
                || !logical_name(&f.name)
            {
                return Err(StorageError::Contract);
            }
            if let Some((_, ty)) = common(d.kind).iter().find(|(name, _)| *name == f.name) {
                if f.kind != timestamp_type(ty, nanos) || !f.required || f.logical_type.is_some() {
                    return Err(StorageError::Contract);
                }
            } else {
                if d.kind != Kind::Normalized
                    || f.required
                    || physical(f.logical_type.as_deref().ok_or(StorageError::Contract)?)? != f.kind
                {
                    return Err(StorageError::Contract);
                }
            }
        }
        if names.iter().any(|name| {
            name.match_indices('.')
                .any(|(i, _)| names.contains(&name[..i]))
        }) {
            return Err(StorageError::Contract);
        }
        if common(d.kind).iter().any(|(name, _)| !names.contains(name))
            || (d.kind == Kind::Normalized
                && !d
                    .fields
                    .iter()
                    .any(|f| f.name == "@timestamp" && f.logical_type.as_deref() == Some("date")))
        {
            return Err(StorageError::Contract);
        }
        let mut sort = BTreeSet::new();
        if d.sort_order
            .iter()
            .any(|name| !names.contains(name.as_str()) || !sort.insert(name))
        {
            return Err(StorageError::Contract);
        }
        Ok(Self {
            document: d,
            pin: digest(bytes),
        })
    }
    /// Project every admitted row, refusing schema/type drift rather than filtering.
    pub fn plan(&self, batch: AdmittedBatch) -> Result<PublicationPlan> {
        let (source, rows) = match batch {
            AdmittedBatch::Normalized(p) if self.document.kind == Kind::Normalized => {
                let schema = self
                    .document
                    .schema
                    .as_ref()
                    .ok_or(StorageError::Contract)?;
                let logical = self
                    .document
                    .fields
                    .iter()
                    .filter_map(|f| {
                        f.logical_type
                            .as_ref()
                            .map(|ty| (f.name.clone(), ty.clone()))
                    })
                    .collect::<BTreeMap<_, _>>();
                if p.schema_id != schema.id
                    || p.schema_sha256 != schema.sha256
                    || p.layout_sha256 != schema.layout_sha256
                    || p.layout_fields != logical
                {
                    return Err(StorageError::Contract);
                }
                let rows = p
                    .rows
                    .into_iter()
                    .map(|r| self.normalized(r))
                    .collect::<Result<Vec<_>>>()?;
                (
                    Origin::Normalized {
                        capture: p.capture,
                        receipt_sha256: p.receipt_sha256,
                        records: p.records,
                        rejected: p.rejected,
                        unsupported: p.unsupported,
                    },
                    rows,
                )
            }
            AdmittedBatch::Raw(p) if self.document.kind == Kind::Raw => {
                let mut rows = Vec::with_capacity(p.rows.len());
                for r in p.rows {
                    let received_at = self.physical_time(r.row.received_at_ns);
                    let Value::Object(mut row) = serde_json::to_value(r.row)? else {
                        return Err(StorageError::Contract);
                    };
                    row.insert(
                        "source_occurrence_id".into(),
                        Value::String(r.source_occurrence_id),
                    );
                    row.insert("tenant".into(), Value::String(p.capture.tenant.clone()));
                    row.insert("received_at".into(), Value::from(received_at));
                    self.validate_row(&row)?;
                    rows.push(row);
                }
                (
                    Origin::Raw {
                        capture: p.capture,
                        input_sha256: p.input_sha256,
                    },
                    rows,
                )
            }
            _ => return Err(StorageError::Contract),
        };
        let plan = PublicationPlan {
            format: if self.document.iceberg_format_version == Some(3) {
                "pipeline.publication-plan/3"
            } else {
                "pipeline.publication-plan/2"
            },
            table_contract_sha256: self.pin.clone(),
            source,
            rows,
        };
        encode(&plan)?;
        Ok(plan)
    }
    fn physical_time(&self, nanos: i64) -> i64 {
        if self.document.iceberg_format_version == Some(3) {
            nanos
        } else {
            crate::contracts::UnixNanos::new(nanos).floor_micros().get()
        }
    }
    fn normalized(&self, r: StoredEvent) -> Result<Map<String, Value>> {
        let mut row = Map::new();
        for (name, value) in [
            ("event_id", r.source_occurrence_id),
            ("tenant", r.tenant),
            ("normalized_record_id", r.normalized_record_id),
            ("profile", r.profile),
            ("mapping", r.mapping),
            ("schema_sha256", r.schema_sha256),
            ("implementation_sha256", r.implementation_sha256),
            ("publication_id", r.publication_id),
        ] {
            row.insert(name.into(), Value::String(value));
        }
        row.insert("ordinal".into(), Value::from(r.ordinal));
        row.insert("timestamp_ns".into(), Value::from(r.timestamp_ns));
        row.insert("ts".into(), Value::from(self.physical_time(r.timestamp_ns)));
        self.flatten("", r.payload, &mut row)?;
        for f in &self.document.fields {
            if !f.required {
                row.entry(f.name.clone()).or_insert(Value::Null);
            }
        }
        self.validate_row(&row)?;
        Ok(row)
    }
    fn flatten(
        &self,
        prefix: &str,
        payload: Map<String, Value>,
        row: &mut Map<String, Value>,
    ) -> Result<()> {
        for (key, value) in payload {
            if key.is_empty() || key.contains('.') {
                return Err(StorageError::Contract);
            }
            let name = if prefix.is_empty() {
                key
            } else {
                format!("{prefix}.{key}")
            };
            match value {
                Value::Object(children) if !children.is_empty() => {
                    self.flatten(&name, children, row)?
                }
                value => {
                    let f = self
                        .document
                        .fields
                        .iter()
                        .find(|f| f.name == name && f.logical_type.is_some())
                        .ok_or(StorageError::Contract)?;
                    if value.is_null() {
                        return Err(StorageError::Contract);
                    }
                    match f.logical_type.as_deref() {
                        Some("date") => {
                            parse_timestamp_ns(value.as_str().ok_or(StorageError::Contract)?)?;
                        }
                        Some("ip") => {
                            value
                                .as_str()
                                .ok_or(StorageError::Contract)?
                                .parse::<std::net::IpAddr>()?;
                        }
                        _ => {}
                    }
                    if row.insert(name, value).is_some() {
                        return Err(StorageError::Contract);
                    }
                }
            }
        }
        Ok(())
    }
    fn validate_row(&self, row: &Map<String, Value>) -> Result<()> {
        if row.len() != self.document.fields.len() {
            return Err(StorageError::Contract);
        }
        for f in &self.document.fields {
            let v = row.get(&f.name).ok_or(StorageError::Contract)?;
            if (!f.required && v.is_null())
                || match f.kind.as_str() {
                    "string" => v.is_string(),
                    "long" | "timestamptz" | "timestamptz_ns" => v.as_i64().is_some(),
                    _ => false,
                }
            {
                continue;
            }
            return Err(StorageError::Contract);
        }
        Ok(())
    }
}
