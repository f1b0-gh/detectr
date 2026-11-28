//! Explicit source adapters, independent of detection rules and storage layout.
use crate::{Error, Violation, contracts::UnixNanos};
use enrichr::valid_text;
use serde_json::{Map, Value};
use time::{OffsetDateTime, format_description::well_known::Rfc3339, macros::format_description};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NormalizedSchema {
    WindowsZeekV3,
    WindowsZeekV4,
}

impl NormalizedSchema {
    /// A schema pin alone does not qualify a new producer shape. Add and test
    /// its adapter here before accepting that schema in projection contracts.
    pub fn admit(id: &str) -> Result<Self, Error> {
        match id {
            "normalizr.windows-zeek/3" => Ok(Self::WindowsZeekV3),
            "normalizr.windows-zeek/4" => Ok(Self::WindowsZeekV4),
            _ => Err(Error::Contract(Violation::Version)),
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::WindowsZeekV3 => "normalizr.windows-zeek/3",
            Self::WindowsZeekV4 => "normalizr.windows-zeek/4",
        }
    }
    pub(super) fn valid_payload(self, payload: &Map<String, Value>) -> bool {
        match self {
            Self::WindowsZeekV3 => valid_object(payload),
            Self::WindowsZeekV4 => valid_object(payload) && site(payload).is_none_or(valid_site),
        }
    }

    pub(super) fn timestamp(self, payload: &Map<String, Value>) -> Result<UnixNanos, Error> {
        match self {
            Self::WindowsZeekV3 | Self::WindowsZeekV4 => timestamp(payload),
        }
    }
}

pub(super) fn valid_key(key: &str) -> bool {
    valid_text(key) && !key.contains('.')
}
fn valid_object(object: &Map<String, Value>) -> bool {
    !object.is_empty()
        && object.iter().all(|(key, value)| {
            valid_key(key)
                && match value {
                    Value::Object(nested) => valid_object(nested),
                    Value::String(_) => true,
                    Value::Number(number) => number.as_i64().is_some(),
                    _ => false,
                }
        })
}

fn timestamp(payload: &Map<String, Value>) -> Result<UnixNanos, Error> {
    let text = payload
        .get("@timestamp")
        .and_then(Value::as_str)
        .ok_or(Error::Contract(Violation::Event))?;
    let time = OffsetDateTime::parse(text, &Rfc3339)?;
    let nanos = i64::try_from(time.unix_timestamp_nanos())
        .ok()
        .filter(|n| *n >= 0)
        .ok_or(Error::Contract(Violation::Event))?;
    // Preserve the source contract: exactly nine fractional digits, Z at UTC,
    // otherwise the explicit original offset. Canonical comparison also rejects
    // leap-second normalization, overprecision and noncanonical RFC3339 aliases.
    let canonical = if time.offset().is_utc() {
        time.format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
        ))?
    } else {
        time.format(format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9][offset_hour sign:mandatory]:[offset_minute]"))?
    };
    if canonical != text {
        return Err(Error::Contract(Violation::Event));
    }
    Ok(UnixNanos::new(nanos))
}

/// Normalizr v4 emits a nested extension. Absence is compatible with an
/// unattributed input; malformed/present values cannot become trusted sites.
pub(super) fn site(payload: &Map<String, Value>) -> Option<&Value> {
    payload
        .get("ecspect")?
        .get("target")?
        .get("ingestion_site")?
        .get("id")
}
fn valid_site(value: &Value) -> bool {
    value.as_str().is_some_and(|site| {
        !site.is_empty()
            && site.len() <= 64
            && site.bytes().enumerate().all(|(i, c)| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || (i > 0 && matches!(c, b'_' | b'-'))
            })
    })
}
