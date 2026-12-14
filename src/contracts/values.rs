//! Stack-safe preflight of values owned by Rust callers, before serialization.
use crate::{Error, Violation, limits};
use serde_json::Value;

/// Bounds the value forest without recursive traversal. The maintained codec
/// separately checks exact document bytes, envelope depth and duplicate keys.
pub fn validate_values<'a>(values: impl IntoIterator<Item = &'a Value>) -> Result<(), Error> {
    let mut pending = Vec::new();
    for value in values {
        if pending.len() >= limits::JSON_VALUES {
            return Err(Error::Contract(Violation::Limit));
        }
        pending.push((value, 0usize));
    }
    let mut seen = 0;
    while let Some((value, depth)) = pending.pop() {
        seen += 1;
        if depth > limits::JSON_DEPTH || seen > limits::JSON_VALUES {
            return Err(Error::Contract(Violation::Limit));
        }
        let remaining = limits::JSON_VALUES.saturating_sub(seen + pending.len());
        match value {
            Value::Array(values) => {
                if values.len() > remaining {
                    return Err(Error::Contract(Violation::Limit));
                }
                pending.extend(values.iter().map(|v| (v, depth + 1)));
            }
            Value::Object(values) => {
                if values.len() > remaining
                    || values.keys().any(|k| k.len() > limits::JSON_STRING_BYTES)
                {
                    return Err(Error::Contract(Violation::Limit));
                }
                pending.extend(values.values().map(|v| (v, depth + 1)));
            }
            Value::String(value) if value.len() > limits::JSON_STRING_BYTES => {
                return Err(Error::Contract(Violation::Limit));
            }
            _ => {}
        }
    }
    Ok(())
}
