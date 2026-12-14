use super::authoring::invalid;
use crate::BuildError;
use serde_json::Value;
use std::collections::BTreeMap;
pub(crate) type Files = BTreeMap<String, Vec<u8>>;
pub(super) fn file<'a>(files: &'a Files, name: &str) -> Result<&'a [u8], BuildError> {
    files
        .get(name)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(name, "required retained file missing"))
}
pub(super) fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str, BuildError> {
    v[name]
        .as_str()
        .ok_or_else(|| invalid(name, "expected a string"))
}
