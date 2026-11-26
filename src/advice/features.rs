use super::{AdviceError, Violation, require};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub(super) const COLUMNS: [&str; 8] = [
    "cmdline_len",
    "cmdline_entropy",
    "n_args",
    "is_lolbin",
    "is_script_host",
    "is_office",
    "is_system_user",
    "integrity_level",
];
const LOLBINS: &[&str] = &[
    "certutil.exe",
    "mshta.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "wmic.exe",
    "bitsadmin.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "cmstp.exe",
    "forfiles.exe",
    "msiexec.exe",
    "odbcconf.exe",
    "schtasks.exe",
    "sc.exe",
    "reg.exe",
    "vssadmin.exe",
    "wevtutil.exe",
];
const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "bash",
    "sh",
    "python",
    "python3",
];
const OFFICE: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fields {
    pub image: String,
    pub command_line: String,
    pub user: String,
    pub integrity: String,
}
/// Closed numerical recipe. Null means unobserved, never a negative flag.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFeatures {
    #[serde(deserialize_with = "Option::deserialize")]
    cmdline_len: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    cmdline_entropy: Option<f64>,
    #[serde(deserialize_with = "Option::deserialize")]
    n_args: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    is_lolbin: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    is_script_host: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    is_office: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    is_system_user: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    integrity_level: Option<u8>,
}
impl ProcessFeatures {
    pub(super) fn validate(&self) -> Result<(), AdviceError> {
        require(
            self.cmdline_len.is_none_or(|n| n <= 262_144)
                && self.n_args.is_none_or(|n| n <= 262_144)
                && self
                    .cmdline_entropy
                    .is_none_or(|n| n.is_finite() && (0.0..=18.0).contains(&n))
                && [
                    self.is_lolbin,
                    self.is_script_host,
                    self.is_office,
                    self.is_system_user,
                ]
                .iter()
                .all(|n| n.is_none_or(|n| n <= 1))
                && self.integrity_level.is_none_or(|n| n <= 4)
                && self.cmdline_len.is_some() == self.cmdline_entropy.is_some()
                && self.cmdline_len.is_some() == self.n_args.is_some()
                && self.is_lolbin.is_some() == self.is_script_host.is_some()
                && self.is_lolbin.is_some() == self.is_office.is_some()
                && self
                    .cmdline_len
                    .zip(self.n_args)
                    .is_none_or(|(n, a)| a <= n)
                && self
                    .cmdline_len
                    .zip(self.cmdline_entropy)
                    .is_none_or(|(n, h)| h <= f64::from(n.max(1)).log2() + 0.00005)
                && [self.is_lolbin, self.is_script_host, self.is_office]
                    .iter()
                    .filter(|flag| **flag == Some(1))
                    .count()
                    <= 1
                && (self.cmdline_len != Some(0) || self.cmdline_entropy == Some(0.0)),
            Violation::Features,
        )
    }
    pub(super) fn has_observations(&self) -> bool {
        self.cmdline_len.is_some()
            || self.is_lolbin.is_some()
            || self.is_system_user.is_some()
            || self.integrity_level.is_some()
    }
    pub(super) fn project(
        mapping: &Fields,
        fields: &Map<String, Value>,
    ) -> Result<Self, AdviceError> {
        let image = text(fields, &mapping.image)?.map(|s| {
            s.rsplit(['\\', '/'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        });
        let cmd = text(fields, &mapping.command_line)?;
        let user = text(fields, &mapping.user)?.map(str::to_ascii_lowercase);
        let integrity = text(fields, &mapping.integrity)?.map(str::to_ascii_lowercase);
        let features = Self {
            cmdline_len: cmd.map(|s| s.chars().count() as u32),
            cmdline_entropy: cmd.map(entropy),
            n_args: cmd.map(|s| s.split_whitespace().count() as u32),
            is_lolbin: image
                .as_ref()
                .map(|s| u8::from(LOLBINS.contains(&s.as_str()))),
            is_script_host: image
                .as_ref()
                .map(|s| u8::from(SCRIPT_HOSTS.contains(&s.as_str()))),
            is_office: image
                .as_ref()
                .map(|s| u8::from(OFFICE.contains(&s.as_str()))),
            is_system_user: user.map(|s| {
                u8::from(matches!(
                    s.as_str(),
                    "system" | "nt authority\\system" | "root"
                ))
            }),
            integrity_level: integrity.as_deref().and_then(|s| match s {
                "untrusted" => Some(0),
                "low" => Some(1),
                "medium" => Some(2),
                "high" => Some(3),
                "system" => Some(4),
                _ => None,
            }),
        };
        features.validate()?;
        Ok(features)
    }
}
fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, AdviceError> {
    match fields.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= 262_144 => Ok(Some(s)),
        _ => Err(AdviceError::Contract(Violation::Features)),
    }
}
fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = BTreeMap::<char, u32>::new();
    for c in s.chars() {
        *counts.entry(c).or_default() += 1;
    }
    let n = s.chars().count() as f64;
    let h: f64 = counts
        .values()
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum();
    (h * 10_000.0).round() / 10_000.0
}
