//! Signed storage time and nonnegative evidence time have distinct domains.
use serde::{Deserialize, Serialize};
#[derive(Debug, thiserror::Error)]
pub enum TimeError {
    #[error("negative evidence time")]
    Negative,
    #[error("timestamp conversion overflow")]
    Overflow,
    #[error("event is after evaluation instant")]
    Future,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixSeconds(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMicros(i64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixNanos(i64);
impl UnixSeconds {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }
    pub const fn get(self) -> u64 {
        self.0
    }
    pub fn to_micros(self) -> Result<UnixMicros, TimeError> {
        let value = self.0.checked_mul(1_000_000).ok_or(TimeError::Overflow)?;
        Ok(UnixMicros(
            i64::try_from(value).map_err(|_| TimeError::Overflow)?,
        ))
    }
}
impl UnixMicros {
    pub const fn new(value: i64) -> Self {
        Self(value)
    }
    pub const fn get(self) -> i64 {
        self.0
    }
    pub fn floor_seconds(self) -> Result<UnixSeconds, TimeError> {
        Ok(UnixSeconds(
            u64::try_from(self.0).map_err(|_| TimeError::Negative)? / 1_000_000,
        ))
    }
    /// Check the exact instant before rounding to evidence's whole-second domain.
    pub fn seconds_at(self, evaluated_at: UnixSeconds) -> Result<UnixSeconds, TimeError> {
        let value = u64::try_from(self.0).map_err(|_| TimeError::Negative)?;
        if u128::from(value) > u128::from(evaluated_at.get()) * 1_000_000 {
            return Err(TimeError::Future);
        }
        self.floor_seconds()
    }
}
impl UnixNanos {
    pub const fn new(value: i64) -> Self {
        Self(value)
    }
    pub const fn get(self) -> i64 {
        self.0
    }
    pub const fn floor_micros(self) -> UnixMicros {
        UnixMicros(self.0.div_euclid(1000))
    }
}
