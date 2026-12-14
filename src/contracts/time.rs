//! Signed storage time and nonnegative evidence time have distinct domains.
use serde::{Deserialize, Serialize};

const NANOS_PER_SECOND: i64 = 1_000_000_000;

#[derive(Debug, thiserror::Error)]
pub enum TimeError {
    #[error("Unix timestamp {nanos} ns exceeds the native RSigma limit of {max_nanos} ns")]
    NativeRange { nanos: u64, max_nanos: u64 },
    #[error("negative evidence time")]
    Negative,
    #[error("timestamp conversion overflow")]
    Overflow,
    #[error("event is after evaluation instant")]
    Future,
    #[error("whole-second conversion would lose timestamp precision")]
    PrecisionLoss,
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
    pub(crate) const MAX_WHOLE_SECOND: UnixSeconds =
        UnixSeconds((i64::MAX / NANOS_PER_SECOND) as u64);

    pub const fn new(value: i64) -> Self {
        Self(value)
    }
    pub const fn get(self) -> i64 {
        self.0
    }
    pub const fn floor_micros(self) -> UnixMicros {
        UnixMicros(self.0.div_euclid(1000))
    }
    pub(crate) const fn is_whole_second(self) -> bool {
        self.0 % NANOS_PER_SECOND == 0
    }
    /// Check the original instant against a whole-second cutoff before flooring.
    pub(crate) fn floor_seconds_at(
        self,
        evaluated_at: UnixSeconds,
    ) -> Result<UnixSeconds, TimeError> {
        let value = u64::try_from(self.0).map_err(|_| TimeError::Negative)?;
        if u128::from(value) > u128::from(evaluated_at.get()) * NANOS_PER_SECOND as u128 {
            return Err(TimeError::Future);
        }
        Ok(UnixSeconds(value / NANOS_PER_SECOND as u64))
    }
    /// Convert for a seconds-based consumer that requires the same instant.
    pub fn exact_seconds(self) -> Result<UnixSeconds, TimeError> {
        let seconds = self.floor_seconds()?;
        if !self.is_whole_second() {
            return Err(TimeError::PrecisionLoss);
        }
        Ok(seconds)
    }
    fn floor_seconds(self) -> Result<UnixSeconds, TimeError> {
        u64::try_from(self.0.div_euclid(NANOS_PER_SECOND))
            .map(UnixSeconds)
            .map_err(|_| TimeError::Negative)
    }
}
impl TryFrom<u64> for UnixNanos {
    type Error = TimeError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        i64::try_from(value)
            .map(Self)
            .map_err(|_| TimeError::Overflow)
    }
}
