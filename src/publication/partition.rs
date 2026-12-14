//! Pure Iceberg-compatible partition transforms.
use super::{Result, StorageError};
use enrichr::valid_text;
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimePartition {
    Hour,
    Day,
}
#[derive(Debug, Serialize)]
pub struct PartitionPlan {
    spec_id: u32,
    time: TimePartition,
    tenant_buckets: u32,
}
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PartitionKey {
    pub spec_id: u32,
    pub event_time: i64,
    pub tenant_bucket: u32,
}
impl PartitionPlan {
    pub fn new(spec_id: u32, time: TimePartition, tenant_buckets: u32) -> Result<Self> {
        if !(1..=4096).contains(&tenant_buckets) || spec_id > i32::MAX as u32 {
            return Err(StorageError::Contract);
        }
        Ok(Self {
            spec_id,
            time,
            tenant_buckets,
        })
    }
    /// Iceberg time transform (UTC floor from epoch) and bucket[N](UTF-8 tenant).
    /// A key is routing metadata, never tenant authorization or proof of commit.
    pub fn key(&self, tenant: &str, timestamp_ns: i64) -> Result<PartitionKey> {
        if !valid_text(tenant) {
            return Err(StorageError::Contract);
        }
        let nanos = match self.time {
            TimePartition::Hour => 3_600_000_000_000,
            TimePartition::Day => 86_400_000_000_000,
        };
        Ok(PartitionKey {
            spec_id: self.spec_id,
            event_time: timestamp_ns.div_euclid(nanos),
            tenant_bucket: (murmur3(tenant.as_bytes()) & 0x7fff_ffff) % self.tenant_buckets,
        })
    }
}
// Iceberg requires Murmur3 x86_32, seed zero; wrapping is the hash's arithmetic.
fn murmur3(bytes: &[u8]) -> u32 {
    fn mix(k: u32) -> u32 {
        k.wrapping_mul(0xcc9e2d51)
            .rotate_left(15)
            .wrapping_mul(0x1b873593)
    }
    let mut h = 0u32;
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for c in chunks {
        h ^= mix(u32::from_le_bytes(*c));
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe6546b64);
    }
    let mut tail = 0;
    for (i, b) in remainder.iter().enumerate() {
        tail |= u32::from(*b) << (i * 8);
    }
    h ^= mix(tail);
    h ^= bytes.len() as u32; // caller bounds UTF-8 text before hashing
    h ^= h >> 16;
    h = h.wrapping_mul(0x85ebca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2ae35);
    h ^ (h >> 16)
}
