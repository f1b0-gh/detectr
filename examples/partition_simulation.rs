//! Weighted partition occupancy, not an I/O or throughput benchmark.
use detectr::storage::{PartitionPlan, StorageError, TimePartition};
use enrichr::{decode, read, write_stdout};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    logical_bytes_per_day: u64,
    tenants: u32,
    tenant_buckets: u32,
    time: TimePartition,
    whale_percent: u32,
    #[serde(default = "budget")]
    data_budget_bytes: u64,
}
fn budget() -> u64 {
    1_000_000_000
}
#[derive(Serialize)]
struct Output {
    format: &'static str,
    logical_bytes_per_day: u64,
    data_budget_bytes: u64,
    generated_payload_bytes: u64,
    occupied_partitions: usize,
    possible_partitions: u32,
    smallest_partition_bytes: u64,
    largest_partition_bytes: u64,
    ideal_files_at_512_mib: u64,
    basis: &'static str,
}
fn main() -> Result<(), StorageError> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err(StorageError::Contract);
    };
    let input: Input = decode(&read(Path::new(path))?)?;
    if !(2..=100_000).contains(&input.tenants)
        || input.whale_percent > 100
        || input.logical_bytes_per_day == 0
    {
        return Err(StorageError::Contract);
    }
    let periods = match input.time {
        TimePartition::Hour => 24u32,
        TimePartition::Day => 1,
    };
    // Conservative bound for this finite model's counters/report, no event payloads.
    if u64::from(periods) * u64::from(input.tenant_buckets) * 256 + 65_536 > input.data_budget_bytes
    {
        return Err(StorageError::Limit);
    }
    let plan = PartitionPlan::new(0, input.time, input.tenant_buckets)?;
    let whale = input.logical_bytes_per_day / 100 * u64::from(input.whale_percent)
        + input.logical_bytes_per_day % 100 * u64::from(input.whale_percent) / 100;
    let ordinary = input.logical_bytes_per_day - whale;
    let ordinary_tenants = u64::from(input.tenants - 1);
    let mut occupancy = BTreeMap::new();
    for tenant in 0..input.tenants {
        let bytes = if tenant == 0 {
            whale
        } else {
            ordinary / ordinary_tenants
                + u64::from(u64::from(tenant - 1) < ordinary % ordinary_tenants)
        };
        for period in 0..periods {
            let amount = bytes / u64::from(periods)
                + u64::from(u64::from(period) < bytes % u64::from(periods));
            if amount == 0 {
                continue;
            }
            let key = plan.key(
                &format!("tenant-{tenant}"),
                i64::from(period) * 3_600_000_000_000,
            )?;
            let current = occupancy.entry(key).or_insert(0u64);
            *current = current.checked_add(amount).ok_or(StorageError::Limit)?;
        }
    }
    let total: u64 = occupancy.values().sum();
    if total != input.logical_bytes_per_day {
        return Err(StorageError::Contract);
    }
    let file_bytes = 512 * 1024 * 1024;
    write_stdout(&Output {
        format: "detectr.partition-simulation/1",
        logical_bytes_per_day: total,
        data_budget_bytes: input.data_budget_bytes,
        generated_payload_bytes: 0,
        occupied_partitions: occupancy.len(),
        possible_partitions: periods * input.tenant_buckets,
        smallest_partition_bytes: occupancy.values().copied().min().unwrap_or(0),
        largest_partition_bytes: occupancy.values().copied().max().unwrap_or(0),
        ideal_files_at_512_mib: occupancy.values().map(|n| n.div_ceil(file_bytes)).sum(),
        basis: "weighted arithmetic; uniform event time, fixed tenant membership; no throughput, compression or completeness claim",
    })?;
    Ok(())
}
