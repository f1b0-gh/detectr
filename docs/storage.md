---
type: reference
title: Publication handoff
description: Prepare normalized and raw rows for a deployment-owned table contract.
status: stable
---

# Publication handoff

`publication-plan` prepares normalized or raw batches for a deployment-owned
table. It is a finite local adapter hosted in this crate, separate from the
`detectr` command. Pipelinr owns artifact custody, scheduling, catalog writes,
commit reconciliation and retries. Preparing a plan does not publish anything.
The executable requires the `publication` feature, enabled by default. Build it
independently with:

```sh
cargo build --locked --no-default-features --features publication --bin publication-plan
```

It does not require the SQL or authoring features.

The interface has two inputs:

```sh
publication-plan batch.json destination.json
```

The publication plan contains the exact destination-contract
digest, input provenance and **one list of typed physical rows**. It contains no
rule selection, selected ordinals or per-row partition list. Every accepted
normalized row is included, whatever its semantic profile or normalizer version.
A schema incompatibility refuses the whole plan; it never silently filters rows.
Rust hosts use `detectr::publication`: call `Publication::admit` or
`RawPublication::admit`, admit the destination with `TableContract::admit`, then
call `TableContract::plan(AdmittedBatch)`. The `detectr::storage` module remains a
compatibility alias for these publication contracts. The local batch-reference
file is only a CLI adapter; it is not required between in-process host steps.

## Define the table once

Normalizr/ECSpect define the logical fields and types. The deployment chooses the
destination, partition transforms and schema evolution. Detectr chooses the
corpus to evaluate at read time; it does not define the storage table.

Bootstrap a destination from a small [normalized profile](../examples/storage/events-profile.json)
and an independently accepted Normalizr layout:

```sh
publication-plan compile events-profile.json layout.json ACCEPTED_LAYOUT_SHA256 > destination.json
```

For [raw](../examples/storage/raw-profile.json), no logical layout is required:

```sh
publication-plan compile raw-profile.json > raw-destination.json
```

Compilation creates revision 1, partition spec 0. The optional profile property
`"iceberg_format_version": 3` selects `pipeline.table-contract/3` and
`pipeline.publication-plan/3`. Omitting the property or setting it to 2
preserves the original contract and plan formats `/2`.
It derives all logical scalar fields and fixed provenance columns, assigns field
IDs once and declares tenant/time/identity sort order. Retain this exact contract.
**Do not recompile it to evolve an existing table**: evolve the retained field IDs,
partition spec and revision explicitly, checking the actual catalog first.
Publication consumes the compiled contract and never adds columns from new JSON.

Normalized publication verifies the exact layout digest, schema ID/digest and
complete logical field/type set against the retained contract. A new layout
requires explicit admission/evolution. Mapping and implementation versions are
row provenance, not write filters. Payload fields are nullable for absence;
explicit null, arrays, unknown fields and incompatible values are refused. The
current scalar profile maps `keyword`, `wildcard`, `ip` and `date` to strings,
and `long` to signed 64-bit integers. IP addresses and RFC3339 dates are validated;
leap seconds and fractional precision beyond nanoseconds are refused.

The writer must compare real catalog fields/IDs, schema, partition spec, contract
revision and destination identity before writing. The plan's digest references the
retained contract; it does not prove that a remote table has that schema.

## Reference an admitted batch

A normalized batch file references the existing artifacts; it does not wrap or
copy the event payload again:

```json
{
  "format": "pipeline.publication-input/1",
  "source": {
    "kind": "normalized",
    "capture": {
      "tenant": "acme",
      "producer": "wec-1",
      "capture_id": "capture-42",
      "input_sha256": "<accepted input digest>"
    },
    "receipt": {"path": "receipt.json", "sha256": "<accepted receipt digest>"},
    "layout": "layout.json",
    "events": "events.ndjson",
    "outcomes": "outcomes.ndjson"
  }
}
```

Paths resolve relative to the batch file; absolute local paths are also allowed.
This is a trusted host interface, not a sandbox or remote artifact resolver.
Accepted digests and capture provenance must come from the host's custody records,
not be computed from arbitrary incoming files and treated as authentication.
The adapter verifies the receipt, referenced artifact digests, counts, original
ordinals and accepted-payload association. Rejected/unsupported ordinals do not
consume event positions. At most 256 input records and 2 MiB per artifact/output
are admitted. Parquet input and upstream ordinal remapping need separate adapters.

An occurrence ID binds tenant, producer, capture ID, input digest and original
ordinal. A representation ID additionally binds mapping, implementation, schema,
profile and payload. Repeated captures of identical bytes need distinct capture
IDs; retries of the same capture retain the original identity. No identity depends
on file offsets or partitions. Cross-publication deduplication is a read/sink duty.

## Raw fallback and time

Raw uses the same command with this batch reference:

```json
{
  "format": "pipeline.publication-input/1",
  "source": {
    "kind": "raw",
    "input": {"path": "raw-input.json", "sha256": "<accepted raw input digest>"}
  }
}
```

`pipeline.raw-input/1` retains `capture` and ordered `rows` containing `ordinal`,
`received_at_ns`, `encoding` (`json` or `text`), original UTF-8 `body` and `reason`
(`unsupported`, `normalization_failed`, `not_requested`). JSON is validated without
reserializing the body; spacing and large numbers remain intact. Text may contain
malformed JSON. Raw needs no normalization or invented event time. Binary bodies
remain outside this bounded UTF-8 profile.

Normalized tables partition on event time; raw tables partition on reception
time. The v2 timestamp policy is explicitly `floor_microseconds_preserve_original_ns`:
physical `timestamptz` values are signed epoch microseconds, floored even before
1970, and the original nanoseconds remain in a separate signed integer column.
The normalized original timestamp string is also preserved. This permits storage
of the complete Normalizr batch without silently losing source precision.
The v3 contract declares `preserve_nanoseconds`. Both normalized `ts` and raw
`received_at` are Iceberg `timestamptz_ns` fields represented by signed Unix
nanoseconds in the plan. Their integer provenance columns contain the same
values. The physical writer must preserve these units through Parquet and verify
the actual Iceberg format version. Historical tables keep their original units.

## Detection and partitioning

`prepare_sql_selected` uses a separate `CorpusSelection` at read time, before
identity deduplication and correlation. Retain profile, mapping, schema and
implementation pins and the source snapshot for replay. See [SQL selection](sql.md#selecting-a-corpus-inside-a-shared-table).
Unknown/incompatible semantic profiles are errors, not successful zero matches.

The writer applies Iceberg UTC hour/day and tenant bucket transforms. The Rust
`PartitionPlan` remains a model for simulation and vector tests, not a second
publication protocol. Supported bucket counts are 1–4096; buckets do not provide
tenant authorization. Physical sorting is not established merely by declaring a
sort order.

The maintained validation commands and their prerequisites are described in
[maintenance](maintenance.md). The `partition_simulation` example models
compressed Parquet occupancy; it does not measure production throughput, pruning,
compaction or metadata latency.

Publication accepts `pipeline.table-contract/2` and `pipeline.table-contract/3` destinations. Unsupported table
contract versions are refused; callers must explicitly migrate their retained
contracts before using this adapter.

Production publication and recovery remain a Pipelinr host integration: retain
exact file inventories and reconcile uncertain commits before any reappend.
The adapter prepares physical rows; the host supplies catalog and writer effects.
