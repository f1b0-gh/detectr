---
type: reference
title: Normalizr publication fixture
description: Retained schema-v3 artifacts for Detectr handoff regression tests.
status: stable
---

# Normalizr publication fixture

These artifacts retain a JSONL publication of Normalizr's nine synthetic profile
goldens using schema `normalizr.windows-zeek/3`.

`input.ndjson` is the producer's golden input; its digest matches `receipt.json`.
`pins.json` freezes the input, receipt, layout, outcomes and accepted events.
`projection.json` supplies this fixture's explicit field mapping, exact schema
digest and floor-to-seconds timestamp policy. It is not a deployment-wide mapping.

`tests/normalizr_handoff.rs` verifies pins and ordered payload/outcome association,
then exercises Detectr's public APIs. Absolute paths retained in producer metadata
are provenance strings; tests do not open them. The tests do not re-run Normalizr,
read Parquet, recompile the full producer schema or authenticate a live source.
Enrichment facts used by the handoff tests are synthetic evidence.
