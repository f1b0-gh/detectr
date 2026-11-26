# Retained Normalizr publication

These are verbatim artifacts from Normalizr's nine-profile golden qualification
on 2026-11-25, schema `normalizr.windows-zeek/3`. Source run:
`normalizr/.local/evidence/schema-v3-20261125/artifact-cli/d1fb453a0e9482733bc2bb2a46554e0acaecb41bc4291032e176aa1bbae94a8f`.
The original run normalized and verified JSONL and Parquet artifacts using the
real producer. Only its JSONL publication is retained here.

`input.ndjson` is the original `normalizr/fixtures/golden/profiles.ndjson` input;
its digest matches the receipt. `pins.json` freezes the copied input, receipt,
layout, outcomes and accepted events. `projection.json` is Detectr's explicit
field mapping for this controlled fixture, using its actual schema digest and
an explicit floor-to-seconds policy. It is not a universal deployment mapping.

The records are synthetic field/profile goldens, not independently observed
security incidents. Receipt source paths identify the original run; tests do not
open those absolute paths or require private evidence directories. Tests verify
pins and ordered payload/outcome correspondence, then exercise real Detectr APIs.
They do not re-execute Normalizr, recompile its full schema, authenticate a source
producer or establish live provider/coordinator behavior. The enrichment facts in
the handoff test are separately labelled synthetic evidence.
