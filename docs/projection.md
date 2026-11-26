# From Normalizr output to Detectr events

`detectr project PLAN INPUT ACCEPTED_SHA256 EVALUATED_AT` converts a bounded,
verified slice of Normalizr output into a Detectr batch and a projection receipt.
The batch can feed ordinary Sigma matching, direct IOC alerts or ordered streaming
steps. Pipelinr chooses those tasks and handles errors and retries.

Normalizr's `normalizr.windows-zeek/3` output contains nested fields and UTC
nanosecond timestamps. Detectr batches use literal field names and whole seconds.
A projection plan makes the conversion explicit:

```json
{
  "profile": "zeek/conn",
  "logsource": {"product": "zeek", "category": "network_connection"},
  "fields": [
    {"path": ["destination", "ip"], "field": "destination.ip", "kind": "text", "required": true},
    {"path": ["source", "port"], "field": "SourcePort", "kind": "integer", "required": false}
  ]
}
```

This is one entry in the plan's `profiles` array. The full plan also names its
format (`detectr.projection-plan/1`), ID, revision, exact schema ID/hash and
`timestamp_policy`. See [the complete example](../examples/projection-plan.json).
Paths traverse object keys; output names such as `destination.ip` remain literal
keys. Values are copied without coercion. Missing optional fields remain absent;
missing required fields, unknown profiles and wrong types refuse the whole step.
Empty strings are retained. Nulls, arrays, booleans, floats, empty objects and
unsigned integers beyond signed 64-bit range are refused in the input payload.

Aliases must match the deployed rule package. Normalizr also normalizes values,
including Windows paths to forward slashes. Merely renaming an ECS field to a raw
Windows field does not make an existing rule equivalent; qualify its field and
value assumptions against normalized samples. Detectr does not rewrite paths.

## Timestamp policy

- `exact_seconds` accepts only whole-second timestamps.
- `floor_seconds` explicitly floors fractional timestamps and counts affected
  events in `rounded_events`.

Both require canonical UTC timestamps with nine fractional digits, for example
`1970-01-01T00:00:10.123456789Z`, within nonnegative signed nanosecond range.
Invalid dates, leap seconds and timestamps after `EVALUATED_AT` are refused.
That cutoff is an exact Unix-second instant: flooring cannot move a future event
before it. The original value is retained as `detectr.timestamp_ns`; event identity
is retained in both `Event.id` and `detectr.occurrence_id` as `object_id:ordinal`.

Second-based detection can differ at correlation, applicability or expiry
boundaries from nanosecond-based detection. Select and qualify the policy for the
rules and feed. Retaining the exact timestamp does not change the downstream
engine's second-based comparisons. Source order is preserved; streaming may
reject that order if it violates its `(time, id)` order or watermark contract.
Pipelinr must choose the appropriate routing, ordering and late-event policy.

## Preparing an accepted slice

The host first verifies the Normalizr publication with its verification interface,
authenticates custody and joins accepted outcomes to payloads in their original
accepted order. The adapter does not read Parquet or reimplement Normalizr's full
schema verification. JSONL and Parquet can both supply the verified JSON slice.

The input format is `detectr.normalized-input/1`, with tenant, source metadata,
`accepted_offset` and `rows`. Each row carries its original zero-based `ordinal`,
normalization `profile` and nested `payload`. Rejected or unsupported records leave
gaps in the original ordinals. The offset counts accepted records, not all records.
Rows must be contiguous in accepted order; the host verifies this against outcomes.
Detectr checks increasing ordinals and that counts/gaps fit the declared source.

Source metadata binds object ID, receipt/output/outcomes/layout digests, schema
ID/digest and total/accepted record counts. The caller supplies the SHA-256 of the
exact accepted slice bytes independently. Checking that pin detects changed bytes;
it cannot authenticate a fabricated receipt, source scope or payload/outcome join.

The receipt binds the plan, accepted input, source metadata, cutoff, timestamp
policy and exact serialized batch digest. `accepted_from`/`accepted_to` describe
the selected half-open accepted-record interval. A zero-row slice still produces a
receipt; it does not claim that the entire source was processed. The host accepts
and persists the batch/receipt together before downstream work.

The library equivalents are `ProjectionPlan::admit`,
`RetainedNormalizedInput::admit` and `project_events`. They have no network or
storage effects. All inputs and outputs are bounded to 2 MiB with the shared JSON
limits; the result reserves one byte for the CLI framing newline. A slice allows 256 rows. Plans allow 16 profiles, 126 bindings per profile
and 512 bindings total. The two reserved fields bring an event to at most 128
fields. Aliases cannot start with `detectr.`. Alias expansion is bounded before
copying values; oversized results fail without returning a partial prefix.

## Try the fixture

From the Detectr repository, with an owned build directory configured as described
in the README:

```sh
PIN=$(sha256sum examples/normalized-input.json | cut -d ' ' -f 1)
cargo run --locked -- project examples/projection-plan.json examples/normalized-input.json "$PIN" 20
```

This emits two events with original ordinals 0 and 3. The example deliberately uses
placeholder source/schema pins; it exercises projection, not a verified live
Normalizr publication or production Pipelinr integration. Those integrations must
supply authenticated metadata and the real schema digest.

## Retained producer qualification

`tests/normalizr_handoff.rs` replays a real Normalizr schema-v3 JSONL publication
of its nine synthetic profile goldens. The checked-in fixture preserves the
original receipt, input, layout, outcomes and accepted events with their hashes;
it does not require the original machine paths or a private evidence directory.

The fixture exercises projection into actual Sigma matching, a streaming
correlation across explicitly mapped Sysmon/Zeek connection profiles, direct IP
IOC alerts and feed retraction/replay. It also exercises a process-access decision
whose binary hash comes from separately labelled synthetic process evidence.
Process creation requests no enrichment. Original occurrence IDs, native integer
fields, canonical timestamps and the selected precision policy are checked.

Run it with `cargo test --locked --test normalizr_handoff` after configuring an
owned temporary build directory. This is a replay qualification of the component
handoff. It does not re-run Normalizr, read Parquet, authenticate a live source,
commit a checkpoint through Pipelinr or establish detection accuracy on real
incidents. The host still owns the verification and acceptance steps above.
