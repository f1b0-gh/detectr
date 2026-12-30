---
type: reference
title: SQL execution
description: Prepare SQL tasks and decode only verified Antalya results.
status: stable
---

# SQL execution

Use SQL mode when a detection should evaluate a pinned historical interval or a
scheduled snapshot. A SQL package is explicit: `"mode": "sql"`. Detectr uses the
maintained rsigma-antalya compiler and runner; it does not switch to streaming
evaluation when SQL fails.

The SQL profile supports stateless Sigma rules and version-2 packages with
ordinary correlations. Source manifests use version 1 for ordinary windows or
version 5 for retained session history, with sealed hot tables or one pinned
Iceberg source per SELECT (optionally combined with sealed hot sources).
The host supplies the actual table UUID,
column metadata, tenant, dataset, event identity, timestamp column and scan
window. It must select sources applicable to the rule's logsource. Table identity
does not prove immutability: the host must exclude writers and retain the source
for the admitted interval. Mapped/projected sources and swarm/lease bindings are
not admitted by this Detectr profile. SQL packages compile through the SQL
backend; they do not need to compile in the streaming evaluator.

For Iceberg, use `"version": {"kind":"iceberg", "table_uuid":"<actual UUID>",
"snapshot_id":<positive snapshot ID>}` on the source entry. Configure the host's
runner with `Runner::with_catalogs` and a trusted `CatalogTarget` for that exact
database/table. The maintained runner checks the REST catalog UUID and snapshot
membership, verifies column metadata, and pins `iceberg_snapshot_id` for the
query. Missing catalog bindings, unavailable snapshots and changed metadata are
errors; Detectr does not fall back to the latest table version. Catalog routes
and read credentials belong to host configuration, not the detection package.

An explicit `"unit":"nanoseconds"` in the manifest's `window` declares
`from`, `to`, `history`, `scan_from` and `as_of` in signed nanoseconds. A
one-nanosecond interval has `to = from + 1` and `as_of = from`. Existing
manifests without `unit` keep microseconds. The v3 publication time column has
physical type `timestamptz_ns`, observed by Antalya as `DateTime64(9)`.
Covered role queries require source coverage for the enclosing whole
microseconds.

Retain the snapshot metadata and referenced files for the full replay period.
A pinned snapshot gives a repeatable table view; it does not prove that every
source log arrived, nor provide an atomic cut across several tables. A late log
committed in a new snapshot requires a new evaluation. Pipelinr owns scheduling
that evaluation and reconciling its result with earlier observations. Preparing
SQL alone does not validate the live catalog or authorize publication.

`detectr plan-sql PACKAGE SOURCE` produces a reviewable SQL plan. It does not
dispatch a query. To execute, the host uses the library's prepared task rather
than copying SQL strings out of the plan:

1. `prepare_sql(&package, &manifest)` returns one `SqlTask` per prepared rule.
   `task.query()` exposes immutable SQL and typed parameters for review.
2. `task.authorize(endpoint, authorization, logical_run)` returns the runner's
   `ApprovedSelect` and a `SqlResultBinding`. These preserve the same prepared
   query; no recompilation occurs at dispatch.
3. The host admits the approved query into its bounded `Runner`, calls
   `prepare`, and durably retains the returned recovery receipt and the binding's
   descriptor alongside the package/source artifacts.
4. The host revalidates authority, calls `ready_transport` and `start`, then
   drives `poll_response`. EOF produces `ResponseComplete`, which is insufficient
   for a successful detection receipt.
5. The host separately authorizes completion observation and calls
   `confirm_completion`, or supplies a matching terminal observation through
   `accept_completion`. Only then can `take_verified` return a `VerifiedResult`.
6. Select the decoder from `task.query().hit_profile()` before consuming the
   task. For detections, `binding.decode(&verified, &retained_receipt)` produces
   `detectr.sql-matches/1` or `detectr.sql-matches/2` for nanosecond windows.
   For correlations, use `decode_correlations` to produce the corresponding
   `detectr.sql-correlations/1` or `detectr.sql-correlations/2`. Both are bounded and require verified completion;
   the wrong decoder refuses even an empty result. Pipelinr owns acceptance and
   delivery.

These are host responsibilities, not a second Detectr workflow engine. A failed
operation leaves error handling, cancellation, reconciliation and any new attempt
with the host. Keep the runner/attempt and original recovery receipt alive until
the remote outcome is reconciled; dropping a local future does not prove the
server stopped. A crash requires using retained source/package artifacts and
the original receipt, not authorizing whichever inputs happen to be current.

Decoding checks the query-content fingerprint, rule, authorization receipt,
query ID, marker, endpoint, principal and original query-log lower bound. A
complete result from another attempt cannot satisfy this binding. The maintained
decoder validates the Arrow schema and event identities. Detectr additionally
requires event IDs to be nonblank, at most 256 bytes, and free of control
characters. Duplicate returned match identities, invalid IDs and exceeded limits
refuse the whole receipt; no partial success is returned. The maintained source
query collapses identical physical duplicate rows into one occurrence and rejects
conflicting rows for the same event identity before a verified result is available.

Receipts preserve signed event times in the window’s declared precision, the exact package and source
pins, source identity, logical task, window and verified completion identity.
`result_rows` counts rows returned by SQL, not input logs examined. Emission-window
filtering can leave fewer matches than returned rows. A verified zero-hit receipt
is a successful completed query; a missing or failed query is not equivalent.

Occurrence IDs bind tenant, dataset, package, rule and event identity. Fresh query
IDs and transport retries do not create new occurrence identities. Source/event
IDs must be stable and unique within their declared dataset. A new package is a
new policy revision and can produce different identities.

Source manifests are bounded to 32 KiB and at most two source entries. Each
decoder accepts at most 4,096 returned rows, defaults to at most 256 matches and bounds
serialized output to 2 MiB. Configure runner wire, batch, row and retained
memory limits before dispatch as well; an output limit does not undo memory the
host already admitted upstream. Grants and source authority are supplied by the
host, not proven by digests or authorization labels. The
[0.3.0 client](https://docs.rs/antalya-rs/0.3.0/antalya_rs/struct.Endpoint.html)
requires HTTPS for `Endpoint::parse`. Detectr builds the runner with default
features disabled. Hosts using the client's built-in HTTPS transport must
enable its `tls` feature. Only isolated HTTP tests opt into
`Endpoint::parse_insecure_http`.

The host can raise the match and retained-event budgets with the
[per-task limits](execution-modes.md#per-task-event-and-result-budgets) contract.
The 4,096 returned-row ceiling and byte bounds remain independent.

## Selecting a corpus inside a shared table

The host library can prepare a detection against one explicit Normalizr profile
and normalization version while the physical table retains other profiles and
versions:

```rust,ignore
let tasks = detectr::prepare_sql_selected(
    &package, &source_manifest, &projection_plan, &selection,
)?;
```

`projection_plan` is an admitted `ProjectionPlan`; `selection` is the existing
`CorpusSelection` with `profile`, `mapping`, `schema_sha256` and
`implementation_sha256`. These four physical columns must be nonnullable strings.
The plan admits the semantic profile and schema; every rule's declared Sigma
product/category/service must be compatible with that profile. Unknown profiles,
incompatible logsources and missing or incorrectly typed metadata are errors.
The host remains responsible for admitting the mapping and implementation pins
and faithfully projecting the physical fields.

Selection happens in each source branch, before occurrence deduplication, Sigma
predicates and correlation. An exact retransmission counts once. Conflicting
selected representations of an occurrence refuse execution, including conflicts
whose payload does not match the detection. Differences outside the selected
profile/version do not corrupt that evaluation. An admitted selection with no
matching rows can still produce a successful zero-match receipt.

The source's event key must identify the original occurrence, not the normalized
representation. Every source must also retain a separate nonnullable string
`normalized_record_id`; it participates in conflict detection even when the rule
does not use it. The host establishes the provenance of both identities.

This entry point accepts ordinary version-1 direct scalar source manifests and
produces a version-9 manifest with bounded exact metadata predicates. Retain
`task.query().source_manifest()` before consuming the task: the selected receipt's
`source_sha256` hashes the encoded retained manifest, including the selection and
window. The original `prepare_sql` and CLI `plan-sql` do not admit selected version 9.
Replay uses the original source snapshot, projection plan and explicit selection;
there is no automatic selection of the newest normalization.

The current selected profile excludes arrays/JSON columns, physical mappings or
projections, session history, swarm and lease variants. One evaluation selects
one semantic profile; mixed-profile correlations and the separate contribution
evidence continuation adapter are not covered. This API selects a read corpus;
it does not publish tables, change storage contracts, establish log completeness
or implement Pipelinr scheduling.

## Correlating selected roles

`prepare_sql_roles(package, manifest, projection, roles)` binds each base Sigma
rule to one exact Normalizr profile/version before compiling ordinary correlations.
A `SqlRoleSelection` contains `role`, explicit `rule_ids`, and a `CorpusSelection`.
Each base rule must belong to exactly one role; roles have distinct profiles.
The API admits two to eight roles on the same direct scalar source view.

The runner admits a version-9 manifest containing a bounded disjunction of exact
metadata selections, applied before identity deduplication. Detectr additionally
binds each base rule to its own exact metadata scope. Sigma conditions, including
selectors over public/private detections, retain their original membership.
RSigma still owns correlation execution; it receives no orchestration policy.

Retain the role bindings, original package, admitted projection and exact source
manifest alongside the prepared task. The manifest's selection reference binds
these role inputs; query fingerprints also bind the generated predicates. Existing
single-profile preparation and its receipt format remain supported, using
version 9 for both exact and disjunctive selection. Version 8 is reserved for the
runner correlation-clock contract; old selection-only version-8 artifacts must
be prepared again from their retained source and projection inputs.
The CLI `plan-sql` does not infer role bindings or accept selected manifests.

For authoritative admission, use `prepare_sql_roles_covered` with requirements
for the actual role inventory and the full scan interval. It returns no executable
tasks for insufficient coverage or uncertain correlation clocks; see
[source coverage](coverage.md). Retain its `role_selection_pins` as constituent
selection dependencies when planning renormalization impact.

Role bindings use the admitted projection's actual product/category/service
mapping. A profile name alone does not establish a Sigma logsource. Correlations
join the explicitly projected fields; no process identity is inferred from a PID.

Exact retransmissions count once; conflicting selected representations fail even
when the rule has no hits. Different selected profiles sharing a conflicting
occurrence identity are also refused; this profile does not invent cross-role
identity merging. It excludes arrays/JSON, sessions, mapped sources, swarm/leases
and selected contribution-evidence continuations. One pinned Iceberg snapshot
per SELECT remains the runner constraint.

The [coverage API](coverage.md) keeps source completeness and clock uncertainty
explicit. SQL ordering uses the window’s declared precision. See [maintenance](maintenance.md) for the maintained SQL and Iceberg
validation commands and their prerequisites.

## SQL correlations

Use `format: "detectr.package/2"` with `mode: "sql"`. Keep ordinary Sigma
correlation YAML, for example the [SQL correlation package](../examples/sql-correlation-package.json):

```yaml
title: Repeated connections
id: repeated
correlation:
  type: event_count
  rules: [selected]
  group-by: [E]
  timespan: 5s
  window: sliding
  condition: {gte: 2}
```

Plan the example without connecting to a server:

```sh
cargo run --locked -- plan-sql examples/sql-correlation-package.json examples/sql-correlation-source.json
```

The example source uses a placeholder table UUID; an executing host must supply
its actual sealed source metadata and authorization.

The package must also declare the referenced detection rule. `stream` settings
are refused in SQL mode. Preparation supports the maintained backend's eight
ordinary count, numeric and temporal kinds. It preserves backend validation of
references, source types and time windows; failed SQL never falls back to streaming.
The current source preparation refuses chained correlations because its bounded
contribution-evidence profile does not support chains.

Each `SqlCorrelationMatch` contains an occurrence ID, exact decoded group labels,
an anchor, `event_time_micros` and, for nanosecond windows, `event_time_nanos`. These are **SQL window results**, not individual
source events or a replay of streaming alert history:

| Window | Anchor and result time | Source requirement |
| --- | --- | --- |
| Sliding | Evaluation cutoff, one tick before `to` | Sufficient retained lookback |
| Tumbling | Epoch-aligned bucket start | Complete aligned buckets |
| Session | Session start and closure; result time is closure | Version-5 manifest with fixed `session_history` and sufficient history |

Session YAML requires `gap`. The engine closes a session one tick after
the earlier of its maximum span or inactivity boundary. For events at 1s and 2s,
a 5s maximum span and 5s gap close at 6.000001s with a microsecond window
and at 6.000000001s with a nanosecond window. Keep the original history origin
across scheduled runs; recomputing a shorter origin can change session identity.

Correlation IDs bind tenant, dataset, package, rule, groups and the upstream
anchor identity. Sliding cutoffs and bucket starts distinguish occurrences;
sessions use their start. Fresh query IDs do not change occurrence IDs. The
receipt separately retains the exact source/window and verified completion.

This simple decoder returns group/anchor observations. It does not expose
aggregate values or contribution manifests, and does not treat an anchor as all
involved logs. Packages with correlation checks must use the separate
[SQL evidence adapter](sql-evidence.md), which binds the upstream deployment,
retains aggregate/contribution output and assesses every participating event.
`prepare_sql` refuses those packages. Existing `assessment_inputs`, `assess_sql`
and `decide_sql` remain the detection-result API.

Limits are 32 detections, eight correlations, eight group fields, and 86,400
seconds per window or session gap. Duplicate IDs/names, duplicate group fields
and custom engine attributes are refused. The same 4,096-row, default 256-match and
2 MiB receipt limits apply. Successful zero-hit correlations retain completion.

## Targeted checks after a detection

SQL detection results use `assess_sql`; they are never rematched with the streaming
evaluator. The shared policy requests only the package's relevant evidence and
returns `needs_evidence`, `inconclusive` or `escalate`. It does not dismiss.

To assess a verified SQL result:

1. The source adapter retains a projection of the matched events from the same
   sealed source. Pipelinr accepts that artifact and records its SHA-256 digest.
2. `RetainedSqlEvents::admit(bytes, accepted_sha256)` checks the bounded projection
   against that independently retained digest.
3. `binding.assessment_inputs(&verified, &recovery, &events, evaluated_at)` verifies
   the result, then checks source pin, tenant, dataset, event ID and exact event
   time for every match. Any missing or mismatched event refuses the whole set.
   A verified zero-hit result produces no assessment inputs.
4. `assess_sql(&package, &input, &evidence)` returns an
   `Assessment<SqlObservation>`. Start with an empty evidence slice; Pipelinr runs
   the requested Enrichr tasks and calls the same function with their resolutions.

The event projection has this shape. Copy `source_sha256` from the SQL binding's
descriptor or receipt: Detectr computes it from its encoded manifest value,
including the window. Hashing a differently formatted source file is not equivalent.

```json
{
  "format": "detectr.sql-events/1",
  "source_sha256": "<64 lowercase hexadecimal characters>",
  "tenant": "acme",
  "dataset": "events/1",
  "events": [{
    "id": "event-42",
    "event_time_micros": 1999999,
    "fields": {"host.id": "asset-7"}
  }]
}
```

Project fields needed by the package's checks; retaining every raw column is not
required. Missing subject fields yield an explicit inconclusive assessment.
Projection admission defaults to at most 256 unique events and allows 128 fields per event,
within the 2 MiB input bound. Field names are literal, including dots. Each
assessment input also passes the restoration parser's limits before it is
returned: 100,000 JSON values, depth 32 and 262,144 bytes per string. Lineage
metadata consumes part of that budget. The returned set is bounded to 2 MiB.

`SqlAssessmentInput` is immutable and serializable. Pipelinr can retain and accept
its bytes, release the query result, then restore the input with
`SqlAssessmentInput::restore(bytes, accepted_sha256)` for later evidence steps.
The input preserves the original evaluation cutoff, occurrence, package/source
pins, SQL receipt digest and retained projection digest. Retain those referenced
artifacts for replay. A changed cutoff or evidence selection is new work.

**The accepted digests must come from Pipelinr's custody records.** Computing a
digest of arbitrary incoming bytes and passing it as accepted does not establish
query execution or source provenance. The host must also establish that the
projection came from the declared sealed source. Detectr checks the metadata
bindings; it does not independently query or authenticate the projected fields.

The bridge's `evaluated_at` is an explicit nonnegative Unix timestamp in seconds.
The exact SQL event time must not be later than that instant. Enrichr v1 uses
whole-second interval endpoints, so the request's event time is floored to seconds
after checking the exact cutoff. For a nanosecond window the `/2` match and
correlation receipts retain `event_time_nanos` and its checked microsecond floor,
`event_time_micros`. Supply `detectr.sql-events/2` with both fields on each event.
The `/2` assessment inputs retain the original exact event times and bind exact
contribution timestamps in nanoseconds. Existing `/1` receipts, projections
and inputs retain microsecond semantics. This preserves membership
in Enrichr's half-open applicability intervals. Pre-epoch SQL matches remain valid
SQL observations but are refused by this unsigned-time assessment bridge.

After building the SQL worker, run the disposable server fixture with
`CARGO_TARGET_DIR` set to an owned run directory under `/tmp/detectr/`.
The launcher uses locked, offline Cargo metadata to locate the fixture
shipped in the same crates.io client that Detectr uses.

```sh
python3 scripts/antalya-fixture.py \
  cargo test --locked -p detectr --test sql_live -- --ignored --nocapture
```

The fixture creates its own pinned Docker server, temporary credentials and
internal network, and removes that container/network afterwards. No ambient
production endpoint or credential is used. Regular `cargo test --locked` runs
the pure contracts and reports these live tests as ignored. The explicit fixture
command must pass separately to claim live qualification.
