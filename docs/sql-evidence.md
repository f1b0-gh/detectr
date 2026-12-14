---
type: reference
title: Checks after a SQL correlation
description: Retain RSigma contributions and assess every participating event.
status: stable
---

# Checks after a SQL correlation

A correlation can involve several events and several process instances. Checking
only its group or window anchor could apply one process's approval to another.
The SQL evidence adapter keeps the upstream aggregate and complete contribution
manifest, then applies package checks to each distinct participating event.
Pipelinr still owns admission, execution, custody, retries and delivery.

Use an ordinary version-2 SQL package. Checks can name its correlation rule:

```json
{"rule_id":"repeated","role":"asset_criticality","source":"cmdb",
 "subject_field":"host.id","max_age":300}
```

The richer output requires an RSigma deployment binding. The host supplies its
`DeploymentConfig`, including the trusted running compiler/build artifact digest,
stream, interval grid and session history where needed. Set `tenant` to the
source tenant, `rule_id` to the selected correlation and `release` to
`package.pin()`. These inputs bind meaning and replay; they grant no authority
by themselves. Never use a made-up compiler digest in a real deployment.

The host library flow is:

1. Call `prepare_sql_evidence(&package, &source, config)` for one exact source
   interval. Its window and history must match the deployment grid. The adapter
   uses upstream interval validation; it does not run a scheduler or choose a
   due time. Ordinary source, package and correlation restrictions still apply.
2. Retain `task.deployment_bytes()` with the original package and source. Inspect
   `task.query()`, then call `task.authorize(endpoint, authorization, logical_run)`.
   This returns an approved query and `SqlEvidenceBinding`.
3. Retain `binding.descriptor()` and execute through the host's Runner using the
   existing [SQL completion protocol](sql.md). Preserve the original recovery
   receipt, including its query-log lower bound.
4. Call `binding.decode(&verified_result, &original_recovery_receipt)`. It returns
   immutable, serializable `SqlEvidenceResult`, including a successful empty
   result when there are no matches. Wrong attempts and incomplete output fail.
5. Accept and retain the entire bundle before depending on it. Keep its original
   source, package, deployment and descriptor as replay dependencies.
6. Admit `RetainedSqlEvents` from the same sealed source with the independently
   accepted SHA-256. Project the fields needed by checks and preserve exact
   event IDs and timestamps in the window’s precision. The host authenticates this field provenance.
7. Call `result.assessment_inputs(&package, &events, evaluated_at)`. It returns
   one `SqlCorrelationAssessmentInput` per correlation occurrence. Retain these
   inputs before releasing the in-memory result; restore them later with
   `restore(bytes, accepted_sha256)`. This API restores assessment continuations,
   not raw result bundles. Recovery before input preparation must preserve the
   verified result or rerun the finite query against its original sealed source.
8. Run `assess_sql_correlation` for evidence requests, or `decide_sql_correlation`
   with an admitted decision policy and retained evidence snapshots. Pipelinr
   executes requested lookups and invokes the next finite assessment.

The simple `prepare_sql` / `decode_correlations` path still returns group/anchor
observations. It refuses packages with correlation checks, because that path
cannot supply their event evidence. SQL evidence execution is a library API;
`plan-sql` does not synthesize deployment authority.

## What is retained

The evidence bundle (`detectr.sql-evidence/1` for microseconds or `detectr.sql-evidence/2` for nanoseconds) contains the original SQL receipt, run descriptor and
occurrences. Each occurrence retains the upstream match envelope, aggregate and
canonical contribution manifest. References use `inline-sha256:<digest>` to
address manifest content within this bundle. They do not claim an external object
was published or accepted. Retain the bundle as a whole; splitting it requires
preserving the exact canonical manifest and its binding.

A contribution identifies a detection, source event and exact timestamp. If one
event matched two detections, both contributions remain. Assessment checks that
both refer to the same event/time and assesses that distinct event once. It keeps
separate requests for the same subject at different event times. A missing event,
wrong timestamp, conflicting event identity or wrong source refuses the entire
input set. No event is silently dropped or replaced by the group/anchor.

The original cutoff is explicit and must cover the SQL evaluation endpoint and
all contributing events. Observations retain the exact timestamp from each source. Enrichr interval checks
use the existing whole-second conversion. Resume keeps the same cutoff and input.
Refreshing evidence under a new cutoff is separately admitted work.

The existing four-obligation diagnostic profiles apply to every participating
event. Process-to-hash checks derive each event's binary from its own validated
process proof. Missing, stale or conflicting required evidence cannot support
dismissal. An accepted digest alone does not authenticate a provider or review.

## Bounds and validation

Output keeps the 4,096-row ceiling and defaults to 256 matches. The upstream scan admits
at most 4,096 contributions per occurrence. This assessment bridge accepts at most
256 distinct projected events by default and 256 unique requests/replies per occurrence.
The host can raise event and match counts with [per-task limits](execution-modes.md#per-task-event-and-result-budgets);
correlation assessment inputs retain the selected event budget for restoration.
This does not enlarge the separate contribution or evidence-request bounds.
All encoded bundles and aggregate prepared input sets are bounded to 2 MiB and
the shared JSON parser limits. Exceeding a bound refuses the whole operation.

`tests/sql_live.rs` exercises this adapter against a disposable Antalya server,
including contribution timestamps, repeated references, process/hash checks and
encoded bundle limits. Run it with the [SQL fixture command](sql.md#targeted-checks-after-a-detection).
The [retained continuation fixture](../tests/fixtures/sql-correlation/README.md)
checks restoration without a database. These tests use synthetic source and
enrichment records. Production compiler, source and provider authority remain
host responsibilities.
