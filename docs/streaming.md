---
type: reference
title: Streaming checkpoints
description: Run finite ordered Sigma steps and restore accepted correlation state.
status: stable
---

# Streaming checkpoints

Use streaming when observations must accumulate as logs arrive. Detectr evaluates
one finite ordered step and returns matches plus a proposed checkpoint. Pipelinr
owns partition scheduling, custody, acceptance, retries and delivery. A resident
process is optional; this API needs no daemon.

Use `detectr.package/2` with `mode: "streaming"` for this protocol. Keep ordinary
Sigma YAML in `rules`: detections select events and correlations combine them.
Version 1 remains the stateless `match` / SQL profile. No mode switches silently.

The [example package](../examples/stream-package.json) alerts on two blocked
connections for the same host within ten seconds. Its first event produces a
successful zero-match receipt and retains the count:

```sh
cargo run --locked -- stream examples/stream-package.json examples/stream-task.json
```

The response contains `receipt` and `checkpoint`. The library entry point is
`run_stream(&package, &task, predecessor)`. To resume from custody:

```sh
detectr stream PACKAGE TASK CHECKPOINT ACCEPTED_SHA256
```

`ACCEPTED_SHA256` must come from the coordinator's independently accepted record.
It is the digest of the exact checkpoint bytes, not evidence that those bytes
are trustworthy. With the library, retain
`detectr::contracts::codec::encode(&result.checkpoint)` without reformatting: its digest is `receipt.checkpoint_sha256`. Reformatting JSON
changes that digest. CLI callers must extract and retain the exact serialized
checkpoint object or use the same encoder; a pretty-printed extraction will not
match the receipt. `StreamCheckpoint::restore(bytes, accepted_sha256)` verifies
this custody binding; `run_stream` also checks package, tenant, stream and state.

To avoid JSON extraction, append `--checkpoint-out FILE` to either stream command.
Detectr writes the exact checkpoint bytes to a new file and returns the receipt
plus `checkpoint_artifact` containing its digest and byte length. It refuses to
overwrite any existing path. The file is synchronized before successful output;
the host still owns acceptance and durable publication. An interrupted process
can leave an unaccepted file; do not treat file existence as a successful receipt
or retry by overwriting an accepted checkpoint. Keep the ordinary embedded
checkpoint output when using the existing extraction protocol.

A task contains `format: "detectr.stream-task/1"`, `stream_id`, `from_offset`,
`predecessor_sha256`, `watermark` and an ordinary Detectr `batch`. Genesis starts
at offset zero with no predecessor. Every successor names the accepted checkpoint
and its `next_offset`. Offsets count events in that stream; source adapters own
the mapping to source cursors and globally stable event IDs.

Events must be strictly ordered by `(at, id)`, including across checkpoints.
In version 1 all times are nonnegative Unix seconds. Events must be at or above
the previous watermark and at or below the new watermark. Equality is allowed.
The watermark must not exceed the batch's `evaluated_at` or `i64::MAX / 2`.
An empty successor must advance the watermark: it expires old windows without
inventing a matching event. Late or unordered work is refused. The coordinator
must choose a separate replay/correction policy instead of silently inserting it.

`detectr.stream-task/2` pairs with `detectr.batch/2` and carries `at`,
`evaluated_at` and `watermark` in integer Unix nanoseconds. This task evaluates
windows and expiry in seconds. The version-2 task
refuses the entire step if any time requires rounding, including the cutoff or
the watermark of an empty step. Exact conversion preserves the order and
watermark comparisons. Its checkpoint identifies the strict precision profile.
Each successor uses a predecessor from the same profile.

With complete history, task versions 1 and 2 produce `detectr.stream-receipt/1` and
`detectr.stream-checkpoint/1` with times in seconds. The receipt's `task_sha256`
binds the original task, including its time unit and inputs. Supply whole-second
event times from `UnixNanos::exact_seconds` and the original fields in a
`detectr.stream-events/1` assessment projection.

`detectr.stream-task/3` accepts the same nanosecond `detectr.batch/2` envelope
and evaluates exact instants. It uses nanosecond ticks for RSigma's sliding
windows, reference expiry and suppression, including restored history.
With complete history, `detectr.stream-receipt/2` carries Unix nanoseconds in `at`, event references,
`evaluated_at` and `watermark`. Correlation `timespan_seconds` remains in seconds.
RSigma's maximum native tick is `i64::MAX / 2`. Watermarks above
4,611,686,018,427,387,903 ns fail before any checkpoint is produced.
Its checkpoint uses the `detectr.stream/3-unix-nanos-rsigma-snapshot/8` profile.
Start a new partition to change profiles. The enrichment bridge admits a version 2 receipt with a
`detectr.stream-events/2` projection whose event times are exact Unix nanoseconds.
It checks each trigger and contributor against the original nanosecond window,
binds their exact IDs and times in `detectr.stream-assessment-input/2`, and
retains `event_time_nanos` on the observation. Only the Enrichr request floors
the event and evaluation instants to whole seconds. A version 1 receipt still
requires a version 1 projection in seconds.

The receipt binds the package, task, tenant/stream, predecessor, consumed offset
interval, watermark, evaluation cutoff in the receipt time unit, processed
count, matches and successor digest. Retrying the same predecessor/task produces
the same artifacts. Match identities survive
rebatching of the same ordered history and bind the triggering event and emission
ordinal. They do not provide global deduplication for a source that changes its
IDs. A correlation includes its group, aggregate, window and matching event
references. Strict mode preserves repeated references. Numeric aggregates can ignore
missing fields even when those events appear in the reference list. The
eviction policy below compacts distinct values between events.
Payload `id` fields cannot replace source-envelope identity.

The current profile supports first-level sliding `event_count`, `value_count`,
`temporal`, `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile` and
`value_median`. A window includes the exact lower boundary (`at - timespan`).
Explicit unique rule IDs are required and correlations reference detection IDs.
RSigma's `generate` behavior controls emission of referenced base detections;
unreferenced detections can emit normally. State includes windows, matching
references and suppression deadlines. Suppression survives window expiry and
reset; reset clears the matched window. Neither option requires a timer daemon.

Optional `stream` settings default to:

```json
{"max_groups":256,"max_entries":4096,"suppress_seconds":0,"reset_on_match":false,"on_capacity":"refuse"}
```

`max_groups` accepts 1–256 and `max_entries` accepts 1–4,096. The group
bound covers retained rule/group pairs; the entry bound applies independently
to all window entries and all matching references. `max_entries_per_group`
takes an integer from 1 through `max_entries` and applies separately to the
window and references of each pair. With strict refusal it defaults to
`max_entries`. With eviction it defaults to the smaller of 1,024 and
`max_entries`. A package that requires a larger single window can specify
the cap explicitly before starting a partition.

Admission rejects an event, distinct-value or temporal count that needs more
entries than the effective group cap. For example, with a cap of 1,024,
`gte: 1024` fits while `gt: 1024` and `gte: 2000` fail. Numeric thresholds
such as a sum of 2,000 bytes have no such restriction. Several groups still
compete for the shared budget.

There are at most 32 detections,
eight correlations and eight group fields. Each step defaults to 256 input events
and 256 emitted matches; the host can select [per-task limits](execution-modes.md#per-task-event-and-result-budgets)
up to 4,096 each. Windows and
suppression are bounded to 86,400 seconds. Encoded tasks/results/checkpoints also
use the shared 2 MiB and JSON parser limits. Exceeding these limits refuses the
step and leaves its predecessor usable. Only the group and entry limits allow
the optional eviction policy below.

## Capacity and incomplete history

If a failed-login rule groups events by username, a 257th live username
can exceed the default capacity across several batches. The default
`on_capacity: "refuse"` returns a limit error. Smaller batches alone cannot
free retained state. To continue with incomplete history, set the following
in the package before starting the partition.

```json
{"stream":{"on_capacity":"evict_oldest","max_entries_per_group":512}}
```

With `evict_oldest`, a sliding `value_count` keeps the latest occurrence of
each distinct value as its witness for the next event. Repeating one username
refreshes its expiry without consuming another slot. A missing value adds
no witness. These changes preserve the distinct count and cause no degradation.

After processing a triggering event, Detectr keeps its emitted matches intact
and makes the following changes to the state carried forward.

1. If there are too many rule/group pairs, remove the least recently active
   pair, including its suppression clock. Many distinct keys can still
   displace quiet groups. Use trusted partition boundaries for isolation.
2. Within each overfull pair, trim the oldest references to the local cap.
   Remove their corresponding aggregate inputs and provenance together.
   Suppression survives trimming.
3. If the partition still exceeds its entry budget, trim the oldest reference
   of the largest remaining buffer. Repeat until the budget holds. Every
   aggregate entry has a reference. Some references have no numeric input.

Ties use the oldest latest activity among windows, references and alerts,
then rule ID and group key. Imported checkpoints must already fit every bound.

| Task | Complete receipt | Receipt affected by eviction |
| --- | --- | --- |
| Versions 1 and 2, seconds | `detectr.stream-receipt/1` | `detectr.stream-receipt/5` |
| Version 3, nanoseconds | `detectr.stream-receipt/2` | `detectr.stream-receipt/6` |

`degraded_rules` lists correlation IDs affected at any event in the step.
The summary records the first zero-based offset of the loss episode.
`evicted_groups` counts pairs that lost history, once per pair per event,
including trims and repeated losses.

```json
{"degraded":{"first_eviction_offset":256,"evicted_groups":1},"degraded_rules":["repeated-block"]}
```

A mixed receipt can feed assessment and decisions for the other rules.
`assessment_inputs` skips all matches of affected rules, even if they
recovered later in that step. The accepted receipt digest still binds every
match. Admission refuses a degraded receipt with no eligible match and
legacy degraded receipts (versions 3 and 4) without rule IDs. A zero-match
result during loss cannot rule out a correlation.

A `detectr.stream-checkpoint/4` stores a `degraded_rules` map of active
correlation IDs to `last_eviction_at` and `last_input_at` in the checkpoint
clock. Each affected rule can recover independently, before the next event
or as the watermark advances.

- A sliding window includes its oldest instant. Loss at second 5 in a
  10-second window therefore remains active through second 15.
- With suppression, the full suppression interval must also have elapsed
  since the last possible input. A missed alert can shift later alert times.
- With reset on match, require a gap strictly longer than the rule window
  since the last possible input. With both options, both conditions apply.

A possible input is a detection referenced by that correlation, across all
its groups. Each loss restarts both clocks. Unrelated traffic does not
extend the wait. Continuous relevant input can delay recovery indefinitely.
Replay retained events to recover sooner or reconstruct missed alerts.
Earlier receipts stay unchanged. Once every rule recovers, the next
checkpoint uses version 1. Treat legacy checkpoint loss as affecting every
correlation. Version 3 supplies an eviction time. Version 2 uses the last
processed event as a conservative bound.

The worker still inspects a state snapshot after detections that can grow
correlation state. No throughput guarantee follows from the capacity limits.

## Checkpoint compatibility

Aliases, chained correlations, other window modes, filters and custom engine
attributes are refused. Version-2 checks may target detection or correlation IDs;
assessment runs independently after matching, as described below.
All three clock profiles use RSigma snapshot version 8. The engine binds the
tenant, stream, package revision, event accessor and detection producer on restore.
Rebuild version-3 snapshots from retained input before resuming on version 8. Rule changes require a coordinator-controlled reset, rebuild or a
separately qualified migration. Upstream snapshot compatibility is not promised
across dependency upgrades.

The host must atomically accept at most one successor for a partition/predecessor,
retain its receipt and state, and separately reconcile delivery. Detectr does not
implement that store or establish cross-worker exclusion. Use one canonical custody root per partition and predecessor. The host retains the checkpoint, receipt and findings together and reconciles pending deliveries after restart. Run enrichment and comparison as separate follow-up tasks. [Pipelinr dispatch and recovery](https://github.com/f1b0-gh/pipelinr/blob/main/docs/finite-publication.md#dispatch-and-recovery)

## Targeted checks after a correlation

A correlation can refer to several logs from earlier steps. A check for that
correlation applies to **every distinct referenced event**, using its own subject
and event time. Repeated references remain in the match, but identical requests
share a reply. The same subject at different event times needs separate requests.
For example, a CMDB check for two connections at 10:00 and 10:05 must validate
applicability at both times. A missing subject is labelled with its event ID.

Use the ordinary package `checks` syntax with the correlation's rule ID:

```json
{"rule_id":"repeated-block","role":"asset_criticality","source":"cmdb",
 "subject_field":"host","max_age":300}
```

The library flow is:

1. Accept and retain the streaming receipt and checkpoint in Pipelinr.
2. Restore the receipt with `RetainedStreamReceipt::admit(bytes, accepted_sha256)`.
3. Restore source events with `RetainedStreamEvents::admit(bytes, accepted_sha256)`.
   The `detectr.stream-events/1` (seconds) or `detectr.stream-events/2` (nanoseconds) document contains `tenant`, `stream_id` and an
   `events` array using the same event shape as input batches. Include the trigger
   and all referenced events for each eligible match, including earlier steps.
4. Call `receipt.assessment_inputs(&package, &events)` and retain each returned
   immutable input. Missing or mismatched events refuse preparation of the whole
   set. A complete zero-match receipt returns an empty set.
5. Call `assess_stream(&package, &input, &evidence)`. Pipelinr schedules the returned
   Enrichr requests and resumes with their retained replies. An accepted input
   restores through `StreamAssessmentInput::restore(bytes, accepted_sha256)`.

Accepted digests must come from independently retained custody. A digest computed
from an arbitrary supplied receipt is not proof that Detectr ran it. Likewise, the
host must authenticate the projection's relationship to original source events.
Detectr checks tenant/stream/package, event identities/times and the occurrence
hash over the triggering event and match. A correlation's older references do not
hash their full payloads, so IDs alone cannot establish historical field provenance.

Inputs preserve the original receipt's evaluation cutoff, task/checkpoint pins,
full match and retained-source digest. No current-time lookup replaces the original
selection on resume. The bridge does not rematch events or advance detector state.
A refresh under a new knowledge cutoff is separately admitted work.

Assessments return `needs_evidence`, `inconclusive` or `escalate`, with the original
match, requested checks and retained replies. Freshness, applicability, subject and
returned facts use the same independent checks as stateless and SQL assessment.
Missing, stale and conflicting replies remain explicit. Complete replies do not
imply benignness, full source coverage or permission to dismiss an alert.

Assessment projections hold at most 4,096 unique events. A match may retain up to
8,192 references; repeated references do not consume distinct-event slots. Each
assessment allows at most 256 unique requests and 256 replies, with the shared
2 MiB and JSON limits on inputs, aggregate prepared inputs and output. An excess
is an explicit error. Assessment errors do not invalidate or hold open the
already-completed streaming checkpoint.

Run the local two-step example from Detectr's repository with an owned temporary
build directory configured:

```sh
cargo run --locked --example stream_assessment
```

It retains a two-event correlation, resolves two time-scoped CMDB checks from a
local fixture and prints an `escalate` assessment. Its locally computed pins are
fixture plumbing; production callers must use independently accepted references.

### Reusing an admitted package

`detectr match-sequence PACKAGE` and `detectr stream-sequence PACKAGE` read ordered JSON lines from standard input. Each request supplies an input file path. For example, `{"input":"batch-0.json"}` evaluates one batch in match mode. In stream mode, `{"input":"step-1.json","predecessor":{"path":"checkpoint-0.json","sha256":"<accepted SHA-256>"}}` resumes a native stream step. The host supplies the digest from the original accepted custody record. Paths resolve in the worker's working directory. A stream request may also specify `"checkpoint_out":"fresh-path.json"` to write the native checkpoint at a new path and return the same artifact reference as `stream --checkpoint-out`. A partial file from a failed write requires a fresh retry path.

Each successful request flushes the same JSON line as the corresponding `match` or `stream` command. EOF closes the finite process. The worker accepts up to 256 requests and 16 KiB per frame including its required newline. A refusal terminates the sequence, preserving previously emitted proposals. The host can retry outstanding steps in a fresh process with their original material. Checkpoint publication and predecessor selection stay with the host.

Rust callers can reuse a `Package` across `evaluate` calls or use `StreamEvaluator::new(&package)` and `run(&task, predecessor)` for successive stream steps. A continuation imports its supplied checkpoint even when the stream and compiled rules match a preceding call. A genesis step starts fresh, and a refused step discards reusable evaluator state.
