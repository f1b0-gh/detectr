---
type: reference
title: Process-to-binary evidence
description: Derive a binary evidence request from validated process provenance.
status: stable
---

# A process-to-binary evidence pivot

A process-access event can identify the accessing process without carrying its
binary hash. Detectr can request process provenance first, then use a validated
hash from that proof to request binary evidence. Each lookup is tied to the
identity established by the previous evidence.

This is a finite, explicit one-hop dependency. It does not run provider calls,
retry loops, a graph engine or an investigation scheduler. Pipelinr acquires and
retains evidence, accounts for budgets and decides when to invoke Detectr again.
Incoming IOC alerts and streaming checkpoint acceptance stay independent.

## Package syntax

A field-bound process check and a derived binary check share the same rule ID:

```json
[
  {"rule_id":"lsass","role":"process_provenance","source":"process",
   "subject_field":"process.id","max_age":30},
  {"rule_id":"lsass","role":"hash_reputation","source":"binary",
   "subject_from":{"kind":"process_sha256","source":"process"},"max_age":10}
]
```

Each check must supply exactly one of `subject_field` or `subject_from`. The derived
selector is allowed only for hash-reputation checks. It must name exactly one
field-bound process-provenance check on the same rule. Unknown sources, ambiguous
parents, cycles and arbitrary derived expressions are refused at package admission.
Field-based JSON packages remain valid. Rust `Check.subject_field` is
`Option<String>`, alongside `Option<SubjectFrom>`; select one when constructing it.
The package remains bounded to eight checks.

The process source must assert `Fact::Provenance("sha256:<64 lowercase hex digits>")`
for the exact process instance requested. Detectr independently checks the parent
resolution's request, records, freshness and event applicability before deriving
the hash. A bare process name, `resolved` string, stale or conflicting proof cannot
unlock the binary lookup. A hash present elsewhere in the event is not a fallback.
Host custody must authenticate sources and preserve unique process-instance IDs;
the evidence contract cannot infer that from a reused PID alone.

For an `available` reply, Detectr checks that `refresh_at` is strictly after
the evaluation time and at or before the earliest freshness deadline of the
returned records. Enrichr can shorten it when another record becomes known.
Reproducing the exact deadline requires the full snapshot.

## Continuations and stopping

For stateless native matches, prepare a `MatchAssessmentInput` once with
`MatchAssessmentInput::prepare(&package, &batch, &observation)`. Admission checks
the original batch binding and match, then retains an immutable event and cutoff.
Use `input.assess(&package, &evidence)` and `decide_match` for continuations;
they do not rerun Sigma. `restore(bytes, accepted_sha256)` restores an input from
independently accepted custody. The host authenticates that custody; a digest
alone does not prove a match. The existing `assess` and `decide` convenience APIs
still admit their inputs on each call. SQL and checkpointed streaming keep their
own verified inputs and identities, sharing the evidence assessment logic.

1. The first assessment returns only checks whose subjects are known. The binary
   check waits for process proof.
2. With usable process proof, it returns the exact hash request, retaining the
   original tenant, event time and evaluation cutoff. The binary check uses its
   own source and age limit.
3. With the retained parent and child replies, it reassesses the full evidence.
   A child reply without its validated parent is refused.

Replaying the same inputs reproduces the same result. A cache read cannot refresh
an old observation, and later evidence cannot silently replace the original
selection. Pipelinr must distinguish replay from newly admitted reassessment.
Missing parent evidence produces a pending parent request; returned but unusable
parent evidence produces explicit uncertainty. `missing_subjects` uses
`derived:process_sha256:<source>` for an unresolved derived identity. Requesting
the same unavailable snapshot repeatedly is not a recovery strategy.

The shared derivation is available through `assess`, `MatchAssessmentInput::assess`,
`assess_sql`, `assess_sql_correlation` and `assess_stream`. The SQL APIs require the
`sql` feature. SQL retains the original exact event timestamp and uses
seconds-based evidence intervals. Streaming and SQL correlations apply the
check to each participating event, including each event's applicability time.
Equal requests deduplicate; different event times remain distinct. Roots and
children share the same 256-request aggregate cap, with the encoded byte limits.
Single-event assessment accepts at most eight supplied resolutions; correlation
assessment accepts at most 256.
An overflow refuses the whole result, without a partial request prefix.

## Guarded decisions

Use `approved_diagnostic_process_v1` for the explicit reviewed diagnostic exception
with a derived binary subject. It requires the same four obligations as
`approved_diagnostic_v1`: process provenance, asset criticality, diagnostic binary
approval and exact occurrence authorization. The original profile remains
field-bound; the process-derived profile requires the process-to-hash selector. Both retain
the limits and deployment assumptions in [guarded decisions](decisions.md).

`decide`, `decide_match`, `decide_sql`, `decide_sql_correlation` and `decide_stream`
resolve the two levels from the supplied full retained snapshots. They preserve
source pins and per-obligation request and
record citations for both the process proof and binary approval. No external
acquisition occurs inside these calls. Draft or expired diagnostic review
stops before resolution. Contradictory obligations stop further acquisition requests.
An established [escalation-only policy](decisions.md#policy-and-evidence)
continues to escalate after expiry.

The profile is a reviewed diagnostic exception, not a general conclusion that an
approved tool or authorized activity is harmless. This pivot adds no operational
accuracy claim and no automatic rule or policy promotion.

Run the controlled example:

```sh
cargo run --locked -p detectr --example process_pivot
```

Configure an owned temporary build directory first, as described in the README.
The [package](../examples/process-pivot-package.json) and
[batch](../examples/process-pivot-batch.json) contain no event hash. Output shows
three root requests, then one binary request, then the fully cited fixture
decision. The source and review artifacts are synthetic. Provider acquisition,
Pipelinr recovery and live source authority are separate qualification boundaries.
