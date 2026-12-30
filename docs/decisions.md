---
type: reference
title: Guarded decisions
description: Apply a reviewed diagnostic policy to scoped retained facts and citations.
status: stable
---

# Guarded decisions

Sigma matching identifies a signal. A reviewed decision policy interprets its
retained evidence. Baseline `assess`, `MatchAssessmentInput::assess`, `assess_sql`,
`assess_sql_correlation` and `assess_stream` remain conservative: they request
context, escalate or report uncertainty. They never dismiss. The separate
`decide`, `decide_match`, `decide_sql`, `decide_stream` and
`decide_sql_correlation` functions apply the explicit profiles below after
validating the original match/input. SQL entry points require the `sql` feature.

Pipelinr authenticates and admits the package, policy review and source authorities.
Detectr checks their domain meaning. A policy hash or an authored `reviewed` label
alone does not establish authority. A returned decision is not accepted delivery
or incident closure. IOC alerts and checkpoint acceptance do not wait for it.

## Decide one batch match

The CLI runs stateless matching on the supplied batch and selects the exact
rule and event ID. A missing match, a different policy scope or an invalid
digest fails the command. From the repository root, try the synthetic
[LSASS access event](../examples/decision-batch.json) without evidence.

```sh
cargo run --locked -p detectr -- decide \
  examples/decision-package.json examples/decision-batch.json lsass e1 \
  examples/decision-policy.json \
  87f03aef2b9d6e3309226331850032a7660873a045d41cd6f0f93f5dc0a442c2
```

Expect `needs_evidence` and four requests. To supply evidence, append one
file and independently accepted SHA-256 digest per source, up to eight pairs.

```text
detectr decide PACKAGE BATCH RULE_ID EVENT_ID POLICY POLICY_SHA [SNAPSHOT SNAPSHOT_SHA]...
```

Each file contains one full snapshot object. The [CLI test](../tests/decision_cli.rs)
splits the [fixture array](../examples/decision-snapshots.json) into four files
and checks the resulting dismissal and four obligations. The [library example](../examples/guarded_decision.rs)
reads the array directly. Use the retained-input APIs below to assess a stream
or SQL match without repeating detection.

## Try a live Git log

From a Git checkout with the [build directory configured](maintenance.md#build-inputs),
run the following example. It requires Git with Trace2 and Python 3.11 or newer.

```sh
cargo build --locked -p detectr --no-default-features --bin detectr
python3 -B examples/git_archive.py "$CARGO_TARGET_DIR/debug/detectr"
```

The [example](../examples/git_archive.py) runs `git archive` on the committed
README, discards the archive and reads Git's Trace2 log. It uses the digest
of the command record as its occurrence ID, projects the command name and
event type, and rounds the source timestamp down to Unix seconds for a
version-1 batch. It then invokes `detectr decide` with the
[archive rule](../examples/git-archive-package.json) and a deliberately
expired [example review](../examples/git-archive-policy.json).

Expect `disposition` to equal `escalate`, `reason` to equal `escalation_only`
and `requests` to be empty. Each run produces a new event ID. The example
uses actual command telemetry and a synthetic policy. Archiving a README
alone does not establish a security incident.

## Profiles

| Profile | Required checks | Supported outcome |
| --- | --- | --- |
| `escalate_only` | None for the selected rule | Escalation; never dismissal |
| `approved_diagnostic_v1` | Exactly the four roles below, with event-field subjects | Dismissal only when every obligation is supported under current review |
| `approved_diagnostic_process_v1` | Same four roles, with binary hash derived from validated process proof | Same guarded exception; explicit [process-to-binary pivot](investigation.md) |

The diagnostic profiles implement a bounded exception for approved diagnostic use.
It does not infer benign intent from authorization or establish production accuracy.
The deployment reviewer must decide whether the exception and source meanings are
suitable for the exact pinned detection package.

Diagnostic decisions apply after a match. They leave the base detection in
correlation state. [Governed registry packages](registry.md) have a separate
native path for observing and enforcing site exceptions before correlation.
Ordinary package admission rejects unexpanded Sigma filters.

| Role | Required support |
| --- | --- |
| `process_provenance` | A process-scoped `provenance` value exactly `sha256:<hash>` naming the hash requested by the same event's hash check |
| `asset_criticality` | `criticality` equal to 3 for that event's asset |
| `hash_reputation` | `classification` exactly `approved_diagnostic_binary`, meaning explicit organizational approval for this diagnostic use |
| `activity_authorization` | `authorization: true`, with the activity subject exactly the original envelope event ID |

The process-derived profile needs no hash in the event; it requires an explicit
`subject_from` dependency on the process check. Both profiles apply every
obligation to every participating event.

Enrichr admits criticality values from 0 through 5. The diagnostic exception
covers only the literal tier 3. Other valid tiers contradict that obligation
and trigger escalation. The profiles assign no universal risk ordering to
those numbers. They also require the selected activity field to repeat the
envelope ID. This supports checking an approval for one known occurrence.
A standing approval for a host, tool, operator or maintenance window cannot
authorize dismissal under these profiles.

Generic `benign` reputation, a process name or `resolved` string, an asset tier
alone, or approval for a different activity cannot satisfy these obligations.
Process IDs must identify unique process instances within the tenant; source
adapters and custody must preserve their relationship to original log fields.
The profile is fixed and versioned; it is not an expression language or a model
score threshold. The process-creation use case uses `escalate_only` instead.

## Policy and evidence

[The example policy](../examples/decision-policy.json) is a closed
`detectr.decision-policy/1` document. It names an ID/revision, exact
`package_sha256`, `rule_id`, `profile` and review:

```json
{"status":"reviewed","reviewer":"service-owner","reference":"review-record",
 "reviewed_at":10,"valid_until":30}
```

Times are Unix seconds at the original evaluation cutoff. A draft or a
review dated after the cutoff returns `inconclusive` / `review_required`
without lookups. A reviewed `escalate_only` policy continues to escalate at
and after `valid_until`. A diagnostic exception is active only during
`[reviewed_at, valid_until)`. Once it expires the result is `inconclusive`
with `review_required`, no lookups and no permission to dismiss.

Admit the policy with `DecisionPolicy::admit(&package, bytes, accepted_sha256)`.
Admit each full Enrichr snapshot with
`RetainedDecisionEvidence::admit(bytes, accepted_sha256)`. Accepted pins must come
from independently retained custody, with source and review authentication supplied
by the host. Do not replace them with hashes calculated from untrusted worker input.

One immutable snapshot version may be selected per source. Detectr resolves its
own exact requests against the full selected snapshot and applies the shared
freshness, applicability, subject and conflict checks. This prevents selected
record subsets or caller-supplied `fresh` / `complete` booleans from bypassing the
guard. It proves the lookup within the admitted snapshot, not completeness of a
remote database or authenticity of the source's assertions.

A missing source returns only the relevant requests. A present source with no
usable facts remains explicit uncertainty. A definite contradictory fact escalates
and stops further requests; a missing required subject reports uncertainty without
requesting facts for an invented identity. Pipelinr decides how to acquire evidence
and handle operational failure. Refresh under a new cutoff is separately admitted
work; replay uses original policy, source versions and evaluation time.

## Results and proposal verification

`decide` takes the package, batch and observation, then `&policy` and retained
sources. `decide_match` reuses a prepared or restored `MatchAssessmentInput`
without rerunning Sigma. `decide_sql`, `decide_stream` and
`decide_sql_correlation` take their respective admitted assessment input, then
`&policy` and retained sources. Correlations require all obligations for every
distinct participating event. SQL detection assessment retains exact input
lineage; only Enrichr interval checks use the seconds conversion.

`GuardedDecision` is immutable and serializable. It contains the disposition/reason,
input/package/policy pins, original cutoff, event identities, exact source selection,
remaining requests and satisfied/contradicted/unknown obligations. Every resolved
obligation retains its request digest. Source pins remain present even when a lookup
returns no records. Positive and contrary facts cite the raw accepted snapshot pin,
canonical snapshot pin, request digest, record ID and record digest.

Recompute the guard from the original accepted inputs, then call
`guarded.verify_proposal(proposed_bytes)`. It requires the exact bounded output,
including citations and disposition. An altered policy pin, omitted obligation,
substituted negative snapshot or model-proposed dismissal is refused. Optional
[model advice](advice.md) cannot supply source facts or bypass this verification.

At most eight source snapshots and 2 MiB of aggregate original snapshot bytes are
admitted. Lookups are bounded to 256 distinct requests; retained resolution bytes,
expanded citations and final output also have explicit 2 MiB bounds. The shared
JSON parser's limits apply. An overflow is a typed operational error, never silent
truncation or supported dismissal.

Run the controlled local example with an owned temporary build directory configured:

```sh
cargo run --locked -p detectr --example guarded_decision
```

It uses synthetic review/source artifacts, exercises real Sigma matching, and
prints the supported diagnostic disposition with four cited obligations. It does
not authenticate a deployment or qualify operational false-positive rates.

SQL correlations use `decide_sql_correlation` after the
[SQL evidence adapter](sql-evidence.md) binds complete contributions to retained
source events. The same policy checks every distinct participating event;
group/anchor-only receipts cannot be supplied in place of that input.
