---
type: reference
title: Native scenario observations
description: Observe matching, correlation and IOC behavior with independently authored expectations.
status: stable
---

# Observe complete detection scenarios

Use `detectr spec-observe INPUT.json` to see exactly what a rule or a supplied IOC
snapshot produces. The input's `format` selects the observation profile. These
finite calls run the same production functions as the operational worker.

For the existing qualified guard workflow, see [Executable specifications](specifications.md).

```sh
detectr spec-observe examples/specification-profiles/matching.json
detectr spec-observe examples/specification-profiles/decision.json
detectr spec-observe examples/specification-profiles/ioc.json
detectr spec-observe examples/specification-profiles/stream.json
```

The matching example finds two executable images and ignores the text file. The
decision example returns a complete diagnostic decision with its four evidence
obligations and citations. The IOC example first alerts, then observes a revoked
feed, replays the original feed unchanged, and finally evaluates its expired IP
assertion. All source data is supplied locally; these calls acquire no enrichment.

| Input format | Observation |
| --- | --- |
| `detectr.spec-case/1` | Existing single-event guard observation, unchanged |
| `detectr.detection-spec-case/1` | Full Sigma receipt and complete decisions for selected rule policies |
| `detectr.stream-spec-case/1` | Full receipts and checkpoints for an explicit sequence of steps |
| `detectr.ioc-spec-case/1` | Full IOC receipts for explicitly selected, pinned snapshots |

Each scenario observation binds the exact input bytes and echoes a declared
`implementation_sha256`. The examples use a synthetic placeholder. This field
is not self-attestation: a verifier must independently bind the implementation,
inputs and expected outcomes before treating an observation as qualification.
The retained lo-spec guard report does not qualify these scenario profiles.

## Matching and citations

A detection case contains `package`, `batch` and `guards`. An empty `guards` list
observes matching only. Each guard supplies a policy and up to eight snapshots;
the policy selects its rule. Zero matches are a successful observation, and
multiple matches keep their original event identities. Duplicate guard policies
for the same rule are refused.

Policies and snapshots use this fixture representation:

```json
{"document": {"...": "the complete JSON document"}, "accepted_sha256": "..."}
```

The pin covers `enrichr::encode` of the JSON value: compact JSON with sorted object
keys. Supply that independently retained pin; replacing a document must not
silently replace its accepted identity. Pins and source scope are checked even
when no event matches. A source's accepted document pin and the typed snapshot
or record pins in its citations are distinct identities and need not be equal.

Decisions retain the production document, including event times, source status,
request scope, every contributing record and its hash. The Rust result exposes
`GuardedDecision::verify_proposal` to reject a substituted citation, subject,
policy or conclusion against the recomputed decision.

To exercise that check in a declarative case, supply `proposal_checks` alongside
`guards`. Each check names the zero-based `guard_index` and `decision_index`, and
provides the complete proposed decision in `document`. For example, the
`proposal-valid.json` case keeps the original citations; `proposal-record.json`
changes one record identity. The output retains the complete recomputed decision
and adds the proposal's hash and `conforms: true` or `false`.

`false` means a well-formed proposal differs from that decision. A malformed
document, invalid index or absent match is an error, not a successful negative
check. No checks means no additional output field. Conformance does not grant
deployment, acceptance or delivery authority.

## Streaming and IOC sequences

A streaming case contains `package` and `steps`. Each step contains the complete
`task` and `checkpoint_from`, either `null` for a fresh stream or the zero-based
index of an earlier step. The task's independently supplied
`predecessor_sha256` must match that checkpoint. Detectr serializes and restores
it through the production admission path before running the next step. A retry
selects the same predecessor explicitly; the adapter never advances to the last
checkpoint implicitly. Future, missing or substituted predecessors are refused.

The six current streaming examples use RSigma snapshot v8. Their archive
preserves the original v3 inputs, predecessor digests and complete observations.
Replay an accepted v3 checkpoint with its original implementation. A fresh v8
run produces its own checkpoint chain. [Archived v3 cases](../examples/specification-profiles/rsigma-snapshot-3)

An IOC case contains `package`, `snapshots` and `steps`. Each step selects a
zero-based `snapshot` index and supplies a `batch`. Indexes are prepared once and
freshness is checked at every batch's cutoff. A new version does not mutate the
old version, so historical replay and current evaluation remain separate.
Receipts preserve every contributor, retractions, expired indicators, missing
fields and partial feed coverage.

## Bounds and execution

The scenario profiles accept at most 64 KiB of encoded input and return at most 128 KiB
of encoded output. Detection cases allow 16 events and eight guards, each with
eight snapshots, and at most 16 proposal checks within the same byte budget.
Sequence cases allow 1–16 steps, 16 events per step and 64 events
in total; IOC cases allow 1–8 snapshots. Runtime package limits still apply.
An exceeded bound refuses the whole observation.

The CLI executes these profiles natively. They call the production matcher,
streaming and IOC APIs with supplied finite inputs. The separate lo-spec
[guard component](specifications.md) qualifies evidence and decision logic only;
it does not execute these detection scenarios.

The inventory in `examples/specification-profiles/cases.json` lists 36 cases with
complete `*.expected.json` results. Their semantic outcomes are explicitly
authored. They cover matching and missing fields, successful zero matches,
complete and conflicting citations, missing or stale sources, contributor
multiplicity, and modified proposals. Streaming cases cover replay, suppression,
reset and both sides of the window boundary. IOC cases cover expiry, withdrawal,
partial or future feeds, missing values, contributors and stable alert identities
after rebatching. Hashes identify declared inputs and serialized evidence; they
do not determine those outcomes.
The native example test compares complete results, including citations and state.
The expected `input_sha256` identifies the compact, sorted input. The six stream
cases also run from the indented files and retain the digest of those exact bytes.

## Accepted report association

The `authoring` feature also retains `runtime-inventory` and `qualify-runtime` for
independently accepted `detectr.runtime-specification/1` evidence bundles. These
are read-only custody checks, not a component builder or an alternative detection
engine. Use native scenario tests for the current implementation. An accepted
component/report identity does not transfer to native code.

Inventory the complete retained specs directory:


```sh
detectr runtime-inventory "$specs" > "$run/runtime-inventory.json"
```

This command computes `specs_sha256` from the canonical sorted file-hash map.
It validates the baseline, retained cases, component, implementation record and
guest lock, but does not accept them. Keep the directory stable and store the
inventory and report outside it. Independently accept the specification identity
and the exact genuine lo-spec report bytes before association:

```sh
detectr qualify-runtime "$specs" "$accepted_specs_sha256" \
  "$report" "$accepted_report_sha256" > "$run/runtime-qualification.json"
```

Association requires a passing `lo-spec-native/1` WASIp3 report with explicit
`bounded-analysis-v1` approval and that profile on every result. Each result must
match its retained source location, binding, component artifacts, expected
observation, input hash and implementation identity. Missing, duplicate and
unexpected cases are refused. The receipt groups observations by profile and
exact package hash, keeping Sigma, stream and IOC package associations distinct.
A successful zero-match result remains successful.

The specification snapshot accepts up to 128 files, 256 directory entries,
eight directory levels and 16 MiB in total, without symlinks. Only the exact
component path declared in the single pure `evaluate` binding may reach 4 MiB;
other retained files and the report are each limited to 2 MiB. This report limit
is Detectr's retained-evidence bound, independent of lo-spec's execution limits.

The receipt covers the retained observations. Accepted hashes bind bytes; they
do not authenticate the verifier, authorize deployment or establish hermetic
build provenance. The implementation record binds the component's exact source identity; a
change to this association code does not relabel the component as a new build. The existing `qualify` command retains its original
guard-only contract.
