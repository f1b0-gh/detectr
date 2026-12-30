---
type: reference
title: Optional process advice
description: Prepare bounded process-advice requests and validate responses against their accepted inputs.
status: stable
---

# Optional process advice

Detectr prepares a classification request from retained native Sigma matches and
validates a response from an external service. Ordinary `match`, `stream`, SQL
and guarded decisions never invoke a model. Advice cannot construct a
`GuardedDecision`, clear an unknown, suppress a match or authorize a response.

This recipe accepts native `detectr.matches/1` receipts with their finite batch.
The convenience package command also supports `detectr.package/1` in streaming mode.
Checkpointed streaming, SQL correlations, IOC matches and acquired evidence need
their own projection adapters before they can use this recipe. A model score is
not a calibrated probability that an event is malicious.

## The service boundary

An accepted model profile binds the logical `resource_server` identity of a
GNAP Resource Server (RS), its declared model revision, size and CPU/CUDA device.
The identity is a deployment label (ASCII letters, digits, `.`, `_`, `-`)
or an `urn:` name with nonempty colon-separated components from that alphabet.
Endpoint URLs, userinfo, whitespace, queries and fragments are rejected.
The host must resolve that identity, obtain and present appropriate
authorization, and associate each response with the request it sent. Replay uses the retained accepted response; running inference
again is a new execution and may give different scores. The RS must enforce that authorization. Detectr performs no network
calls and stores no tokens, endpoint credentials or client keys.

`advice-wire` emits `execution_authorized: false`: preparing a payload grants no
right to call the RS. Neither a digest nor a model profile is a GNAP grant.
The closed `detectr.advice-response/2` response binds the exact request digest,
profile digest, declared model revision and ordered candidate IDs. Detectr rejects
substituted or reordered identities before accepting scores. The host owns
deployment provenance and transport trust. Checked results carry
`model_attested: false`.

## Inputs and commands

Pipelinr supplies explicit per-task settings through an accepted configuration.
The maintained [example configuration](../examples/advice/config.json) uses:

```json
{"format":"detectr.advice-config/2","enabled":true,"num_estimators":4}
```

Both fields are required. `num_estimators` is an integer from 1 through 32, even
when disabled. Four is the sample setting, not an implicit parser default.
Unknown/duplicate fields, null values, unsupported versions, invalid digests and
oversized artifacts are rejected.

```text
# Disabled configuration requires no model inputs:
detectr advice-prepare --config CONFIG CONFIG_SHA
# When enabled, v2 takes the normal inputs without a positional estimator:
detectr advice-prepare --config CONFIG CONFIG_SHA PROFILE PROFILE_SHA PACKAGE BATCH CONTEXT CONTEXT_SHA
```

The original `{"format":"detectr.advice-config/1","enabled":false}` shape
remains supported. Enabled v1 preparation requires the original final
`ESTIMATORS` positional argument. V2 rejects that extra argument, including
when it agrees with the file, so there is no override precedence to guess.

| Configuration | Preparation behavior |
| --- | --- |
| `enabled: false` | Returns `disabled` with `request: null`; no matching or model-input reads. Model arguments may be omitted or supplied in that version's complete shape without being read. |
| `enabled: true` | Requires six model arguments for v2, seven for v1; runs normal preparation. Failure remains an error, never a silent disabled result. |

Configured commands return a bounded `detectr.advice-preparation/1` envelope with
`config_sha256`, `outcome` (`disabled` or `prepared`) and `request`. The host
retains this envelope, then stores the nested prepared request and accepts the
digest of its exact stored bytes for `advice-wire`/`advice-check`. Empty matches
still yield `no_candidates` from `advice-wire`; no inference is needed.
The Rust API provides `AdviceConfig::admit`, lazy `AdviceConfig::prepare` and
`AdvicePreparation::request` for the same workflow. `AdviceConfig::num_estimators`
returns `Some(value)` for v2 and `None` for v1. Pass the admitted v2 value to
request preparation: `prepare` rejects a callback result carrying a different
estimator count. V1 retains caller-selected estimators. Configured requests keep
the selected count in their retained bytes and outgoing model payload; changing
it changes request identity.

For existing findings, use the native receipt path:

```text
detectr advice-prepare-receipt --config CONFIG CONFIG_SHA PROFILE PROFILE_SHA RECEIPT RECEIPT_SHA BATCH CONTEXT CONTEXT_SHA
```

The shown receipt command uses v2; append `ESTIMATORS` for v1.
A disabled receipt preparation accepts just `--config CONFIG CONFIG_SHA` or the
complete argument list and reads none of the model/detection inputs. Enabled
preparation verifies the accepted receipt pin, batch digest and event count,
observation scope, event references and duplicates. It never loads rules or runs
Sigma. A zero-match receipt remains empty even if rules would match the batch.
The host must accept the receipt provenance; a digest does not prove that
matching occurred or that all logs arrived.

The Rust API uses `RetainedMatches::admit(bytes, accepted_sha256, &batch)` and
`AdviceRequest::prepare_from_receipt(&profile, &receipt, &batch, context,
context_sha256, estimators)`. Preparing rechecks batch consistency so callers
cannot substitute a mutated batch after admission.

This controls new configured preparations. It does not revoke existing requests
or cancel inference already dispatched. The low-level commands below remain
available; Pipelinr must use the configured path to apply its activation choice.
For an existing request, `advice-unavailable ... disabled` records unavailability
while preserving its candidates.

A profile selects model identity, device and projection. Dispatch requires
separate authorization from the host.

All SHA256 arguments are independently accepted, lowercase digests of the exact
artifact bytes. Do not replace them with hashes computed from untrusted new
artifacts at consumption time. The host retains and accepts each prepared request
before dispatch, then retains and associates the exact response before checking.
Restoring a pinned request checks its internal consistency; it does not re-run
Sigma or prove the original source's authority.

```text
detectr advice-prepare PROFILE PROFILE_SHA PACKAGE BATCH CONTEXT CONTEXT_SHA ESTIMATORS
detectr advice-wire PROFILE PROFILE_SHA REQUEST REQUEST_SHA
detectr advice-check PROFILE PROFILE_SHA REQUEST REQUEST_SHA RESPONSE RESPONSE_SHA
detectr advice-unavailable PROFILE PROFILE_SHA REQUEST REQUEST_SHA REASON
```

`advice-prepare` remains a convenience path running the native Sigma evaluator.
Both preparation paths emit `detectr.advice-request/2` and bind the receipt, package
and batch digests, tenant, evaluation cutoff, rule/event occurrences, model
profile and historical context. The host must authorize the package and batch
using the normal detection boundary. Request artifacts retain those identities;
the model payload only contains numeric features and historical labels.

A profile uses this closed shape (replace the deployment revision and RS):

```json
{
  "format": "detectr.model-profile/1",
  "resource_server": "urn:gnap:rs:process-advice",
  "model_revision": "your-accepted-deployment-revision",
  "device": "cuda",
  "model_size": "large",
  "recipe": "process_summary_v1",
  "target": "label",
  "classes": ["benign", "suspicious"],
  "fields": {
    "image": "Image",
    "command_line": "CommandLine",
    "user": "User",
    "integrity": "IntegrityLevel"
  }
}
```

`device` is `cpu` or `cuda`; `model_size` is `small`, `medium` or `large`.
Changing the profile changes its pin and requires a matching historical context.

The context is a closed `detectr.advice-context/1` object with `tenant`,
`profile_sha256` and `rows`. Each row contains `event_id`, `event_at`, `known_at`,
`label` and `features`. Times are Unix seconds. Labels must have been known at
the batch's evaluation cutoff, with `event_at <= known_at`. Reusing any current
batch event as a labelled context row is rejected, as are duplicate historical
event IDs, foreign labels and missing classes. The host owns trustworthy label
provenance, tenant boundaries and event identity. Use stable occurrence IDs in
the tenant scope, namespacing provider-local IDs upstream; batch row numbers are
not occurrence identities. These checks cannot detect
aliases or hidden leakage in a training dataset.

## Feature recipe

`process_summary_v1` projects the following observed numerical features:

| Column | Meaning |
| --- | --- |
| `cmdline_len` | Unicode scalar count of the observed command line |
| `cmdline_entropy` | Character Shannon entropy, rounded to four decimals |
| `n_args` | Whitespace-separated token count, not shell parsing |
| `is_lolbin` | Membership in the fixed executable list in the recipe |
| `is_script_host` | Membership in the fixed script-host list |
| `is_office` | Membership in the fixed Office executable list |
| `is_system_user` | `system`, `NT AUTHORITY\\SYSTEM` or `root`, ignoring ASCII case |
| `integrity_level` | untrusted=0, low=1, medium=2, high=3, system=4 |

Missing/null input produces null features; an unknown integrity value is null.
Present non-string mapped fields are rejected. An empty present command yields
zero length, entropy and tokens. Flags describe list membership only; they do
not establish benign or malicious behavior. Executable matching uses the last
slash/backslash component and ASCII case folding. No raw command, user name,
image path, tenant, rule ID or event ID enters the wire payload. Historical rows
must use the same eight columns and recipe. Use `ModelProfile::project_process(&event.fields)`
with the same admitted profile to construct historical features; attach the
eligible label and its provenance separately. For example:

```rust
let profile = detectr::advice::ModelProfile::admit(&profile_bytes, accepted_profile_sha)?;
let features = profile.project_process(&historical_event.fields)?;
```

Preparation accepts only matched events whose category is `process_creation`
and whose projected features include at least one observation. A mixed batch
containing another matched category or a wholly unobserved process refuses the
entire advice request; no candidate is silently discarded. Ordinary `match`
remains available and unchanged. Historical summaries also reject impossible
entropy/length combinations and overlapping executable categories.

Numeric minimization does not itself
authorize exporting tenant data.

## Results and limits

No matches produce an empty successful request and `no_candidates` wire result
with a null payload. No model call is needed. Other unavailable outcomes preserve
all candidates with one of `disabled`, `unavailable`, `timeout`,
`budget_exhausted` or `unsupported`; they never become scores or decisions.

Validation requires the exact number of rows, exactly the declared classes,
finite probabilities in [0,1] summing to one within 0.01, finite nonnegative
elapsed time, and the configured size/device. Class columns may be reordered:
scores are always associated by class name. New results use `detectr.advice-result/2` and retain profile, request, receipt,
context, package, batch and raw response digests. They are advisory artifacts,
not authenticated proof of model execution.

Limits: 512 historical rows, 128 candidates, 2–16 classes, 1–32 estimators,
eight feature columns, 2 MiB input/request artifacts and 1 MiB raw response.
Oversized advice is refused as a whole, never silently truncated; the ordinary
matching receipt remains usable. Profiles, context, request and response reject
unknown fields and duplicate JSON keys. Pipelinr owns budgets, retries,
unavailability policy and custody.

## Response replay

Retain the exact request and response bytes before accepting their digests. Replay
uses `advice-check` on those artifacts. A new inference is a new execution, even
with identical inputs, and model scores can differ.
The response checker accepts only bound `detectr.advice-response/2` documents.
`detectr.advice-request/1` remains supported for admission and wire/2 generation;
it has no receipt digest. Version-2 requests and results bind the retained receipt.
An unbound response cannot be made valid by inventing binding metadata.

## Publishing native findings and later advice

`detectr finding-publications RECEIPT RECEIPT_SHA BATCH` verifies the exact
retained `detectr.matches/1` bytes and the receipt's binding to the original
batch. It emits a JSON array with one `detectr.finding-publication/1` record
per rule/event occurrence, in receipt order. An accepted zero-match receipt
produces `[]`. The batch's match budget applies, up to 4,096. Pipelinr can
hand the finding array to Alertr before any model work begins.

Each `finding` record contains its tenant, publication and candidate IDs,
receipt digest, source event ID, UTC `observed_at`, and a nested ECSpect-next
`event`. The native class is `detection`, the activity is `alert`, and the
dataset is `detectr.matches`. The event's `@timestamp` equals `observed_at`.
A floored projection supplies the original nanoseconds in
`detectr.timestamp_ns`. Publication checks that instant against the batch's
evaluation cutoff and the event's whole second. Without that field it uses the
event time in the declared batch unit. Stateless matching and finding
publication preserve exact `detectr.batch/2` times. Candidate IDs use the
event's whole Unix second. The optional advice adapter still requires exact
whole seconds for the events and cutoff.

Prepare any later advice with `advice-prepare-receipt` using the same receipt
bytes and pin. Retain the prepared request and service response under their
independently accepted byte digests. Then run both commands on those artifacts.

```text
detectr advice-check PROFILE PROFILE_SHA REQUEST REQUEST_SHA RESPONSE RESPONSE_SHA
detectr advice-publications PROFILE PROFILE_SHA REQUEST REQUEST_SHA RESPONSE RESPONSE_SHA
```

Retain the first command's stdout including its final LF. Its SHA-256 is the
`result_sha256` in every `advice` record emitted by the second command.
Publication verifies the v2 request's receipt binding and checks the bound
response, candidate order, model/backend identity and scores. The record links
to the base through `base_publication_id` and carries the tenant, candidate
ID, receipt and profile digests, model revision and raw scores keyed by class
name. Model calibration and deployment attestation require separate evidence.
The model's 128-candidate maximum applies to advice preparation.

Identifiers are lowercase SHA-256 of compact UTF-8 JSON arrays. The candidate
array is `["detectr.advice-candidate/1", tenant, package_sha256, rule_id,
event_id, event_at_seconds]`. A finding uses `["detectr.finding-publication/1",
"finding", receipt_sha256, candidate_id]`. An advisory publication uses
`["detectr.finding-publication/1", "advice", result_sha256, candidate_id]`.
Replaying the same accepted bytes reproduces the publication ID. The
`detectr-finding-contract` crate in `finding-contract/` implements these
identities and the nested native event for both Detectr and Alertr.

### Delivering findings through Alertr

Run the Detectr–Alertr workflow through Pipelinr to deliver findings to the SIEM.

```text
pipelinr detectr-alertr RUNTIME.json JOB.json STATE_DIR
```

Pipelinr passes the native finding array, match receipt and raw evidence to
Alertr. This handoff accepts records with `kind: "finding"`. Alertr verifies
each finding against the tenant and site bound at ingest, then publishes the
consolidated alert. Configure PostgreSQL for Lookout or Elasticsearch in
`/etc/alertr/alerts.json`.

Alertr returns an `alertr.workflow-ack/1` with the handoff ID, the digest of
the exact findings file and the committed count. An empty batch acknowledges
zero. Pipelinr completes the job after verifying the acknowledgment. If the
acknowledgment is lost, retry with the same job and state directory.
[Alertr deployment and handoff](https://github.com/f1b0-gh/alertr/blob/main/docs/first-processing.md)

### Checking the ECSpect selection

The [Detectr dataset declaration](../finding-contract/native_matches.ncl)
selects the `detection/alert` event and the `response/detection_rule` profile
from ECSpect-next. To check emitted documents, use the CLI built from the same
ECSpect-next checkout as the catalogue. The qualification command copies the
trusted catalogue to private scratch, adds the consumer dataset, and runs
`check-data` on the nested events. Its output records the release and source
fingerprints. Use a nonempty array of findings for this check. Model scores
belong to the linked advisory publication and keep their native scale.

```sh
python3 scripts/check-finding-ecspect.py findings.json \
  --catalogue ../ecspect-next --ecspect /path/to/ecspect
```
