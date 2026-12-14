---
type: reference
title: Optional process advice
description: Prepare and validate bounded Kumo requests and responses without decision authority.
status: stable
---

# Optional process advice

Here, **Kumo** means the pretrained **Kumo Tabular** model exposed by NVIDIA's
[Structured Data Models library](https://github.com/NVIDIA/structured-data-models).
It predicts class labels for table rows from labelled context examples. Detectr
uses that numerical interface for optional triage advice; it does not run a
conversational agent or use the model as a source of verified facts.

Detectr prepares a small Kumo Tabular classification request from retained native
Sigma matches and validates its bound response. The optional
[Kumo worker](../adapters/kumo/README.md) performs finite CPU/GPU inference. Ordinary `match`, `stream`, SQL and
guarded decisions never invoke a model. Advice cannot construct a
`GuardedDecision`, clear an unknown, suppress a match or authorize a response.

This recipe accepts native `detectr.matches/1` receipts with their finite batch.
The convenience package command also supports `detectr.package/1` in streaming mode.
Checkpointed streaming, SQL correlations, IOC matches and acquired evidence need
their own projection adapters before they can use this recipe. A model score is
not a calibrated probability that an event is malicious.

## The service boundary

The inference service is intended to be exposed as a **GNAP Resource Server (RS)**.
The maintained worker is a finite stdin/stdout process; it implements neither a
network listener nor GNAP authorization. Its host must enforce access and budgets.
An accepted model profile binds its nonsecret logical `resource_server` identity and declared model revision, size
and CPU/CUDA device. The identity is a deployment label (ASCII letters, digits, `.`, `_`, `-`)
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
substituted or reordered identities before accepting scores. The worker compares
wire metadata with its independently accepted deployment manifest and loads the
manifest's SHA256-verified local checkpoint. It checks the complete installed
Python distribution/version inventory and actual model device.

These checks do not attest remote code or weights. An authenticated service can
still make false assertions; the host owns deployment provenance and transport
trust. `model_attested` remains `false`. Software version inventory detects drift;
reproducible installation additionally requires separately retained package or
image artifacts, as described in the worker guide.

## Inputs and commands

Pipelinr supplies explicit per-task settings through an accepted configuration.
The maintained [example configuration](../examples/advice/config.json) uses:

```json
{"format":"detectr.advice-config/2","enabled":true,"num_estimators":4}
```

Both fields are required. `num_estimators` is an integer from 1 through 32, even
when disabled. Four is the sample setting, not an implicit parser default.
Unknown/duplicate fields, null values, unsupported versions, invalid digests and
oversized artifacts are rejected. There is no Kumo Cargo feature or mutable
global toggle. Ordinary detection never invokes inference.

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

A profile selects model identity, device and projection; neither the profile nor
`enabled: true` grants execution permission. Detectr's toggle is implemented;
Pipelinr deployment wiring and production inference dispatch remain pending.
`off`/`shadow`/`advisory` modes are not configuration keys, and detection-engine
shadow routes do not enable Kumo.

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
  "resource_server": "urn:gnap:rs:kumo",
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
The maintained adapter supports SDM 0.2.1 with explicit local checkpoints.
CPU/small and CUDA/large are the live qualification profiles. Select CPU explicitly by setting `device` to `cpu` and `model_size` to
`small`, with its own accepted revision, profile pin and historical context.
No automatic CPU fallback or model installation occurs in Detectr.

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

## Worker deployment and replay

The optional [Kumo worker](../adapters/kumo/README.md) reads one minimized wire/2
artifact and writes one response/2 artifact. An accepted deployment manifest
selects the logical RS, profile, model revision, CPU/CUDA device, local checkpoint
path/size/hash, exact software inventory and thread limits. Provision software and
weights separately; inference neither downloads assets nor falls back to another
device. The worker validates input before loading the model and emits bounded,
structured failures. The host supplies memory, execution and network isolation.

Retain the exact request and response bytes before accepting their digests. Replay
uses `advice-check` on those artifacts without calling the worker again. A new
inference is a new execution, even with identical inputs; model scores can differ.
The response checker accepts only bound `detectr.advice-response/2` documents.
`detectr.advice-request/1` remains supported for admission and wire/2 generation;
it has no receipt digest. Version-2 requests and results bind the retained receipt.
An unbound response cannot be made valid by inventing binding metadata.

Pipelinr still needs deployment/task wiring, authorized dispatch, custody and
failure/replay integration. The worker and Detectr CLI do not implement these
orchestration responsibilities.

## Sandboxed triage

Detectr prepares the numerical advice request with `detectr.advice-config/1` and validates the model response. For a sandboxed policy step, pass the admitted request to `alertr triage` with its pinned `detectr.triage-config/1` configuration. Pipelinr owns dispatch and replay. [Alertr triage guide](https://github.com/f1b0-gh/alertr/blob/main/docs/triage.md)

## Experiment settings and skewed cohorts

The [GUIDE preparation sample](../examples/guide/README.md) references the same
v2 inference configuration from a separate experiment file. It records context
selection, query batching, finite preparation budgets and exact effective-input
hashes. Deployment device/weights/software/threads remain in the existing
[Kumo deployment manifest](../adapters/kumo/README.md).

The sample prepares generic experimental GUIDE payloads, not process-summary
wire requests. Its supplied-prediction evaluator reports class proportions,
per-class precision/recall/F1, macro-F1 and balanced accuracy alongside accuracy.
A majority-class predictor can have high accuracy while missing every minority
class; missing class support remains explicit. These metrics do not establish
production attack prevalence, calibration or GUIDE inference qualification.

## Publish findings and checked advice

Run `detectr finding-publications RECEIPT RECEIPT_SHA BATCH` with the original match
receipt, its accepted digest and the original batch. The output array contains one
`detectr.finding-publication/1` finding per matched rule and occurrence, in receipt
order. A receipt with zero matches produces an empty array.

Run `detectr advice-publications PROFILE PROFILE_SHA REQUEST REQUEST_SHA RESPONSE RESPONSE_SHA`
to publish checked scores against those findings. Each score references the original
candidate and finding publication. Both commands use the same v1 identity contract
as Alertr. [Finding contract](../finding-contract/src/lib.rs)
