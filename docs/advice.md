# Optional process advice

Here, **Kumo** means the pretrained **Kumo Tabular** model exposed by NVIDIA's
[Structured Data Models library](https://github.com/NVIDIA/structured-data-models).
It predicts class labels for table rows from labelled context examples. Detectr
uses that numerical interface for optional triage advice; it does not run a
conversational agent or use the model as a source of verified facts.

Detectr can prepare a small Kumo Tabular classification request from finite
Sigma matches and validate its response. Ordinary `match`, `stream`, SQL and
guarded decisions never invoke a model. Advice cannot construct a
`GuardedDecision`, clear an unknown, suppress a match or authorize a response.

This slice supports `detectr.package/1` in streaming mode with a finite batch.
Checkpointed streaming, SQL correlations, IOC matches and acquired evidence need
their own projection adapters before they can use this recipe. A model score is
not a calibrated probability that an event is malicious.

## The service boundary

The inference service is a **GNAP Resource Server (RS)**. An accepted model profile
binds its nonsecret logical `resource_server` identity and declared model revision, size
and CPU/CUDA device. The identity is a deployment label (ASCII letters, digits, `.`, `_`, `-`)
or an `urn:` name with nonempty colon-separated components from that alphabet.
Endpoint URLs, userinfo, whitespace, queries and fragments are rejected.
Pipelinr's host adapter resolves that identity, obtains and
presents the appropriate authorization and associates each response with the
request it sent. Replay uses the retained accepted response; running inference
again is a new execution and may give different scores. The RS enforces that authorization. Detectr performs no network
calls and stores no tokens, endpoint credentials or client keys.

`advice-wire` emits `execution_authorized: false`: preparing a payload grants no
right to call the RS. Neither a digest nor a model profile is a GNAP grant.
The legacy GPU test service uses an HTTP secret; testing it does not qualify
GNAP authorization. Its size/device response is checked, but its declared model
revision and software/weights are **not remotely attested**. The host must bind
a deployment to the accepted profile, retain its provenance and associate the
returned response with the right request. The legacy response has no request ID
or signature; Detectr cannot independently detect a swapped response with the
same dimensions.

## Inputs and commands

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

`advice-prepare` runs the existing finite Sigma evaluator and binds its package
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
Real inference has been qualified with CPU/small and CUDA/large profiles using
SDM 0.2.1. Select CPU explicitly by setting `device` to `cpu` and `model_size` to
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

`process_summary_v1` adapts the numerical process summaries from the old Detect
experiment, with an explicitly different missing-value policy:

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
scores are always associated by class name. Results retain profile, request,
context, package, batch and raw response digests. They are advisory artifacts,
not authenticated proof of model execution.

Limits: 512 historical rows, 128 candidates, 2–16 classes, 1–32 estimators,
eight feature columns, 2 MiB input/request artifacts and 1 MiB raw response.
Oversized advice is refused as a whole, never silently truncated; the ordinary
matching receipt remains usable. Profiles, context, request and response reject
unknown fields and duplicate JSON keys. Pipelinr owns budgets, retries,
unavailability policy and custody.

## Qualified native and WASI execution

Native preparation/validation is supported without WASI. WASI is an optional
isolation and portability choice for those Rust functions, not a requirement
for Kumo inference. The current preparation command also evaluates Sigma, so
building the complete CLI as a component includes RSigma. A separate triage
boundary consuming existing findings has not yet been implemented.

The existing CLI also runs as a **WASIp2 command component** when built with
`--no-default-features --target wasm32-wasip2`. Its preparation, wire projection,
response validation and unavailable outcomes use the same Rust code as native
execution. Python and PyTorch run outside Wasm, in a separately provisioned host
process or inference service. Detectr does not acquire network access to invoke them.

The live qualification used 32 synthetic context rows and three queries, including
one with missing fields, with one estimator. Both CPU/small and CUDA/large received
identical numerical tables; native and WASI produced identical accepted results
for each retained response. The CPU process had CUDA hidden, no GPU devices or
network, cached weights only, two PyTorch threads and a 4 GiB memory ceiling.
All model parameters were CPU float32. It used the existing CUDA-capable PyTorch
installation; installing a CPU-only PyTorch distribution was not tested.

The WASI campaign used Wasmtime 50.0.2 and Rust nightly-2026-10-29, with a single
preopened fixture directory, no inherited environment or stdin, no network,
500 million fuel units, 128 MiB linear memory and a 15-second execution timeout.
For an already built component, the invocation shape is:

```sh
wasmtime run \
  -S p3=n,inherit-network=n,tcp=n,udp=n,allow-ip-name-lookup=n,http=n,inherit-env=n,inherit-stdin=n \
  -W fuel=500000000,max-memory-size=134217728,timeout=15s \
  --dir ./artifacts::/data detectr.wasm \
  --json-errors advice-wire /data/profile.json PROFILE_SHA /data/request.json REQUEST_SHA
```

Fuel exhaustion, insufficient memory and unavailable filesystem access were
verified to fail without a successful receipt. The host must handle those process
failures through its ordinary task error and budget policy. Successful zero-match
requests still return `no_candidates` without model dispatch.

With the maintained dependency pin, WASIp3 compilation is blocked by `psm 0.1.32`,
reached through RSigma's stack handling: its Wasm object expects a global stack pointer, incompatible with
the [WASIp3 stack ABI](https://doc.rust-lang.org/rustc/platform-support/wasm32-wasip3.html).
An isolated parser patch enabled actual WASIp3 CLI execution, but it has not been
adopted into this dependency pin. That experiment is not an inference requirement.
The CLI qualifications do not establish an advice-specific lo-spec guest or
Pipelinr's production component ABI.

These checks establish execution and contract behavior, not detection accuracy,
calibrated maliciousness scores or a CPU/GPU performance comparison. Small and
large are different models, and repeated inference may change scores; replay
uses the retained response. GNAP enforcement, training, SDM 0.3, relational/anomaly
models, automatic pivots and changing deterministic decisions remain outside this
implementation.
