---
type: reference
title: Kumo inference worker
description: Run a finite native model service with accepted local weights and deployment identity.
status: stable
---

# Optional Kumo worker

This native inference service does not execute agent tools. Agentic callers use
the mandatory [WASI 0.3 triage boundary](../../docs/agentic-triage.md); CPU/GPU
model execution stays outside that guest.

`worker.py` consumes one `detectr.advice-wire/2` JSON document from stdin and
returns one `detectr.advice-response/2` document on stdout. The response binds
the request SHA, admitted profile SHA, model revision and ordered candidate IDs.
Its `result` contains classification columns, probabilities, row count, elapsed
inference milliseconds, device and model size. Detectr must still validate and
retain the exact response. Scores remain advice; they do not alter Sigma findings.

```sh
python3 adapters/kumo/worker.py \
  --manifest /provisioned/kumo-deployment.json \
  --manifest-sha256 "$ACCEPTED_DEPLOYMENT_SHA256" \
  < wire.json > response.json
```

Inference estimator settings come from the prepared request, now selectable in
Detectr’s [v2 advice configuration](../../examples/advice/config.json). The
worker does not override them with deployment settings; the existing 1–32
estimator bound still applies. See [advice preparation](../../docs/advice.md).

Use a trusted, independently retained SHA for the exact manifest bytes. The
worker checks its closed schema before loading assets. The manifest fields are:

| Field | Meaning |
| --- | --- |
| `format` | `detectr.kumo-deployment/1` |
| `resource_server` | Accepted logical deployment identity, matched to wire |
| `profile_sha256` | Accepted Detectr model profile digest, matched to wire |
| `model_revision` | Operator-accepted checkpoint revision, matched to wire |
| `device`, `model_size` | Explicit `cpu` or `cuda`; `small`, `medium` or `large` |
| `checkpoint` | Object with absolute local `path`, exact `bytes`, lowercase `sha256` |
| `software` | Object with exact `python` version and complete `distributions` name/version map |
| `threads`, `interop_threads` | Explicit PyTorch CPU thread counts, each 1–64 |

`software.distributions` must enumerate **every installed distribution**, including
transitive dependencies. Names use lowercase with each run of `-`, `_` or `.`
normalized to `-`. Values come from distribution metadata, not module version
strings: the `sdm` import belongs to `structured-data-models`, and a Torch module
version may include a CUDA suffix absent from its distribution version. Missing,
extra, duplicate or changed distributions fail. Python must equal
`platform.python_version()`. SDM support currently requires
`structured-data-models==0.2.1`; other versions need explicit adapter qualification.
The fixture manifest in `tests/fixtures/deployment.json` illustrates the schema;
its checkpoint is deliberately not a model and its abbreviated environment is
only for injected-engine tests. It is not a production deployment lock.

Provision the Python environment, model checkpoint and accepted manifest outside
this worker. Review package archives, their hashes and advisories before accepting
a deployment. This adapter adds no Rust dependencies, installs nothing and has
no download path. No requirements file purports to lock a deployment: exact
versions detect metadata drift but do not verify installed package contents or
establish a reproducible environment. Host provisioning owns that evidence.

The worker hashes the local checkpoint through the same open descriptor passed
to `torch.load(..., weights_only=True)`. It creates `KumoTabular` with
`pretrained=False`, loads the classification state strictly, and verifies all
model parameters and buffers are on the requested device. CUDA selects visible
device zero; the host controls GPU visibility. An unavailable CUDA device fails
without CPU fallback. The accepted revision is an operator binding to the file
digest, not a fact inferred from weight contents. Keep model files immutable
during execution. Numerical feature types are explicit, including all-null
columns; missing observations remain null.

Limits are 2 MiB wire input, 128 KiB manifest, nesting depth 16, 512 historical
rows, 128 candidate rows, 2–16 classes, 1–32 estimators, 1 GiB checkpoint and
1 MiB response. The eight `process_summary_v1` features follow Detectr's closed
shape, ranges and missingness checks. Responses are validated before any stdout
write. SDK stdout/stderr is suppressed so it cannot corrupt protocol output.
Exit status 2 emits a short `detectr.kumo-error/1` diagnostic on stderr, preserving
bounded cause type names; no successful response is emitted for a failed run.
`no_candidates` input is refused before model access: the host should skip it.

Pipelinr owns authorization, endpoint selection, checkpoint custody, timeouts,
process cancellation, memory/CPU/GPU budgets, retries and replay. Run this finite
worker with those external limits and network isolation. PyTorch also requires
writable private scratch during import even when weights are read-only; the
host must provision and bound that scratch space. Offline Hugging Face flags
provide defense in depth; they are not a network sandbox. There is no
listener, scheduler, GNAP enforcement or model attestation here. Pinning does
not ensure deterministic scores across invocations; replay uses retained bytes.

Run the independent standard-library contract suite without installing models:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s adapters/kumo/tests -v
```

These tests inject inference at the optional dependency boundary. Actual CPU/GPU
execution requires separately provisioned assets and its own qualification.

The qualified inference profiles are CPU/small and CUDA/large with SDM 0.2.1.
This is integration qualification, not evidence of cyber detection accuracy,
calibration or throughput. Changes to the model, software or deployment require
separate qualification; version 0.3 is not silently substituted for the pinned SDK.
