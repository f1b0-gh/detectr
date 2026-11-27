---
type: reference
title: Agentic triage
description: Execute optional finite triage policies only through the mandatory WASI 0.3 boundary.
status: stable
---

# Agentic triage

Agentic triage is optional. When enabled, Detectr's finite triage adapter **only
runs WASI 0.3 command components**. It refuses native executables, core Wasm,
WASI 0.2 components, missing runtimes and invalid artifacts. There is no fallback.
RSigma remains native. Kumo CPU/GPU inference runs in the separate model adapter.

The maintained entry point is `adapters/triage/host.py` (Python standard library,
Linux). The reference Rust policy in `triage-guest` requests Kumo advice once for
nonempty candidates, then completes when advice is scored or unavailable. With
no candidates it completes immediately. It preserves every candidate and emits
no dismissal, incident decision or response command. This is a small executable
policy and sandbox boundary, not a general autonomous investigation agent.

## Configuration

This switch controls **agentic execution**, separately from the existing
[advice configuration](advice.md) (`detectr.advice-config/1` or `/2`) controlling
numerical advice preparation:

```json
{"format":"detectr.triage-config/1","enabled":false}
```

Disabled execution loads no task, component, runtime or model. To enable it,
provision and independently accept a component and tools, then use this closed
configuration (replace paths and digest placeholders):

```json
{
  "format": "detectr.triage-config/1",
  "enabled": true,
  "component": {"path": "/provisioned/triage.wasm", "sha256": "<accepted component SHA256>"},
  "runtime": {"path": "/provisioned/wasmtime", "sha256": "<accepted executable SHA256>"},
  "inspector": {"path": "/provisioned/wasm-tools", "sha256": "<accepted executable SHA256>"},
  "limits": {"fuel": 100000000, "memory_bytes": 67108864, "timeout_ms": 30000}
}
```

Both tools are trusted native host tools. Qualification uses Wasmtime 50.0.2 and
wasm-tools 1.263.0; different binaries need deployment qualification. The adapter
checks their exact accepted digests, snapshots the bytes privately, and invokes
no shell. It accepts only a component exporting `wasi:cli/run@0.3.0` with admitted
WASI 0.3 imports, using wasm-tools to inspect the actual interface and structurally check the binary
against the admitted world. Type-only packages and hidden non-WIT imports fail. Merely enabling
Wasmtime's p3 flag would also allow older components, so is insufficient.

```sh
python3 adapters/triage/host.py \
  --config triage-config.json --config-sha256 "$ACCEPTED_CONFIG_SHA256" \
  --task triage-task.json --task-sha256 "$ACCEPTED_TASK_SHA256" \
  --scratch-parent /tmp/detectr/my-owned-run
```

The scratch parent must already exist, belong to the caller, have no symlink
ancestors, and every directory from `/tmp/detectr` down must belong to the caller
and prohibit group/other writes. Each call creates a private child and
removes it on success or failure. Provisioning and scheduling remain external.
Do not use the native guest test executable as a production invocation path.

## One finite step

The accepting host constructs and pins `detectr.triage-step/1` from an admitted
advice request. Candidate IDs must equal that request's ordered IDs:

```json
{
  "format": "detectr.triage-step/1",
  "request_sha256": "<accepted advice-request SHA256>",
  "candidate_ids": ["<candidate SHA256>"],
  "advice_status": "pending",
  "advice_result_sha256": null
}
```

After native `advice-check` validates a model response, the host may submit a new
step with `advice_status: "scored"` and the exact retained **advice-result** digest.
An accepted `advice-unavailable` result instead uses `"unavailable"`. A digest
alone cannot prove either status; constructing and accepting these steps is a
trusted host responsibility. The guest receives references, not raw logs, model
weights, credentials or model scores. A more elaborate policy/input contract
requires separate review and qualification.

The adapter returns `detectr.triage-result/1`, retaining configuration, task,
component and proposal digests and `sandbox: "wasi-0.3"`. The proposal digest hashes
UTF-8 JSON with lexicographically sorted keys, no extra whitespace and unescaped
Unicode (`json.dumps(..., sort_keys=True, separators=(',', ':'), ensure_ascii=False)`).
It can be recomputed from the retained nested proposal. The nested proposal
preserves the request and all ordered candidate IDs. Only two actions are allowed:

- `request_advice`: permitted only for pending, nonempty candidates; requests the
  already admitted Kumo request, with no guest-selected endpoint or arguments.
- `complete`: ends advisory work. It does not establish that a finding is benign.

`execution_authorized` is always false. The adapter executes no proposed tool.
The orchestrator must authorize dispatch, retain responses, deduplicate/reject
replayed consultations and govern total workflow budgets. Each invocation is
finite and stateless; rerunning a pending task is not another authorization.
The task/configuration digests bind integrity, not authenticity or attestation.

Operational failures return exit status 2 with a stable `detectr.triage-error/1`
code on stderr and no successful stdout. The host handles retries or records
unavailable advice while preserving native findings. The library preserves
underlying I/O/process errors as exception causes.

## Enforced isolation and limits

The guest has stdin/stdout/stderr only: no directory preopens, environment
inheritance, network access, DNS, HTTP, native tool execution or credentials.
WASI clocks remain available. Guest filesystem/socket APIs, if imported, cannot
access host files or network. Tool proposals cross a validated data boundary.
Sandboxing reduces the authority of agent code and untrusted inputs; it does not
make a model's conclusions trustworthy.

| Resource | Limit |
| --- | --- |
| Task / configuration | 64 KiB / 16 KiB; JSON depth 16; duplicate keys rejected |
| Candidates | 128 distinct ordered IDs |
| Component / each provisioned executable | 8 MiB / 128 MiB |
| Combined subprocess stdout + stderr | 64 KiB per invocation |
| Fuel | Explicit 1–100,000,000 |
| Guest linear memory | One memory, explicit 64 KiB–128 MiB |
| Execution wall time | Explicit 100–30,000 ms; includes inspection and compilation after provisioning snapshots |
| Runtime resources | 128 WASI resources, 256 component handles, 8 tables, 16,384 elements/table, 32 instances |

The wall deadline kills and reaps the process group, including a guest stalled
on stdin or a WASI wait. Compilation caching is disabled. These are guest/process
limits, **not** a total host RSS or disk quota. Deployment still supplies OS-level
limits for the trusted interpreter/compiler and secure artifact provisioning.
WASI 0.3 support in this runtime remains experimental; retain the qualified tool
pair and repeat the tests before upgrading.

## Build and qualification

The guest has its own lockfile and depends only on Serde/JSON and typed errors;
it does not depend on Detectr or RSigma. Use an owned `/tmp/detectr/<run>` for
build outputs. The qualified WASIp3 compiler is `nightly-2026-10-29`, with its
`wasm32-wasip3` standard library provisioned:

```sh
RUSTC="$(rustup which --toolchain nightly-2026-10-29 rustc)" \
  cargo build --locked --release --target wasm32-wasip3 \
  --manifest-path triage-guest/Cargo.toml --bins --examples
cargo test --locked --manifest-path triage-guest/Cargo.toml
cargo clippy --locked --manifest-path triage-guest/Cargo.toml --all-targets --no-deps -- -D warnings
python3 -m unittest discover -s adapters/triage/tests -v
```

Set `CARGO_TARGET_DIR` before building. For actual sandbox tests, set these four
absolute paths before the Python command; otherwise those tests explicitly skip:

```sh
export DETECTR_TRIAGE_COMPONENT="$CARGO_TARGET_DIR/wasm32-wasip3/release/detectr-triage-guest.wasm"
export DETECTR_TRIAGE_PROBE="$CARGO_TARGET_DIR/wasm32-wasip3/release/examples/sandbox-probe.wasm"
export DETECTR_TRIAGE_RUNTIME=/provisioned/wasmtime
export DETECTR_TRIAGE_INSPECTOR=/provisioned/wasm-tools
```

The adversarial probe is a test artifact, never a deployed policy. The live suite
checks successful proposals, zero candidates, denied filesystem/environment/TCP,
fuel/memory/output/deadline failures, altered pins, missing tools, malformed
proposals, and core-Wasm/WASIp2 refusal. It does not measure model accuracy or run
CPU/GPU inference again. Keep compact evidence and delete owned build artifacts.
