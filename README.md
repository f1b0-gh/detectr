# Detectr

Detectr is a finite Rust worker for **detection and evidence-backed assessment**.
It matches and correlates events, identifies the facts needed to interpret a
finding, and checks what a reviewed policy permits concluding.

[RSigma](https://github.com/timescale/rsigma) supplies the detection engine;
[pySigma](https://github.com/SigmaHQ/pySigma) converts Sigma rules into backend
queries. Detectr adds detection-specific evidence requirements, reviewed decisions,
analyst guidance and replayable results with explicit uncertainty.

For example, an LSASS-access match may need process provenance, asset criticality
and authorization for that activity. Detectr requests that evidence and checks
its applicability. Missing evidence stays unknown; a familiar executable name or
low model score cannot dismiss the finding.

Use this main revision for the worker and its finding contract. To try matching before configuring a database or model, start with the local Sigma example below. [detectr source, `14a0e0a2`](https://github.com/f1b0-gh/detectr/tree/14a0e0a2f5a6c8c50549ed8929a505eacb6e36c8)

| Capability | Guide |
| --- | --- |
| Finite streaming and SQL detection over hot/Iceberg sources | [Execution choices](docs/execution-modes.md) |
| Direct IOC alerts on incoming events | [CTI matching](docs/cti.md) |
| Targeted evidence requests, freshness checks and investigation pivots | [Investigation](docs/investigation.md) |
| Evidence-backed escalation and dismissal policies | [Guarded decisions](docs/decisions.md) |
| Sigma packages, analyst expertise and executable examples | [Authoring](docs/authoring.md), [guides](docs/guidance.md), [lo-spec](docs/specifications.md) |
| Normalized/raw data contracts and source coverage checks | [Projection](docs/projection.md), [storage](docs/storage.md), [coverage](docs/coverage.md) |

[All documentation](docs/README.md) covers the current components, formats and commands.

**Enrichment follows the detection.** Packages declare the facts, subjects,
sources and maximum ages they need. Detectr requests missing evidence, validates
returned facts against subject, provenance, event time and freshness, then
reassesses. Stale or conflicting evidence remains explicit. A process-to-binary
pivot can establish a hash before requesting its reputation. This avoids enriching
every field of every log.

**Optional Kumo advice.** Kumo Tabular, from NVIDIA's
[Structured Data Models](https://github.com/NVIDIA/structured-data-models), predicts
labels for table rows using labelled examples. Detectr prepares numerical process
features from retained matches and validates scores bound to the exact request
and model profile. Predictions remain advisory; cyber
detection accuracy is not yet qualified.

Enable or disable preparation per task:

```json
{"format":"detectr.advice-config/1","enabled":false}
```

Pass this to `advice-prepare --config CONFIG CONFIG_SHA ...`. Disabled preparation
loads no model inputs; enabled preparation requires an accepted profile and
context. The profile selects CPU/GPU and model revision. The optional
[Kumo worker](adapters/kumo/README.md) loads verified local weights. See
[advice commands](docs/advice.md), including preparation from existing receipts.

For optional sandboxed triage, pass the admitted advice request to `alertr triage`. Alertr runs the WASI 0.3 policy and validates its proposal. [Alertr triage guide](https://github.com/f1b0-gh/alertr/blob/main/docs/triage.md)

## Integrations

Pipelinr orchestrates tasks and delivery; Enrichr resolves requested facts from
bounded snapshots. The optional Kumo worker performs CPU/GPU inference.
Pipelinr still needs task wiring, authorized dispatch and retained-response replay
for that worker.

## Try it

Provision the pinned Rust toolchain and sibling dependencies in
[Cargo.toml](Cargo.toml). Set `CARGO_TARGET_DIR` to an owned build directory under
`/tmp/detectr/`; see [maintenance](docs/maintenance.md).

```sh
cargo run --locked --no-default-features -- capabilities
cargo run --locked --no-default-features -- match examples/sigma-package.json examples/sigma-batch.json
```

Planners can enable `sql-admission` to inspect SQL packages and validate their
correlation profile. This feature adds no dependencies. The `sql` feature
includes admission and adds Antalya query preparation and execution. Package
inspection reports the status of each admitted detection and correlation.

The default build also enables `authoring`, `sql` and `publication`. Results are bounded JSON;
errors return a nonzero exit code. Successful zero-match results remain distinct
from failures and source completeness. Designs and execution evidence stay in
ignored `local/`; `docs/` describes implemented behavior.

For file-driven Kumo settings and a generated, deliberately skewed GUIDE-shaped
request-preparation sample, see [the GUIDE example](examples/guide/README.md).

Governed native site exceptions use the [registry consumer](docs/registry.md),
including Normalizr v4 projection, observe/enforce and bounded leases.

[Rust crate reference](docs/rust-crates.md)
