# Detectr

Detectr adds **evidence-backed assessment** to Sigma detection: what matched,
which facts are needed to interpret it, whether they are applicable, and what a
reviewed policy permits concluding. It reuses RSigma and RSigma-Antalya as a
finite Rust worker; Pipelinr orchestrates tasks, retries, refresh and delivery.

| Need | Use |
| --- | --- |
| Convert Sigma rules into backend queries | [pySigma](https://github.com/SigmaHQ/pySigma). |
| Match and correlate events, or run a standalone Sigma toolkit | [RSigma](https://github.com/timescale/rsigma). |
| Add detection-specific evidence, reviewed decisions and replayable task results within Pipelinr | Detectr, built on RSigma. |

For example, an LSASS-access match may need process provenance, asset criticality,
binary approval and authorization for that specific activity. Detectr declares
those requirements alongside the rule. Missing evidence stays unknown; a familiar
executable name or low model score cannot dismiss the finding.

**Enrichment follows the detection.** Packages declare the facts, subjects,
sources and maximum ages they need:

1. Detectr returns precise requests for missing evidence.
2. Pipelinr supplies versioned snapshots; Enrichr resolves the requested facts.
3. Detectr checks subject, provenance, event-time applicability, freshness and
   conflicts, then requests more evidence, escalates or reports uncertainty.
   Dismissal requires an explicit [reviewed policy](docs/decisions.md).

A [process-to-binary pivot](docs/investigation.md) can establish the binary hash
before requesting its reputation. This avoids enriching every field of every log.
IP context and hash reputation can have different validity periods; cached reads
do not renew them. Pipelinr owns refresh scheduling.

Today, Enrichr resolves **bounded local snapshots**. CMDB/CTI provider clients,
persistent provider caches and automatic refresh are not implemented. Large sources
such as VirusTotal must supply selected data upstream.

**Kumo provides optional predictions.** Detectr uses **Kumo Tabular** from NVIDIA's
[Structured Data Models](https://github.com/NVIDIA/structured-data-models): a
pretrained model that predicts labels for table rows using labelled examples.
Detectr prepares numerical process features and validates class scores; an
external Python/PyTorch service performs CPU/GPU inference. Enrichment supplies
source assertions; Kumo supplies advisory predictions. Integration has been tested;
cyber detection accuracy remains unqualified.

**Pipelinr controls whether Kumo is enabled**, using a per-task Detectr config:

```json
{"format":"detectr.advice-config/1","enabled":false}
```

Pass it to `advice-prepare --config CONFIG CONFIG_SHA ...`. Disabled preparation
returns `disabled` without loading model inputs; enabled preparation uses the
accepted profile and context. The profile selects CPU/GPU and model revision.
Pipelinr's production dispatch wiring remains to be implemented; Detectr never
calls inference itself. See [advice configuration and commands](docs/advice.md).

**WASI 0.3 is the selected sandbox target.** Sandboxing is good practice for
triage preparation and response validation: grant only required file access,
withhold network access and credentials, and enforce memory and execution budgets.
This limits the impact of faulty logic or hostile inputs on the host.
[Wasmtime's security model](https://docs.wasmtime.dev/security.html) explains
these boundaries. CPU/GPU inference stays outside this sandbox and needs its own
isolation; native Rust execution remains available.

Actual WASI 0.3 execution has been tested with an isolated dependency fix;
production integration remains pending. The current preparation command also
evaluates Sigma. Consuming existing findings without rerunning it remains planned.

| Other capabilities | Guide |
| --- | --- |
| Finite streaming and SQL over hot/Iceberg sources | [Execution choices](docs/execution-modes.md), [streaming](docs/streaming.md), [SQL](docs/sql.md) |
| Direct IOC alerts, independent of enrichment | [CTI matching](docs/cti.md) |
| Normalized/raw data handoff and coverage checks | [Projection](docs/projection.md), [publication](docs/storage.md), [coverage](docs/coverage.md) |
| Sigma packages, analyst expertise and executable examples | [Authoring](docs/authoring.md), [guides](docs/guidance.md), [lo-spec](docs/specifications.md) |

To try Detectr, provision the pinned Rust toolchain and sibling dependencies in
[Cargo.toml](Cargo.toml). Use an owned build directory under `/tmp/detectr/`
via `CARGO_TARGET_DIR`; see [maintenance](docs/maintenance.md).

```sh
cargo run --locked --no-default-features -- capabilities
cargo run --locked --no-default-features -- match examples/sigma-package.json examples/sigma-batch.json
```

The default build also enables `authoring` and `sql`. Results are bounded JSON;
errors return a nonzero exit code. Successful zero-match results remain distinct
from failures, source completeness and delivery acceptance. Detectr owns no
resident daemon or incident store. Designs and execution evidence stay in ignored
`local/`; `docs/` describes implemented behavior.
