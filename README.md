# Detectr

Detectr is a finite Rust detection worker built on the maintained RSigma and
RSigma-Antalya crates. It combines standard Sigma detection and direct IOC
alerting with optional, detection-specific evidence assessment, analyst guidance
and model advice.

Pipelinr orchestrates tasks, scheduling, retries, artifact custody, replay and
delivery. Normalizr supplies normalized events; Enrichr resolves requested facts
from admitted snapshots. Detectr validates their meaning for the detection. It
does not run a resident daemon, manage live feeds or own an incident store.

| Capability | Implemented scope |
| --- | --- |
| Sigma detection | Stateless batches, bounded correlations and ordered [streaming checkpoints](docs/streaming.md), using ordinary Sigma rules. |
| SQL detection | Plans and verified result handling through RSigma-Antalya, over sealed hot sources and pinned Iceberg snapshots. The host executes queries; see [SQL](docs/sql.md), [correlation evidence](docs/sql-evidence.md) and [execution choices](docs/execution-modes.md). |
| CTI alerts | Match hashes, IP addresses/prefixes, exact domains and scoped endpoints against bounded, versioned IOC snapshots. Alerts do not wait for enrichment; see [CTI matching](docs/cti.md). |
| Evidence and decisions | Request only context relevant to a detection, preserve uncertainty, and apply explicit [guarded policies](docs/decisions.md). Includes a bounded [process-to-binary investigation](docs/investigation.md). |
| Rule authoring and expertise | Packages combine Sigma YAML, Markdown [analyst guides](docs/guidance.md) and optional executable [lo-spec examples](docs/specifications.md). See [authoring](docs/authoring.md). |
| Input and storage contracts | Explicit [Normalizr projection](docs/projection.md), [source coverage](docs/coverage.md), and normalized/raw [publication plans](docs/storage.md). Deployment contracts define physical tables and partitions; the host commits writes. |
| Optional Kumo advice | Prepare bounded process-classification requests and validate external CPU/GPU responses. Advice cannot suppress a finding or authorize a deterministic decision; see [process advice](docs/advice.md). |

Streaming and SQL are explicit execution modes, selected for each package. A
probe can process finite streaming steps for local autonomy; central tasks can
evaluate retained windows and snapshots. Pipelinr selects the active routes.
Detectr does not silently switch engines or assume their correlation results are
interchangeable.

Inputs and results are bounded. Receipts retain occurrence identities and input
pins; missing evidence, stale intelligence and incomplete coverage remain
explicit. A successful zero-match receipt is distinct from failure, and neither
a match nor a no-hit result proves maliciousness or benignness. Source trust,
completeness and delivery acceptance remain separate contracts.

Kumo is optional and runs outside Detectr; ordinary detection needs no model,
Python or GPU. Advice preparation/validation can run natively; WASI is an optional
execution choice, not a Kumo requirement. The current preparation still evaluates
the supplied Sigma package and batch. Production model dispatch, GNAP enforcement
and training are not implemented in this worker.

To try the CLI, provision the pinned Rust toolchain and sibling dependencies
listed in [Cargo.toml](Cargo.toml), including the maintained RSigma checkout.
Use an owned, nonsymlink build directory under `/tmp/detectr/` via
`CARGO_TARGET_DIR`; see [build and validation instructions](docs/maintenance.md).

```sh
cargo run --locked --no-default-features -- capabilities
cargo run --locked --no-default-features -- match examples/sigma-package.json examples/sigma-batch.json
cargo run --locked --no-default-features -- match-iocs examples/ioc-package.json examples/ioc-snapshot.json examples/ioc-batch.json
```

Successful worker commands write one JSON result to stdout. Errors use stderr
and a nonzero exit code. A successful result is not a delivery acknowledgement.

The default build also enables `authoring` and `sql`. Use `detectr check SOURCE`
to validate editable rules, `detectr build SOURCE OUTPUT` to create a package,
and `detectr inspect PACKAGE` to inspect its requirements. Start with the
[LSASS package](examples/authoring/lsass/); declared lo-spec bundles require an
explicit verifier. `detectr plan-sql PACKAGE SOURCE` prepares a plan without
executing it. The separate `publication-plan` binary prepares storage rows without
publishing them.

The [maintenance guide](docs/maintenance.md) covers module boundaries, build
profiles, tests and cleanup. Designs, experiments and execution evidence live in
gitignored `local/`; `docs/` describes implemented behavior.
