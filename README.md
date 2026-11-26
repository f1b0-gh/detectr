# Detectr

Detectr turns a Sigma match into a traceable assessment: which event matched,
which facts are needed to interpret it, whether those facts are still applicable,
and what a reviewed policy permits concluding. It is a finite Rust worker built
on the maintained RSigma and RSigma-Antalya crates. Each invocation handles a
bounded task; Pipelinr, the pipeline orchestrator, coordinates recurring work.

For example, a rule can flag a process accessing LSASS. Interpreting that signal
may require the process's actual binary, the asset's criticality, the binary's
approved use and authorization for this particular activity. Detectr makes those
requirements explicit and retains the supporting evidence. Missing context stays
unknown; a familiar process name or a model score cannot clear the finding.

| Your need | Starting point |
| --- | --- |
| Parse Sigma and convert it into queries for an existing backend | [pySigma](https://github.com/SigmaHQ/pySigma), with its backend and processing-pipeline ecosystem. |
| Evaluate Sigma in Rust, correlate events, or use a standalone detection toolkit | [RSigma](https://github.com/timescale/rsigma), which already provides matching, correlation, conversion, authoring tools and a streaming runtime. |
| Combine detection with explicit evidence requirements, scoped decisions and replayable task results in Pipelinr | Detectr, reusing RSigma for the detection engine. |

Use RSigma or pySigma directly when their scope meets your needs. Detectr's
additional layer packages rules with evidence checks, reviewed policies,
[analyst guides](docs/guidance.md) and executable [lo-spec examples](docs/specifications.md).
It keeps input versions, event identities and uncertainty explicit across
detection and assessment. It does not replace Sigma or introduce another scheduler.

**Enrichment is requested for a particular detection.** A package declares which
facts a matched rule needs, their sources, the event fields identifying their
subjects and a maximum age. The [LSASS package](examples/authoring/lsass/detection.yml)
shows this in editable YAML. Processing follows these steps:

1. **Detectr identifies the missing facts.** An assessment returns
   `needs_evidence` with requests naming the tenant, subject, fact type, source,
   event time, evaluation cutoff and age limit.
2. **The host supplies evidence.** Pipelinr owns acquisition, retries and refresh.
   Enrichr resolves requests against bounded, versioned local snapshots. Provider
   adapters would supply slices of a CMDB, CTI source or other evidence store.
3. **Detectr checks applicability.** Facts must concern the requested subject,
   apply at the event's time and be fresh at the evaluation cutoff. Stale,
   conflicting or unavailable evidence remains explicit.
4. **Detectr reassesses.** It requests further evidence, reports uncertainty or
   escalates. A dismissal requires a separately reviewed
   [guarded policy](docs/decisions.md) and all its evidence obligations.

The [process-to-binary pivot](docs/investigation.md) is one concrete continuation:
resolve the exact process instance first, then use its validated hash to request
binary reputation. It does not enrich every field of every log.

Validity belongs to the assertion and its source. IP context may need a short
lifetime; a stable file hash does not make its reputation permanent. Enrichr
reports a reuse deadline; Pipelinr decides when to refresh. Reading cached evidence
does not reset its age, and replay uses the originally accepted evidence versions.
Today, Enrichr implements local snapshot resolution, **not provider API clients,
a persistent provider cache or automatic refresh**. Large sources such as
VirusTotal must be queried or reduced upstream; the resolver does not load their
entire databases.

**Kumo is optional model advice.** Here, Kumo means **Kumo Tabular**, the pretrained
model available through NVIDIA's
[Structured Data Models library](https://github.com/NVIDIA/structured-data-models).
It predicts labels for structured rows using labelled examples as context; this
is a tabular prediction API rather than a chat-agent interface. NVIDIA's
[quickstart](https://docs.nvidia.com/sdgm/structured-data-models/quickstart)
illustrates classification without training a new model.

Detectr currently converts matched process events into eight numerical features,
such as command-line length and executable-category flags, and validates returned
class scores. A separate Python/PyTorch process or service performs inference on
CPU or GPU. The intended use is analyst triage or prioritization; scores cannot
suppress findings, satisfy evidence requirements or authorize a response.
Enrichment supplies source assertions; Kumo supplies predictions.
CPU/small and GPU/large integration have been tested, but cyber detection accuracy
and calibrated maliciousness scores are not established. See [process advice](docs/advice.md).

**Kumo does not require WASI 0.3.** Native Rust is the default execution choice.
WASI, the WebAssembly System Interface, is an optional way to run the Rust
preparation/validation logic with restricted access and resource budgets.
Python/PyTorch and GPU computation stay outside that component. WASIp2 CLI
execution has been qualified; WASIp3 was an isolated portability experiment, not
a prerequisite for triage.

The current `advice-prepare` command still runs Sigma on its supplied package and
batch, which is why testing the complete CLI in WASI also involved RSigma.
Consuming already-produced findings without rerunning Sigma remains planned.
Production model dispatch, GNAP authorization enforcement and cyber-model training
are not implemented here. Ordinary detection works without Kumo, Python or a GPU.

The rest of the worker fits into the same boundaries:

| Area | Available behavior |
| --- | --- |
| Detection | Stateless matching, ordered [streaming checkpoints](docs/streaming.md), and [SQL](docs/sql.md) over sealed hot sources or pinned Iceberg snapshots, including supported [correlations](docs/sql-evidence.md). |
| Direct CTI alerting | [IOC matching](docs/cti.md) for hashes, IPs/prefixes, exact domains and scoped endpoints; alerts do not wait for enrichment. |
| Data contracts | [Normalizr projection](docs/projection.md), [source coverage checks](docs/coverage.md), and normalized/raw [publication plans](docs/storage.md). The deployment defines physical tables and partitions; the host commits writes. |
| Authoring | [YAML packages](docs/authoring.md), Markdown expertise and executable examples alongside standard Sigma rules. |

Pipelinr owns scheduling, retries, artifact custody, replay and delivery.
[Streaming and SQL](docs/execution-modes.md) are explicit choices for local autonomy
or central analysis; Detectr does not silently switch engines. Inputs/results are
bounded, and successful zero-match receipts remain distinct from failures.
A completed query does not prove that every source log arrived. Detectr runs no
resident daemon, live-feed scheduler or incident store.

To try the CLI, provision the pinned Rust toolchain and sibling dependencies in
[Cargo.toml](Cargo.toml). Set `CARGO_TARGET_DIR` to an owned, nonsymlink directory
under `/tmp/detectr/`; see [maintenance](docs/maintenance.md).

```sh
cargo run --locked --no-default-features -- capabilities
cargo run --locked --no-default-features -- match examples/sigma-package.json examples/sigma-batch.json
cargo run --locked --no-default-features -- match-iocs examples/ioc-package.json examples/ioc-snapshot.json examples/ioc-batch.json
```

Successful worker commands write JSON to stdout; errors use stderr and a nonzero
exit code. The default build additionally enables `authoring` and `sql`.
`detectr check SOURCE` validates editable packages; `detectr build SOURCE OUTPUT`
builds them. `detectr plan-sql PACKAGE SOURCE` prepares a query plan; the separate
`publication-plan` binary prepares storage rows. Neither dispatches or commits
remote work.

Designs and execution evidence live in gitignored `local/`; `docs/` describes
implemented behavior.
