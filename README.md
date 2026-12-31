# Detectr

A Windows log shows that someone ran `whoami` to check which account they were using. An administrator and an intruder can run the same command. Detectr records the rule match separately from the evidence needed to decide what to do about it. In this example, the analyst also needs to know how important the machine is.

Detectr is a Rust worker that processes one bounded task at a time. [RSigma](https://github.com/timescale/rsigma) supplies the detection engine. [pySigma](https://github.com/SigmaHQ/pySigma) converts Sigma rules into backend queries. Choose Detectr when you also need a record of which events matched, which facts are missing and what a reviewed policy allows an analyst to conclude.

[Architecture](ARCHITECTURE.md) · [Rust crates](docs/rust-crates.md) · [Guides](docs/README.md) · [Apache License 2.0](LICENSE)

## Try it

**The worker requires private source access.** Even the core build uses
Enrichr and its LO JSON parser. Cargo also resolves the private YAML path
in the manifest when optional features are disabled. See the [checkout
layout](docs/maintenance.md#build-inputs) before starting. The [finding
contract](finding-contract/Cargo.toml) can be tested independently.

From the Detectr root with Rust 1.101.0, Git and Python 3.11 or later, prepare
the private inputs in `../detectr-inputs/` and public dependencies in
`local/dependencies/`. Existing checkouts are preserved.

```sh
python3 scripts/prepare-private.py
python3 scripts/prepare-dependencies.py
```

With a private [build directory](docs/maintenance.md#build-inputs) configured,
run the first match.

```sh
cargo run --locked --no-default-features -- capabilities
cargo run --locked --no-default-features -- match examples/sigma-package.json examples/sigma-batch.json
```

The [rule](examples/sigma-package.json) looks for `whoami` anywhere in the
command line of a Windows process creation event. The [batch](examples/sigma-batch.json)
contains `cmd /c whoami`. Look for `processed` equal to `1` and one entry in
`matches` pairing rule `whoami` with `event-1`. The [receipt](src/matching.rs)
identifies the package and batch by digest. The separate assessment step
can ask the asset inventory about `asset-1`. See [how assessment requests evidence](docs/investigation.md).

An empty `matches` array can be a successful result for the supplied events.
It says nothing about logs missing from that batch. Errors return a nonzero
exit code. The default build adds `authoring`, `sql`, `publication`, `registry` and `ursus`.
Planners can use `sql-admission` to validate SQL packages and inspect rule
status without compiling the query runner.
Try the same rule on [a Parquet snapshot with Ursus](docs/ursus.md).

## From a match to a decision

Access to the Windows authentication process (`lsass.exe`) may require
evidence of where the accessing program came from, the machine's importance
and authorization for the activity. Missing evidence stays unknown. A familiar
executable name or low model score cannot dismiss the finding.

For an end-to-end example using a live log, [capture a Git archive
event](docs/decisions.md#try-a-live-git-log) from this checkout. The command
uses an expired example policy to show why the match still escalates.

| Capability | Guide |
| --- | --- |
| Finite streaming and SQL detection over hot/Iceberg sources | [Execution choices](docs/execution-modes.md) |
| Governed native site exceptions and bounded leases | [Registry](docs/registry.md) |
| Direct IOC alerts on incoming events | [CTI matching](docs/cti.md) |
| Targeted evidence requests, freshness checks and investigation pivots | [Investigation](docs/investigation.md) |
| Evaluate a policy with `detectr decide` | [Guarded decisions](docs/decisions.md) |
| Sigma packages, analyst expertise and executable examples | [Authoring](docs/authoring.md), [guides](docs/guidance.md), [lo-spec](docs/specifications.md) |
| Normalized/raw data contracts and source coverage checks | [Projection](docs/projection.md), [storage](docs/storage.md), [coverage](docs/coverage.md) |

[All documentation](docs/README.md) covers the current components, formats and commands.

**Enrichment follows the detection.** Packages declare the facts, subjects,
sources and maximum ages they need. Detectr requests missing evidence, validates
returned facts against subject, provenance, event time and freshness, then
reassesses. Stale or conflicting evidence remains explicit. A process-to-binary
pivot can establish a hash before requesting its reputation. This avoids enriching
every field of every log.

**Optional process advice.** Detectr can prepare numerical features from retained
process matches and validate an external service's scores against the accepted
request and model profile. The native finding is available before any advice.

This task configuration disables preparation.

```json
{"format":"detectr.advice-config/1","enabled":false}
```

Pass this to `advice-prepare --config CONFIG CONFIG_SHA ...`. Enabled preparation
requires an accepted profile and context. See the [advice commands](docs/advice.md)
for preparation from existing receipts, response validation and publication.

## Integrations

Pipelinr coordinates tasks, retains their inputs and can hand Detectr's
findings to [Alertr](https://github.com/f1b0-gh/alertr). Alertr verifies the
source evidence, runs enabled triage capabilities and publishes alerts to
PostgreSQL for Lookout or to Elasticsearch. Enrichr resolves requested facts
from bounded snapshots.

Designs and execution evidence stay in the ignored `local/` directory.
The guides in `docs/` describe implemented behavior.
