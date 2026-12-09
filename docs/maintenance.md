---
type: reference
title: Maintenance and validation
description: Build and inspect Detectr components and run checks appropriate to a change.
status: stable
---

# Maintaining Detectr

The native `detectr` crate is the finite detection worker. Its companion
`spec-guest` crate qualifies the shared guard. Pipelinr owns scheduling,
retries, custody and replay. The code is grouped by responsibility so a change to
package editing, publication or a detection backend can be reviewed in its own module.

| Module | Responsibility |
| --- | --- |
| `matching`, `stream`, `ioc` | Sigma matching, checkpointed finite stream tasks and IOC matching |
| `sql` | SQL admission, corpus selection, task preparation and retained results |
| `assessment`, `decision`, `guidance` | Evidence assessment, guarded decisions and analyst guidance |
| `projection`, `coverage` | Normalizr projection and explicit coverage contracts |
| `publication` | Publication admission, table contracts and pure partition transforms; local file loading is a separate adapter |
| `contracts`, `limits` | Validated digests, distinct occurrence/representation identities, timestamp units and finite limits |
| `diagnostics`, `inspection` | Safe diagnostic views and inspection of admitted packages |
| `tooling` | Optional package authoring and qualification report association; manifest, source loader and assembly have separate modules |
| `specification` | Native scenario observations and the guard-only qualification view |

With `publication` enabled, `detectr::storage` remains an alias of
`detectr::publication`, so consumers can adopt the new name independently.
There is no new orchestration layer, table catalog client or enrichment provider.

`ArtifactDigest`, `OccurrenceId` and `NormalizedRecordId` encode as strings and
validate lowercase SHA-256 hex. Occurrence and representation types have no mutual
conversion. Publication constructs typed receipt/layout metadata after verifying
exact artifact bytes, at the existing refusal stages; unknown metadata remains
extensible. Public stored-event fields remain strings.
`UnixNanos`, `UnixMicros` and `UnixSeconds` encode as integers. Storage retains
signed timestamps; conversion to nonnegative evidence time is checked. Nanoseconds
floor towards negative infinity when converted to storage microseconds. The exact
event instant is checked against the evaluation instant before rounding to seconds.
Select timestamp units through the declared batch/projection/stream format;
task version 2 requires whole seconds for native execution. Streaming task version 3 evaluates the source nanoseconds exactly.

Generic artifact helpers are accessed through `contracts::codec`, which reuses
the maintained bounded codec. Evidence types remain owned by Enrichr. Rust-owned
event values undergo iterative preflight before recursive serialization; complete
wire bytes and envelope structure remain subject to codec limits.

SQL corpus selectors are assembled as typed documents, then admitted by the
maintained runner after Detectr's existing refusal checks.
Detectr still validates semantic roles and occurrence columns. Selection happens
before identity checks and correlation; the runner retains the admitted source in
the prepared query. Publication never chooses the detection corpus.

## Build profiles

| Cargo features | Available worker and CLI |
| --- | --- |
| `--no-default-features` | Matching, IOC, finite streaming, projection, evidence/decisions, guides, advice preparation/checking and native specification observations |
| `--no-default-features --features authoring` | Core plus package building and qualification |
| `--no-default-features --features sql` | Core plus SQL preparation and result handling |
| `--no-default-features --features publication` | Core plus table/partition contracts and the `publication-plan` binary |
| Default | Authoring, SQL and publication |

`detectr --help` lists the compiled commands. A disabled optional command fails
with an explicit feature diagnostic before opening its inputs. The CLI is a thin
adapter over the library; authoring commands live separately from execution.

## Validation

Run from the repository with the pinned Rust toolchain and locked dependencies
already available. Create an owned, nonsymlink `/tmp/detectr` and an evidence parent:

```sh
mkdir -p /tmp/detectr local/validation
python3 scripts/validate.py quick features --evidence local/validation/quick-features-01
```

The evidence destination must not already exist. Neither the temporary parent
nor the evidence destination may be inside another validation run. Selected profiles run in order, sharing one target directory. Identical successful
commands are reused after checking that bound inputs and tools are unchanged.
External stages each receive a fresh data subdirectory. Each invocation creates a unique
run under `/tmp/detectr`, sends builds and fixtures there, retains logs, small JSON reports and a
summary, then removes only that run. Failed commands stop the profile and also
retain evidence. If evidence retention fails, the temporary run is preserved and
its path is reported. Caller-provided executables and services are not deleted.
Rust host tests share the same owned-directory helper; `DETECTR_TEST_ROOT` selects
a parent under `/tmp/detectr` for direct Cargo invocations.

| Profile | Checks |
| --- | --- |
| `quick` | Native package formatting, tests, strict Clippy and Python tooling checks |
| `features` | Tests and strict Clippy for core, authoring, SQL, publication and default builds, plus native compilation of the guard qualification guest |
| `lo-spec` | Real verifier execution, native parity and negative qualification controls |
| `integration` | A selected owned Iceberg campaign: `storage`, `corpus`, `roles` or `conformance`, plus Python table-contract tests |

Native guest compilation does not qualify a WASI component. External profiles
require their prerequisites explicitly and fail if they are missing:

```sh
python3 scripts/validate.py lo-spec --evidence local/validation/spec-01 \
  --detectr /absolute/path/detectr --lo-spec /absolute/path/lo-spec \
  --worker /absolute/path/worker --assets /absolute/path/assets

# From Detectr's root, nest the owned fixtures around the validation command.
python3 ../antalya-rs/scripts/fixture.py \
  python3 ../rsigma-antalya/rsigma-antalya-runner/scripts/iceberg_fixture.py \
  python3 scripts/validate.py integration --campaign storage \
    --evidence local/validation/storage-01 --data-budget-bytes 1000000000 \
    --publication-binary /absolute/path/publication-plan \
    --test-binary /absolute/path/storage_iceberg_live-test
```

Integration needs Docker, the provisioned pinned fixture images, and the caller's
Python environment with PyIceberg 0.12.0, PyArrow 24.0.0, JPype1 1.6.0 and Java
17 or later. Apache Iceberg JVM writes the v3 tables and PyIceberg independently
reads them. Prepare the JVM classpath in the caller's owned work directory
before starting the fixture:

```sh
mvn -q -f scripts/iceberg-fixture/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.8.1:build-classpath -Dmdep.outputFile="$work/iceberg-classpath"
export DETECTR_ICEBERG_CLASSPATH="$(cat "$work/iceberg-classpath")"
```

 The nested fixture drivers supply
`ANTALYA_TEST_CONTAINER`, `ANTALYA_TEST_URL`, `ANTALYA_TEST_TOKEN` and
`RSIGMA_ICEBERG_CATALOG_URL`; do not point this campaign at shared production
services. See the runner fixture instructions (`../../rsigma-antalya/rsigma-antalya-runner/README.md`)
for the current fixture prerequisites. The test binary must be
built for the selected campaign (`sql_corpus_live`, `sql_roles_live` or `conformance_live` for the other
campaigns). The fixture driver owns service cleanup. The configurable 1 GB default is a
fixture-data budget, including the fixture warehouse; compiler output is additional.
No profile installs packages or starts a shared service implicitly.

Keep generated plans and execution evidence in ignored `local/`. Keep small,
independent regression fixtures in `tests/fixtures`; remove generated datasets
and builds after evidence has been retained. Changes to shared primitives should
exercise invalid inputs and serialization compatibility, while backend changes
also need their specific identity, coverage and replay tests.

The summary records selected/completed/unrun stages, commands and reuse, source
and lock hashes, local path package files (including compiled assets), inherited workspace manifests/locks, supplied executables/assets, invoked
tool hashes and Cargo/Rust versions. A change in bound inputs fails the run even
when a command was reused. This is evidence of local inputs, not a reproducible
container or an attestation of remote service identity. Fixture receipts retain
remote query/source bindings. Native guest compilation remains distinct from
actual lo-spec component execution.

`--build-budget-bytes` optionally rejects excessive target size **between commands**;
it is not a filesystem quota. `--evidence-budget-bytes` defaults to 16 MiB and
covers copied reports/logs plus the provenance summary. Evidence overflow preserves
the owned run for diagnosis. The separate `--data-budget-bytes` defaults to
1,000,000,000 bytes and is enforced by the selected fixture campaign. These budgets
do not limit Docker images, provisioned tools or transient compiler allocations.

## Separate agentic qualification

The native feature matrix does not install or execute Wasmtime, Kumo or a GPU.
Alertr maintains the WASI 0.3 triage guest and its sandbox checks. [Triage qualification](https://github.com/f1b0-gh/alertr/blob/main/docs/triage.md#build-and-qualification)
Run the [Kumo adapter tests](../adapters/kumo/README.md) without model dependencies;
real CPU/GPU inference requires its own accepted deployment and assets.

The lo-spec guard component verifies evidence/decision logic without Sigma
matching. Full matching, streaming and IOC scenario profiles run natively; see
[scenario observations](specification-profiles.md). Report readers preserve
accepted evidence identities; they do not qualify a different executable.

A prose-only change needs reference/command checks. Tooling changes need their
focused Python tests; Rust changes need tests and strict Clippy for the affected
package. The full `quick` profile above builds native SQL dependencies too. Record
an interrupted or unrun profile explicitly instead of relabelling focused checks
as a complete suite. Keep fixtures, compiler output and external services within
separate budgets and remove only owned temporary files after retaining evidence.

## Inspect a deployment

```sh
detectr capabilities
detectr inspect local/lsass-built/package.json
detectr --json-errors inspect local/lsass-built/package.json
```

Capabilities report the features compiled into this binary, input versions and
named finite limits. Inspection first admits the Sigma or IOC package, then reports
its mode, pin and input requirements (log sources, correlations, evidence checks,
guidance or IOC bindings). It performs no detection and makes no completeness or
external service availability claim. Native operator support is checked during package admission. SQL backend support
is checked later, during source preparation; successful inspection alone does not
prove that a SQL package can be prepared for a given source. Inspection reports
`source_preparation_required` explicitly for SQL packages.

`--json-errors` must precede the command. It emits one `detectr.diagnostic/1` document
on stderr on failure; successful stdout stays unchanged. Codes and known field names
are stable categories, with up to eight cause categories. Messages omit source paths,
parser contents and event values. The Rust error and its original typed source chain
remain available; default CLI errors retain the human-readable chain. JSON diagnostics
are deliberately less detailed than typed errors.

## Shared semantic qualification

`tests/fixtures/conformance` declares expected results independently of the engines.
`cargo test --test conformance` exercises finite streaming, coverage and retained
stateless evidence continuations. The external
`conformance` campaign executes the same corpus on sealed-hot and pinned Iceberg
sources through the maintained Runner and requires verified completion receipts.
It compares event IDs and correlation counts, never cross-engine receipt identities.
Reports bind the exact corpus and rules embedded in the supplied test binary; stale
expectations or missing coverage evidence fail the campaign. Native continuations
restore pinned checkpoint bytes and re-admit packages to test restart behavior.

| Case | Expected distinction |
| --- | --- |
| Ordered matches, equal timestamps, no match | Matching IDs and simple event-count correlations agree; zero matches still return a receipt |
| Distinct executable values | Both backends qualify two different executable values and return zero matches for duplicates of one value. Native emits on the trigger event. SQL anchors its result at the evaluation cutoff. |
| Window edges | SQL uses a half-open microsecond window; streaming consumes all supplied events through its watermark |
| Subsecond order | Legacy flooring can create a seconds tie with descending IDs. Task version 2 refuses fractional inputs. Task version 3 orders the original nanoseconds. SQL retains the microsecond instants. |
| Late arrival and replay | Streaming refuses events behind the accepted checkpoint; a new Iceberg snapshot and separately sealed hot table include the append, while the original versions replay unchanged |
| Identical occurrence duplicate | Streaming refuses duplicate batch IDs; SQL deduplicates identical representations |
| Conflicting representation | Both SQL sources must produce the exact identity refusal, rather than an unrelated query failure |
| Unknown clock, known gap, progress without attestation | Coverage remains insufficient independently of successful detection or a snapshot pin |

`cargo test --test correlation_conformance` qualifies the eight native sliding
operators with independent trigger IDs, aggregates and contributor lists. It
exercises missing group and aggregate values, duplicate distinct-count values,
percentile interpolation, lower-bound inclusion and expiry, reversed temporal
sequences, suppression at its deadline and reset with late refusal. Each case
compares complete emissions and final checkpoint bytes after single-event
restarts with a combined step. This operator suite covers native execution.

The live campaign uses hourly event-time partitions and four tenant buckets on a
tiny corpus. It checks semantics and retained versions; it establishes neither
throughput at scale nor general equivalence between all correlation operators.
