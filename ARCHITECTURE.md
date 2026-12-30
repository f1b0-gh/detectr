# Detectr architecture

Detectr runs one bounded detection or assessment task and returns a result that
the caller can retain. A rule match describes what was observed. A separate
decision records what a policy permits the caller to conclude from the evidence.

## Follow one Windows process event

1. The host supplies the [package](examples/sigma-package.json) and a
   [batch](examples/sigma-batch.json) for tenant `acme`. The same event can
   arrive in a [Parquet snapshot](examples/ursus-source.json). In that case
   [the Ursus adapter](src/ursus.rs) asks `rsigma-ursus-native` for rows in
   the requested time range and constructs a batch.
2. [Package admission](src/matching.rs) checks the mode, rule identities and
   evidence selectors. RSigma matches `cmd /c whoami` on a Windows process
   creation event. The receipt pairs rule `whoami` with occurrence `event-1`
   and binds the package and batch by digest. An empty match list also records
   the number of events processed.
3. [Finding publication](src/findings.rs) can immediately turn that receipt
   and its original batch into alert events. The host retains both artifacts.
   Alertr checks the handoff and owns alert delivery and optional triage.
4. [Assessment](src/assessment.rs) can independently ask the inventory for
   the criticality of `asset-1` at event time 90. The cutoff is 100 and the
   allowed age is 20 seconds. Enrichr resolves the requested fact against a
   particular snapshot. Missing, stale or conflicting evidence stays explicit.
5. The [decision guard](src/decision.rs) additionally requires an admitted
   policy bound to that package and rule. The single inventory check in this
   example cannot authorize dismissal. The [diagnostic example](docs/decisions.md)
   shows the four required checks and their citations.

## Where work runs

| Input | Detectr operation | Result and boundary |
| --- | --- | --- |
| Leased registry package | [RegistryPackage](docs/registry.md) | Native execution with site exception observations and enforcement |
| Native batch | `match` calls `evaluate` | Stateless receipt for the supplied events |
| One local Parquet file | `match-ursus` calls `ursus::match_snapshot` | Ursus reads a fixed snapshot. Detectr returns the selected batch and a native match receipt |
| Ordered events and an optional predecessor | `stream` calls `run_stream` | Matches, offset interval and proposed successor checkpoint |
| Sealed hot tables or pinned Iceberg snapshots | `plan-sql` or the [SQL APIs](src/sql.rs) | RSigma-Antalya prepares a query. The host authorizes execution and supplies verified completion for decoding |
| Indicator snapshot and batch | [`match-iocs`](docs/cti.md) | Direct alerts and feed coverage independent of the Sigma guard |

The host selects the path. Switching engines changes the time and coverage
contract. A successful scan covers its supplied input. [Coverage](docs/coverage.md)
separately records whether the expected logs arrived and which clocks are reliable.

### Who can advance a stream

[Streaming](src/stream.rs) supports whole seconds and exact nanosecond
windows. A [sequence](docs/streaming.md) can reuse compiled rules across
bounded requests. Each continuation accepts only the expected tenant, stream, package,
cursor and predecessor digest. It checks event order before running any rule.
Pipelinr owns atomic acceptance, durable storage, scheduling, retries, replay
and error handling. It must accept at most one successor for a predecessor.
Replaying the same ordered history preserves occurrence identities.

Capacity is shared by all live rule and group pairs in a partition. Strict
execution refuses an overfull step and leaves its predecessor available.
With [eviction](docs/streaming.md#capacity-and-incomplete-history), a
distinct count retains one current witness per value. Entry pressure trims
the oldest inputs from overfull groups and preserves suppression. Group-count
pressure removes the least recently active pair. A receipt names the rules
that lost history. Other rules remain eligible for assessment. Each affected
rule recovers after the lost inputs expire and any uncertainty about
suppression or resets has cleared.

### What the identifiers mean

| Identifier | Scope |
| --- | --- |
| Occurrence ID | One host-assigned source event. A normalized representation has a separate identity |
| Package digest | Exact admitted package bytes, including rule and check changes |
| Candidate ID | Tenant, package digest, rule, event ID and whole-second event time |
| Publication ID | Publication kind, receipt or checked advice digest, and candidate ID |

The [shared finding contract](finding-contract/src/lib.rs) deliberately changes
candidate IDs when a package changes. Use retained source identities for
cross-revision analysis. The nested alert contains rule and event identifiers.
The original batch and pinned package supply context such as host, user and rule
title where available. Model [advice](docs/advice.md) can follow a finding.
Scores have no dismissal authority.

## Repository map

| Location | Responsibility |
| --- | --- |
| [src](src) | Rust library, [CLI](src/cli), shared contracts, detection engines and decision guard |
| [finding-contract](finding-contract) | Independently testable identity functions, alert shape and ECSpect dataset declaration |
| [spec-guest](spec-guest) | Guard-only component for lo-spec qualification |
| [scripts](scripts) | Dependency preparation, validation, fixture and qualification tools |
| [examples](examples) | Small executable inputs and examples, including [cloud withdrawal](examples/itdr/README.md) |
| [tests](tests) | Contract, replay, integration and failure cases with shared fixtures |
| [docs](docs/README.md) | Behavior, command usage and validation procedures |
| [.github/workflows](.github/workflows) | Checks that run without private worker dependencies |

The ignored `local/` tree holds prepared dependencies, development notes and
execution evidence. [Maintenance](docs/maintenance.md) describes the private
build inputs, feature boundaries and external test requirements.
