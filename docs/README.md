---
type: reference
title: Documentation index
description: Find current Detectr contracts, execution boundaries and operating guides.
status: stable
---

# Detectr documentation

These guides describe the implemented contracts. Detection and correlation use
native RSigma/RSigma-Antalya. [Alertr](https://github.com/f1b0-gh/alertr) owns
optional triage of published findings and provides the `alertr triage` command.
Designs, experiments and execution records belong in ignored `local/`.

| Task | Guide |
| --- | --- |
| Trace an event and find the responsible code | [Architecture](../ARCHITECTURE.md) |
| Locate Rust libraries and command targets | [Rust crates](rust-crates.md) |
| Admit site exceptions for native execution | [Registry](registry.md) |
| Run sandboxed triage in Alertr | [Triage](agentic-triage.md) |
| Choose streaming or SQL by semantics and deployment | [Execution modes](execution-modes.md) |
| Match Sigma rules on one local Parquet snapshot | [Ursus](ursus.md) |
| Build a Sigma package from readable YAML | [Authoring](authoring.md) |
| Map accepted Normalizr events and select timestamp precision | [Projection](projection.md) |
| Run ordered steps and retain exact checkpoints | [Streaming](streaming.md) |
| Evaluate pinned hot/Iceberg corpora | [SQL](sql.md) |
| Define raw/normalized tables and partitions | [Storage and publication](storage.md) |
| Keep source completeness and clock uncertainty explicit | [Coverage](coverage.md) |
| Alert on IOC matches | [CTI](cti.md) |
| Request targeted facts and resume assessment | [Investigation](investigation.md) |
| Retrieve SQL contributors without rematching | [SQL evidence](sql-evidence.md) |
| Validate reviewed conclusions and evidence | [Decisions](decisions.md) |
| Attach analyst guidance and pinned references | [Guidance](guidance.md) |
| Publish native findings and link later model scores | [Finding publications](advice.md#publishing-native-findings-and-later-advice) |
| Prepare optional process advice and validate a response | [Advice](advice.md) |
| Author and associate lo-spec guard qualifications | [Specifications](specifications.md) |
| Observe native matching, streaming and IOC scenarios | [Scenario profiles](specification-profiles.md) |
| Build, inspect and validate components | [Maintenance](maintenance.md) |

## Execution boundaries

| Component | Execution | Purpose |
| --- | --- | --- |
| `detectr` | Native Rust | Matching, correlation, evidence assessment and bounded command adapters |
| `rsigma-ursus-native` | Host-supplied executable | Ordered Parquet scan for `match-ursus` |
| `finding-contract` | Shared Rust library | Candidate identity and finding handoff |
| `spec-guest` | Pure async lo-spec component | Guard-only qualification; no Sigma matching or host I/O |

Older wire versions explicitly listed in the guides remain supported; a higher
format number does not automatically invalidate an accepted artifact. Digests
bind exact bytes, not authorization. The orchestrator owns acceptance, scheduling,
retries, source custody and dispatch.
