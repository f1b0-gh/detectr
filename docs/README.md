---
type: reference
title: Documentation index
description: Find current Detectr contracts, execution boundaries and operating guides.
status: stable
---

# Detectr documentation

These guides describe the implemented contracts. Detection and correlation use
native RSigma/RSigma-Antalya. Alertr runs optional triage in a WASI 0.3 sandbox;
Kumo CPU/GPU inference remains a separate native service. Designs, experiments
and execution records belong in ignored `local/`.

| Task | Guide |
| --- | --- |
| Choose streaming or SQL by semantics and deployment | [Execution modes](execution-modes.md) |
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
| Prepare/check optional Kumo advice | [Advice](advice.md) |
| Run a sandboxed triage policy | [Alertr triage](https://github.com/f1b0-gh/alertr/blob/main/docs/triage.md) |
| Author and associate lo-spec guard qualifications | [Specifications](specifications.md) |
| Observe native matching, streaming and IOC scenarios | [Scenario profiles](specification-profiles.md) |
| Build, inspect and validate components | [Maintenance](maintenance.md) |

## Execution boundaries

| Component | Execution | Purpose |
| --- | --- | --- |
| `detectr` | Native Rust | Matching, correlation, evidence assessment and bounded command adapters |
| `spec-guest` | Pure async lo-spec component | Guard-only qualification; no Sigma matching or host I/O |
| Alertr triage host and reference guest | WASI 0.3 command | Optional finite policy; validated proposals, no direct tool execution |
| Kumo worker | Native Python/PyTorch, CPU or CUDA | Bounded inference from accepted local weights |

Older wire versions explicitly listed in the guides remain supported; a higher
format number does not automatically invalidate an accepted artifact. Digests
bind exact bytes, not authorization. The orchestrator owns acceptance, scheduling,
retries, source custody and dispatch.
