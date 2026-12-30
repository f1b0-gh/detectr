---
type: reference
title: Streaming and SQL execution choices
description: Select the maintained adapters explicitly and preserve their result semantics.
status: stable
---

# Streaming and SQL execution choices

Detectr supports both RSigma streaming and RSigma-Antalya SQL in its default
build. Each admitted package declares exactly one `mode`: `streaming` or `sql`.
The package digest binds that choice. There is no `both` mode or automatic switch
on failure. Two packages may share Sigma rules while retaining separate mode,
qualification and execution identities.

| Deployment need | Execution choice |
| --- | --- |
| Local autonomy near WEC/syslog or an endpoint | Streaming ordered batches and accepted checkpoints |
| Stateless matching on a single Parquet file | [Ursus snapshot scan](ursus.md) followed by native matching |
| Central correlation or historical analysis | SQL on a pinned source snapshot and explicit window |
| Both needs | Independent local streaming and central SQL tasks |
| Compare one detection across adapters | Host-controlled primary and shadow tasks with separate expected results |

The package version selects the supported operation within its engine:

| Package | Mode | Entry point |
| --- | --- | --- |
| `detectr.package/1` | `streaming` | `evaluate` or `detectr match` for stateless matching |
| `detectr.package/1` | `streaming` | `ursus::match_snapshot` or `detectr match-ursus` with the `ursus` feature |
| `detectr.package/2` | `streaming` | `run_stream` or `detectr stream` for checkpointed steps |
| `detectr.package/1` or `/2` | `sql` | SQL preparation; version 2 also admits correlations |

SQL preparation uses `prepare_sql`, `prepare_sql_selected` or
`prepare_sql_roles` according to the source contract. Correlation checks use
`prepare_sql_evidence`. These APIs preserve distinct source and evidence
contracts. See [streaming](streaming.md), [SQL](sql.md),
[SQL evidence](sql-evidence.md) and [coverage](coverage.md).

Pipelinr owns which tasks run and which results may be delivered. Detectr does not
provide a dual-run scheduler or a primary/shadow deployment configuration. For a
comparison, the host should retain separate receipts and allow only the declared
primary to publish. Complementary detections may both publish within their declared
scopes. Never deduplicate cross-engine correlations using only a rule ID and nearby
timestamps: periodic SQL windows do not reproduce streaming emission history.

The `sql` Cargo feature controls whether the library includes the SQL adapter.
Without it, SQL packages are explicitly refused. This build-time choice is distinct
from activation of tasks in a deployment. The `detectr` CLI also works without
default features: streaming commands remain available, while SQL and authoring
commands require their respective features. See the [build profiles](maintenance.md#build-profiles).

For each active route, the deployment supplies the immutable package digest, its mode and the scope to evaluate. A shadow evaluation uses the other engine and has no alert destination. Submit one finite, pinned request to Detectr. Pipelinr records and reconciles the component effect. Existing deployments with an outstanding predecessor workflow must resume that original application and directory. [Pipelinr finite-work protocol](https://github.com/f1b0-gh/pipelinr/blob/main/docs/finite-publication.md)

## Per-task event and result budgets

Pipelinr can select a larger or smaller finite budget for each execution. Omitted
limits preserve the defaults: **256 events and 256 matches**. Both values must
be integers from 1 through 4,096. They are independent: a batch can contain many
events but permit only a smaller number of results. Exceeding either selected
budget refuses the complete operation; no partial success receipt is returned.

For `match`, include this optional field in the batch JSON. For `stream`, put it
in `task.batch`:

```json
"limits": {"max_events": 512, "max_matches": 512}
```

The Rust equivalent is `batch.limits = TaskLimits::new(512, 512)?`. A caller
constructing `Batch` directly supplies `TaskLimits::default()` for legacy behavior.
Nondefault limits enter batch/task digests and appear in match and stream
receipts. Stream receipt admission and retained assessment restoration use the
retained limits. Default serialization omits the field, preserving existing
canonical bytes. Hosts should pin accepted artifacts and retain the task choice;
a digest does not authenticate its author or authorize execution.

For SQL, select the budgets on the prepared task before authorization:

```rust,ignore
let limits = detectr::TaskLimits::new(512, 512)?;
let task = task.with_limits(limits);
let (approved, binding) = task.authorize(endpoint, authorization, logical_run)?;
```

Both `SqlTask` and `SqlEvidenceTask` expose `with_limits` and `limits`. The choice
is retained in the binding descriptor and SQL receipt. A `detectr.sql-events/1`
projection can include the same `limits` object to admit more than 256 retained
events; assessment also checks its count against the task's event budget.
Pipelinr must configure the separate runner transport/row/memory budgets too.

These parameters do not enlarge the 2 MiB artifact limit, JSON/field limits,
package-owned streaming state, correlation evidence budgets or model/advice
budgets. Larger counts can still fail those independent checks. Normalizr
projection and publication keep their own input limits; this setting does not
change upstream batching. `capabilities.task_limits` publishes the defaults and
hard ceilings. Detectr implements no global switch or scheduling policy.
