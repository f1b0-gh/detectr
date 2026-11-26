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
| Central correlation or historical analysis | SQL on a pinned source snapshot and explicit window |
| Both needs | Independent local streaming and central SQL tasks |
| Compare one detection across adapters | Host-controlled primary and shadow tasks with separate expected results |

The package version selects the supported operation within its engine:

| Package | Mode | Entry point |
| --- | --- | --- |
| `detectr.package/1` | `streaming` | `evaluate` or `detectr match` for stateless matching |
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

Pipelinr's [deployment manifests](../../pipelinr/docs/deployments.md) select the
active evaluations for a probe or central installation. They resolve each package
to its immutable digest and derive its engine from the package's `mode`. A disabled
route does not require its package or source to be installed. Complementary routes
have different scopes; a shadow names its primary, uses the other engine and has
no alert destination. Configuration admission and finite work planning belong to
Pipelinr; Detectr continues to receive one finite, pinned execution request.
