---
type: reference
title: Source coverage
description: Assess host-admitted source completeness and clock uncertainty for finite evaluations.
status: stable
---

# Source coverage

`detectr::coverage::assess_coverage(requirements, sources, evaluated_at_us)`
checks whether host-admitted source evidence covers a detection's requirements.
This is a finite calculation. It does not query a source, advance a watermark,
schedule a task or infer completeness from a successful SQL query.

Each requirement names a tenant, semantic role, source, half-open interval in
signed Unix microseconds, maximum clock error and maximum observation age.
Each source report supplies an evidence digest, observation time, optional
attested complete interval, informational progress, optional clock error and
known gaps. The host authenticates these reports; a digest alone is not trust.

A sufficient result requires all named sources, a fresh observation, known clock
error within policy, an attested interval covering the requested window expanded
by that error, and no overlapping known gap. Silence, progress without an
attestation, stale observations and unknown clocks remain explicit reasons for
insufficient coverage. Invalid intervals, duplicate sources/requirements, future
observations and arithmetic overflow are refusals.

The result retains its exact input digest and evaluation cutoff. It is separate
from the SQL completion receipt and from a zero-hit result. Up to 64 requirements,
64 source reports and 64 gaps per report are admitted within the 2 MiB encoded
input limit. No universal waiting duration is chosen.

Pipelinr can use `pipeline::bind_evaluation_coverage` on a pending evaluation draft
to bind the coverage inventory and policy. `RequireComplete` withholds uncovered
work; `AllowIncomplete` makes it ready with an explicitly insufficient report.
Neither policy proves source completeness beyond the admitted evidence. The host
must retain the report and inventory with the eventual evaluation.

For multi-role SQL, `prepare_sql_roles_covered` derives the expected roles from
the actual admitted rule bindings. Requirements must name every role, belong to
the source tenant and match the full `[scan_from, to)` interval exactly. Missing
requirements are a contract refusal; insufficient coverage returns no executable tasks with the
coverage report. `role_selection_pins` exposes each constituent selection digest
for Pipelinr’s change-impact dependencies.

The current authoritative correlation profile is deliberately conservative:
unknown or nonzero source clock error returns `temporal_uncertainty: true` and
no tasks, even if the scan margin covers the error. A wider scan alone cannot
prove order or timespan membership at boundaries. A zero error is a host-admitted
time model, not a claim that physical clocks are perfect. `prepare_sql_roles`
remains available for planning and explicitly provisional execution without this
coverage claim. Interval-aware correlation is not implemented.
