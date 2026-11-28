# Governed native Sigma execution

The `registry` feature consumes immutable version 1 packages prepared by
RSigma's registry decoder. `RegistryPackage::admit` requires the exact package
SHA-256, deployment scope, compiler/catalogue identities and `NativeConfig`.
Use `processing_digest(&config)` when qualifying the native processing context.
The digest binds stream settings, checks and the fixed trusted-site accessor.
Ordinary `Package::admit` continues to reject unexpanded Sigma filters.

## Site provenance

The host verifies Normalizr artifacts and receipts before projecting their
accepted rows. `normalizr.windows-zeek/4` projection carries the nested
`ecspect.target.ingestion_site.id` value into the same flat execution field.
Projection plans cannot manufacture that reserved field, including legacy v3
plans. V4 reserves capacity for the two Detectr identity fields and this site.
Legacy v3 inputs remain unattributed.

Governed matching resolves logical Sigma `site.id` only through this physical
extension, without fallback to a payload-authored `site.id`. The registry
requires positive exact `site.id|cased` guards on each exception branch. Missing,
null, empty and differently cased values do not activate a Paris exception.
The worker does not authenticate an arbitrary caller-created Batch: input custody
and verification belong to the host, as for other detection inputs.

## Enforcement and observation

`evaluate` returns a `RegistryResult<Receipt>`; `run_stream` returns a
`RegistryResult<StreamResult>`. Each includes the original package digest,
generation and candidate observations with exception ID/revision, target rule
and event identity. Effective rules and observation candidates are compiled
once at admission using Sigma's filter semantics.

Enforcement modifies only the targeted detection predicates, before correlation
contributions. It does not remove source events or add site to correlation keys.
Observation evaluates the positive candidate on original detection matches after
shared Git filters and before every operational enforced exclusion. Overlapping
observe/enforce exceptions therefore still produce candidate observations.
These counts are not counterfactual final correlation-alert counts.

## Execution and replay

Operational wall-clock lease validity is checked before and after finite
execution. Event time does not extend a lease. Assessment also validates the
tenant and lease. Hosts must call `validate_live` before publishing retained
results; expired packages refuse instead of falling back to ordinary detection.
There are no per-event PostgreSQL, Git or route-configuration reads.

Native stream checkpoints use RSigma snapshot 8 with explicit source, decoded
input, event accessor and external detection-producer identities. The source
stream ID must identify a host-admitted incarnation. Checkpoints bind the exact
original package, so a new generation or lease package cannot silently inherit
old exception-affected state: replay/requalification is required. Snapshot 3
artifacts are refused, not reinterpreted.

Pipelinr's finite `pipelinr.run/2` path accepts the exact registry JSON text and
its expected admission descriptor, retains observations with the matching stage,
and rechecks validity before publishing or resuming cached work. Its existing
ordinary `pipelinr.run/1` path remains available. The SQL Tasks adapter uses the
runner's governed deployment contract; native stateful scheduling and package
refresh remain host responsibilities.
