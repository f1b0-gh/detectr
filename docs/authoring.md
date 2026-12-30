---
type: reference
title: Package authoring
description: Build admitted packages from Sigma rules, evidence checks and reviewed guidance.
status: stable
---

# Write a detection package

Edit a small `detection.yml` and ordinary Sigma files. Detectr assembles the
runtime JSON, calculates digests, and validates the result before creating an
output directory. You do not need to escape Sigma YAML inside JSON or update
pins by hand.

```text
my-detection/
  detection.yml
  rules/lsass.yml
  skills/triage/SKILL.md       # optional analyst guidance
  knowledge/rationale.md      # optional explicit reference
```

A minimal manifest with one targeted enrichment check:

```yaml
apiVersion: detectr.authoring/1
id: lsass
revision: "1"
mode: streaming
rules:
  - rules/lsass.yml
checks:
  - rule_id: lsass
    role: asset_criticality
    source: cmdb
    subject_field: host.id
    max_age: 5m
```

`rules/lsass.yml` contains standard Sigma, including `id: lsass`. `checks` is
optional. A check requests evidence only for a matching rule and the subject
selected from that event. Sources are deployment names resolved by the host;
writing `cmdb` does not configure a connection or grant access.

`max_age` accepts a positive integer followed by `s`, `m`, `h` or `d`, such as
`30s`, `5m` or `1d`. It is the maximum acceptable source age for this check,
not a refresh schedule or a guarantee of applicability. Evidence validity is
still checked separately. Pipelinr schedules refreshes through Enrichr.

The supported roles and process-to-hash selector are described in
[investigation.md](investigation.md). Checks use exactly one of `subject_field`
or `subject_from`. There is no expression language or arbitrary task graph:

```yaml
  - rule_id: lsass
    role: hash_reputation
    source: binary
    subject_from: {kind: process_sha256, source: process}
    max_age: 1d
```

This selector requires the corresponding `process_provenance` check on that
same rule. A hash must come from usable process evidence.

## Prepare and use the package

From the Detectr repository, with the build environment described in the README:

```sh
cargo run --locked -- build examples/authoring/lsass local/lsass-built --lo-spec "$lo_spec"
cargo run --locked -- match local/lsass-built/package.json examples/process-pivot-batch.json
cargo run --locked -- guide local/lsass-built/package.json lsass local/lsass-built/guides/lsass.json
```

The LSASS example declares an executable specification bundle. Set `$lo_spec` to
your provisioned lo-spec CLI; see [executable specifications](specifications.md)
for baseline review, verification and qualification. Packages without `specs`
need no checker.

Use `detectr check SOURCE [--lo-spec EXECUTABLE]` while editing. It prepares and
admits exactly the same artifacts as `build`, including the explicit checker when
`specs` is declared, and returns `detectr.check-result/1` without creating an output
tree. The report gives the package and lock digests and artifact count. With stable
inputs and the same checker these pins match a subsequent build. Checking does not
execute detection cases or qualify specifications; both flags are explicit in the
report. Source trees must remain stable while either command reads them.

The output directory must not exist. Use a fresh directory for a new build.
Successful preparation prints a JSON summary. Runtime commands continue to take
`package.json`; building does not deploy, run detection, accept custody or
approve a policy.

The output contains:

- `package.json`: admitted runtime package with embedded Sigma and guide pins.
- `guides/ID.json`: optional guide documents.
- `references/GUIDE_ID/REFERENCE_ID.md`: exact reference bytes, including JSON
  reference text if that was the declared input. The suffix does not convert it.
- `policies/INDEX.json`: optional decision policies with the generated package pin.
- `package.lock`: exact source and artifact SHA-256 hashes, written last.

Identical source bytes and the same compiler produce identical artifacts. The
lock is a build inventory, not a signature or host acceptance record. It is
regenerated on every build; it is not an input dependency resolver. On a write
failure, the new output directory can remain incomplete; the command fails.
Do not use incomplete output. Existing output directories are never replaced.

## Attach analyst guidance

Add a guide and explicitly declare any references:

```yaml
guides:
  - id: lsass
    rule_id: lsass
    skill: skills/triage/SKILL.md
    required_roles: [asset_criticality]
    references:
      - id: rationale
        title: Asset context
        description: Read when interpreting asset criticality.
        file: knowledge/rationale.md
```

The skill is Markdown with this strict YAML frontmatter:

```markdown
---
name: Assess LSASS access
description: Explain how asset context affects this signal.
type: triage
version: "1.0.0"
---
# Triage

Check the exact host identity and the validity of its asset evidence.
```

Types are `triage`, `investigation` and `tuning`. The Markdown body is retained
unchanged. Unknown metadata keys are rejected. Required roles must exist among
the selected rule's checks. Only declared references are read and pinned;
Markdown links, scripts and commands are never followed. See
[guidance.md](guidance.md) for progressive reading and reference verification.

The complete [LSASS example](../examples/authoring/lsass/detection.yml) also
includes a typed decision policy. `policies` accepts the existing policy fields
except `format` and `package_sha256`, which the builder supplies. Review
metadata remains an authored claim: the host must authenticate it. Guide prose
cannot authorize a diagnostic exception. See [decisions.md](decisions.md).

## Streaming and SQL

Choose `mode: streaming` for incoming ordered events, or `mode: sql` for finite
queries over retained data. The choice is explicit; the builder does not select
an engine from the rule syntax. Multiple files in `rules` are combined in order
as Sigma YAML documents. A file may contain multiple documents. The builder
normalizes document syntax with the same YAML parser as RSigma, preserving scalar
values (including trailing newlines) and the order of collection actions such as
`global`, `repeat` and `reset`. Comments and formatting stay in your source files;
the lock hashes those exact original bytes.

Correlation rules cause a version-2 runtime package to be generated. An optional
`stream` block also selects version 2 and accepts the existing fields
`max_groups`, `max_entries`, `max_entries_per_group`, `on_capacity`,
`suppress_seconds` and `reset_on_match`.
`stream` is valid only with streaming mode. Existing supported Sigma profiles
and bounds still apply. See [streaming.md](streaming.md) and [sql.md](sql.md).

## Input limits

All paths are relative to the source directory. Parent traversal, absolute paths,
symlinks and non-regular files are rejected. Keep the source tree stable and
under your control during preparation; this is not a sandbox against concurrent
filesystem replacement. The builder reads declared runtime files once per path. A declared specification
bundle is snapshotted before and after its lo-spec check to detect changes.

The manifest and each guide/reference are limited to 64 KiB; combined Sigma
sources and normalized Sigma text each to 256 KiB; at most 64 source files and
4 MiB of source bytes. Retained runtime output artifacts are also limited to 4 MiB. An optional `specs`
bundle has a separate 16 MiB budget; see its documented limits. YAML authoring
has depth/node/scalar budgets and rejects duplicate keys, aliases, anchors,
merge keys, nonfinite numbers, custom tags and multiple documents. These authoring restrictions do not
replace RSigma's parser for rule files. Existing runtime contract limits,
including eight checks and sixteen guide bindings, also apply.

The authoring format is a closed declaration of rules, evidence checks, guidance,
policies and optional reviewed examples. It does not execute guide instructions,
provide a task graph or grant tool access. Optional [process advice](advice.md) uses
separate accepted inputs. Alertr runs optional triage policies in WASI 0.3.
Pipelinr owns task orchestration. [Alertr triage guide](https://github.com/f1b0-gh/alertr/blob/main/docs/triage.md)
