---
type: reference
title: Executable guard specifications
description: Author and associate lo-spec qualification for shared evidence and decision guards.
status: stable
---

# Executable specifications

Keep the behavior you expect beside the Sigma rule and its analyst guidance.
Detectr uses **lo-spec**, maintained in `lo-next/promise`, for Markdown examples,
setup, tables, reviewed baselines and execution reports.

The supplied bundle covers LSASS triage: approved diagnostics, missing process or
binary evidence, expired evidence, the wrong subject, denied activity, an
unapproved binary and an expired policy review. Expectations include the exact
requests that remain outstanding. They are authored independently of Detectr's
answers.

```yaml
apiVersion: detectr.authoring/1
id: lsass
revision: "1"
mode: streaming
rules: [rules/lsass.yml]
specs: specs/
# Checks, guides and policies follow as usual.
```

Inside `specs/`, `index.md` identifies the lo-spec bundle, `setup.md` supplies
inputs and `triage.md` contains executable examples. For example:

````markdown
## Approved diagnostic activity

```lo-spec
{
  "id": "approved",
  "setup": ["setup.md#approved"],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "<exact implementation record hash>",
        "package_sha256": "<exact built package hash>",
        "policy_sha256": "<exact built policy hash>",
        "disposition": "dismiss",
        "requests": []
      }
    }
  }
}
```
````

The hashes above are explanatory placeholders. The prepared bundle contains
actual values. Missing-evidence examples spell out the complete expected
request, including subject, source, tenant, event time and freshness limit.

## Build, verify, associate

Select your installed `lo-spec` and `lo-executor-worker` executables explicitly.
Their maintained source is in Promise; Detectr does not embed its task engine.
In the commands below, `$run` denotes a new caller-owned, non-symlink directory
under `/tmp/detectr/`. Set `$lo_spec`, `$worker` and `$assets` to your provisioned
executables and Promise's `crates/lo-spec` assets directory.

```sh
detectr build examples/authoring/lsass "$run/built" --lo-spec "$lo_spec"
"$lo_spec" --json verify "$run/built/specs" --target wasip3 \
  --worker "$worker" --assets "$assets" --evidence "$run/evidence"
```

`build` checks the reviewed baseline through the real lo-spec CLI and retains
its files. **A successful build is not a passing specification run.**
Build returns `package_lock_sha256`; retain it independently as
`$accepted_build_sha256` after accepting that checked build. Verification writes
a report under the evidence directory. Review that report and retain its SHA-256
through your host's acceptance process, then associate both accepted identities:

```sh
detectr qualify "$run/built" "$accepted_build_sha256" "$report" "$accepted_report_sha256" \
  > "$run/qualification.json"
```

The association checks the exact built package, policies, retained specification,
component and report, including every required case and target. Failed, unknown,
missing, duplicate or extra cases cannot qualify. A modified package, component
or report cannot reuse the old association. The record lists only policy hashes
actually observed by the cases. Keep it outside the built directory, whose
complete artifact inventory is checked.

An accepted digest identifies bytes; it does not authenticate who executed them.
The caller must accept a genuine checked build and report from its selected
tools. Recomputing both accepted hashes from replaceable files at qualification
time does not establish that custody. Neither this
record nor a `reviewed` label grants deployment permission. Pipelinr remains
responsible for scheduling, retries and acceptance of retained artifacts.

## Editing examples and implementation

When an expectation or setup changes, run `lo-spec check` first to see drift.
Review the changes, explicitly run `lo-spec baseline BUNDLE`, then build and
verify again. Detectr never updates the baseline automatically. Changing only
component bytes also requires new verification, even though the source baseline
has not changed.

To rebuild the qualification component from the current shared Rust guard:

```sh
python3 scripts/build-spec-component.py --build-dir "$run" \
  --output "$run/component"
python3 scripts/prepare-lsass-specs.py --built "$run/built" \
  --component "$run/component" --output "$run/new-specs"
```

The preparation script supplies the existing independently authored LSASS
expectations and real package/policy pins. It neither executes Detectr to invent
expectations nor accepts a baseline. Review the new Markdown before recording
its baseline and replacing the previous source bundle. Outputs must be new
directories. After a rule/policy edit, a build can still check the previous
specification baseline; qualification will refuse its old package/policy pins
until you prepare and verify the updated examples.

The builder resolves Cargo and Rust through `rustup which`, so a standalone
Cargo earlier on the shell path cannot select a different compiler. Provision
`nightly-2026-10-29`, its
`wasm32-unknown-unknown` target, and `wasm-tools` before building. `wasip3` is lo-spec's async
component target; this guest uses no WASI filesystem, clock or network imports.
The build record retains declared local source hashes, the dependency lock and
component identity. Its exact SHA-256 is also an explicit setup input and expected
observation, so an old report cannot qualify a replacement record or dependency
lock. This is declared provenance, not a hermetic build attestation.

## What this qualifies

The `detectr.guard-spec-observation/1` profile invokes the **same Rust guard** as
native Detectr: policy review validity, evidence resolution, subject derivation,
obligations, final disposition and exact remaining requests. It returns a
qualification observation, not a deployable decision or operational alert.

Sigma parsing/matching and package admission are exercised separately by native
tests and the `detectr spec-observe INPUT` comparison command. The
[complete scenario profiles](specification-profiles.md) also expose full citations,
streaming checkpoints and IOC sequences, with independently declared expected
results. Run those scenario profiles natively; they are separate from this guard-only
component and from the [agentic triage sandbox](agentic-triage.md).
This guard profile does not qualify those scenarios, SQL, live CTI/CMDB providers,
Kumo or end-to-end delivery. Its narrower scope is recorded in every association.

The guard qualification profile accepts one `evaluate` async binding and 1–128 WASIp3
cases. Specifications are limited to 128 files, 16 MiB overall, 2 MiB per file
and eight nested directories (at most 256 directory entries, with paths up to
256 bytes relative to the spec root); symlinks and special files are refused. Each case
uses one event, at most eight snapshots, an 8 KiB input and a 4 KiB observation.
Source trees must remain stable while building. An I/O failure may leave an
incomplete new output directory; `package.lock` is written last.

On Unix hosts with `waitid` support, the host checker uses one ten-second budget
for process completion and both output pipes, including pipes inherited by
background children. Each output is capped at 64 KiB. Detectr stops the checker's
process group before reaping its direct child, on success or failure. Termination
and reaping follow the checking deadline; kernel cleanup can extend total elapsed
time. The host must leave this child's reaping to Detectr and retain normal
`SIGCHLD` handling. The selected
executable remains trusted: this is process cleanup, not a sandbox for programs
that deliberately escape their group. On other hosts, executing the checker is
explicitly refused; building without `specs` and inspecting retained qualification
records do not require this process adapter. The adapter is tested on Linux.
