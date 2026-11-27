---
type: reference
title: Analyst guides
description: Attach reusable guidance and indexed references to a detection rule.
status: stable
---

# Analyst guides

An analyst guide explains what a detection means, which evidence matters, and
which uncertainty remains. A package attaches the guide to a specific rule by
SHA-256. Detectr can show its index, export its instructions as `SKILL.md`, and
verify an individually requested reference. Guidance is optional: matching,
direct IOC alerts and the typed decision policies do not execute or depend on it.

The [LSASS example](../examples/guidance/lsass/guide.json) explains the existing
process-to-hash diagnostic profile. Its references include the rationale and
ten executable regression cases. These exercise complete, missing, expired,
wrong-subject and contradictory evidence, plus an expired policy review.

## Attach and inspect

Both `detectr.package/1` and `/2` accept an optional `guidance` list:

```json
"guidance": [
  {"rule_id": "lsass", "guide_sha256": "<SHA-256 of the exact guide JSON bytes>"}
]
```

The rule must be present in the package, including for correlation rules. One
guide can attach to several rules or packages; each attachment is checked on its
own. Existing packages without `guidance` remain valid. IOC packages keep their
separate schema; guides cannot attach to `IocPackage`.

With an owned `CARGO_TARGET_DIR` configured as described in the README, run these
commands from the Detectr repository:

```sh
cargo run --locked -p detectr -- guide-index examples/guidance/lsass/package.json lsass examples/guidance/lsass/guide.json
cargo run --locked -p detectr -- guide examples/guidance/lsass/package.json lsass examples/guidance/lsass/guide.json
cargo run --locked -p detectr -- guide-reference examples/guidance/lsass/package.json lsass examples/guidance/lsass/guide.json rationale examples/guidance/lsass/rationale.md
```

All three commands return JSON. `guide-index` returns metadata, required roles and
reference IDs/digests, omitting the body. `guide` adds `skill_markdown`, containing
Detection Skills frontmatter and the unchanged body. `guide-reference` returns
one verified text with its package, rule, guide and reference identity. Only paths
explicitly supplied on the command line are opened. No link, command or filename
inside a guide is followed. Failures return a nonzero status without a result.

Admission parses and verifies the entire bounded guide once; progressive disclosure
controls what is returned to a consumer. References remain separate and are read
only when explicitly supplied. Every result reports `execution_admitted: false`
(the full guide carries this in its `index`). This CLI performs local inspection;
the host still authenticates package admission and source authority.

## Author a guide

The closed `detectr.analyst-guide/1` JSON document contains:

| Field | Meaning |
| --- | --- |
| `id`, `version` | Stable slug and stable numeric `major.minor.patch` version |
| `name`, `description` | Display name and when this expertise applies |
| `type` | `triage`, `investigation` or `tuning`; a descriptive stage |
| `body` | Markdown instructions retained as text |
| `required_roles` | Evidence roles needed to use this guide with a rule |
| `references` | Indexed `{id, title, description, sha256}` text artifacts |

Required roles must exist among that rule's checks. A specialist guide can name a
subset. This establishes structural compatibility, not sufficient evidence or
permission to dismiss. The actual package checks and reviewed decision policy
remain authoritative. Changing the prose cannot weaken their obligations.

Keep the body focused on scope, useful next checks, legitimate lookalikes,
contradictions and stopping conditions. Put detailed rationale and examples in
indexed references. References can contain Markdown or JSON case data; Detectr
verifies text identity, not its truth or a program encoded in it. Large or mutable
CTI/CMDB data belongs in separately admitted Enrichr sources with fact validity.

The runtime contract is JSON. For editing, use [detection.yml and SKILL.md](authoring.md):
`detectr build` imports the documented frontmatter, retains the body and calculates
all pins. Exported `SKILL.md` uses YAML-compatible quoted frontmatter; store it
under a directory named by the guide's `id` when using an external Detection
Skills consumer. Detectr does not resolve skill dependency graphs, execute scripts
or run an agent. Guide content is not a sandbox or a grant of authority.
`type: tuning` does not apply rule changes; it can explain what a reviewed proposal
needs to contain. Optional [model advice](advice.md) has a separate explicit
preparation and response-validation contract; reading a guide does not invoke it.

## Library and replay

1. Admit the original package bytes with `Package::admit` and retain its pin.
2. Admit a guide with `AnalystGuide::admit(bytes, accepted_sha256)` using the pin
   from independently accepted package custody.
3. Call `guide.bind(&package, rule_id)` to check the exact attachment and roles.
4. Use `bound.index()`, `bound.skill_markdown()` or
   `bound.reference(reference_id, supplied_bytes)`.

The bound views borrow the immutable guide/package and selected reference bytes.
There is no hidden file read, network lookup, mutable cache or effectful callback.
Restore the same package and guide bytes and bind them again for replay. Changing
a reference changes its guide digest; changing that attachment changes the package
digest, including the package identity used by policies and checkpoints. Do not
silently replace an accepted package or migrate an existing checkpoint. A checksum
identifies content; it does not authenticate authorship or review.

## Limits and executable examples

There are at most 16 attachments per package, 16 references per guide and six
unique required roles. Guide JSON and each supplied reference are at most 64 KiB;
the body is at most 32 KiB. IDs are lowercase ASCII slugs of 1–64 bytes; name,
description and reference-title limits are 120, 1,024 and 256 UTF-8 bytes.
Versions are at most 64 bytes, with three numeric components and no leading zeros,
prerelease or build suffixes. Duplicate keys, unknown fields, invalid text and
excess limits are refused. No reference content is silently truncated.
The CLI's shared file reader buffers at most 2 MiB before the guide/reference
validator enforces the tighter 64 KiB admission limit.

```sh
cargo test --locked -p detectr --test guidance_examples
```

The LSASS cases exercise real matching and guarded decisions over synthetic source
and review artifacts. Their inputs and expected outcomes are indexed by digest;
the maintained Rust test interprets the cases. Detectr itself does not run that
test description. The example's `refresh_fixture.py` explicitly regenerates pins
and `SKILL.md` after author edits; it updates only synthetic fixture files and
does not replace real review. Existing decision tests qualify broader contract
boundaries. These examples do not establish production false-positive rates.

Provider acquisition, investigation scheduling, rule-change approval and delivery
remain host responsibilities. Guide admission verifies content identity and
structural compatibility only.
