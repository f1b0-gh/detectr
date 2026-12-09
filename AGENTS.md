# Detectr guidance

- Detectr is a finite Rust detection worker. Pipelinr owns orchestration,
  scheduling, retries, error management, S3 custody and replay decisions.
- Reuse maintained `../rsigma-antalya` crates. Do not restore Detect's old LO host,
  task database, daemon or incident-store orchestration.
- Preserve typed causes, bounded inputs/results, explicit uncertain outcomes,
  occurrence identities and successful zero-match receipts.
- Keep designs, plans, conversations and evidence in ignored `local/`; `docs/`
  explains implemented user behavior. Use owned, non-symlink `/tmp/detectr/<run>/`.
- Run package-scoped formatting/tests and strict Clippy, reporting limits.
  Do not format or modify sibling dependencies.

## Shared skills

Use [skills-dev](https://github.com/f1b0-gh/skills-dev) for relevant work:
`skills/rust-discipline/SKILL.md` for Rust policy, `skills/rust-skills/` for
selected Rust references, and `skills/clickhouse-sql/SKILL.md` for ClickHouse.
Read these in the shared repository or an installed copy; project contracts,
dependency constraints and validation commands take precedence over examples.
Keep maintained instructions and documentation in English.

## Review the user guides

When the supported detection mode, finding contract or worker invocation changes, update the affected guide and examples in the same change. Check commands, local links and the scope of any measurements. Identify the released artifact and tag, or link the reviewed main commit for a source-only product. Keep work plans and unfinished tasks in the existing ignored `local/` workspace.
