# Detectr

- Keep designs, plans, conversations and execution evidence under gitignored
  `local/`. `docs/` explains implemented behavior for users.
- Apply `../lo/skills/rust-discipline/SKILL.md`, then
  `../lo/skills/rust-skills/SKILL.md` and relevant rules; use the current
  `../lo/docs/knowledge/development.md` requirements.
- Detectr is a finite Rust detection worker. Pipelinr owns task orchestration,
  scheduling, retries, error management, S3 custody and replay decisions.
- Reuse the maintained `../rsigma-antalya` crates. Do not reintroduce Detect's
  old LO host, task database, daemon or incident-store orchestration.
- Preserve typed errors and causes, bounded inputs/results, explicit uncertain
  outcomes, occurrence identities, and successful zero-match receipts.
- Run package-scoped formatting, tests and strict Clippy. Do not format or
  modify sibling dependencies. Use an owned non-symlink `/tmp/detectr/<run>/`
  for builds and temporary files, as required by the parent workspace.
