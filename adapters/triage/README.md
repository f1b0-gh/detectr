---
type: reference
title: Agentic triage host
description: Invoke the finite WASI 0.3 host with pinned configuration and task artifacts.
status: stable
---

# Mandatory WASI host for optional agentic triage

See [configuration, contracts and qualification](../../docs/agentic-triage.md).
`host.py` is the maintained finite execution boundary. It runs an accepted WASI
0.3 command component and returns a validated proposal; it never executes tools.
`../../triage-guest` is the reference Rust policy, with no RSigma dependency.

```sh
python3 host.py --config CONFIG --config-sha256 ACCEPTED_CONFIG_SHA \
  --task TASK --task-sha256 ACCEPTED_TASK_SHA \
  --scratch-parent /tmp/detectr/OWNED_RUN
```

No native/p2 fallback. CPU/GPU inference stays in the separate Kumo adapter.
