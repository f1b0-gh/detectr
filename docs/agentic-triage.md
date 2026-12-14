---
type: reference
title: Sandboxed triage in Alertr
description: Find the Alertr host, reference policy and migration instructions for existing triage configurations.
status: stable
---

# Sandboxed triage in Alertr

Detectr prepares the advice request. Run the WASI 0.3 policy with `alertr triage`, which accepts existing `detectr.triage-config/1` configurations. Pipelinr retains dispatch and replay decisions. [Command and configuration](https://github.com/f1b0-gh/alertr/blob/main/docs/triage.md#configuration)

## Build and qualification

Alertr distributes the reference guest and runs the sandbox checks. [Build the guest and verify the host](https://github.com/f1b0-gh/alertr/blob/main/docs/triage.md#build-and-qualification)
