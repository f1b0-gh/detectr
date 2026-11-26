# Executable examples

Run from the Detectr repository with an owned CARGO_TARGET_DIR under /tmp/detectr/:

```sh
cargo test --locked --test guidance_examples
```

The indexed `cases` reference contains ten cases, exact expected requests and the raw SHA-256 pins of their
shared batch and evidence snapshots. The test uses actual Sigma matching,
process-to-hash requests and the existing guarded decision API. Requests must
match the exact tenant, process or hash, role, source, event time, cutoff and age
limit; terminal results carry no pending requests. It also verifies
this guide, its references, the exported SKILL.md and the example package/policy.

| Case | Expected disposition |
| --- | --- |
| approved | dismiss |
| missing-process | needs_evidence |
| missing-binary | needs_evidence |
| expired-process | inconclusive |
| expired-activity | inconclusive |
| other-process | inconclusive |
| other-activity | inconclusive |
| unapproved-binary | escalate |
| denied-activity | escalate |
| expired-review | inconclusive |

These are synthetic fixtures with a synthetic policy review and source assertions.
They establish contract behavior, not source authenticity, operational precision
or a universal benignness test. The cases JSON is consumed only by this test;
Detectr does not execute test mutations, scripts or prose from guides.

Changing any indexed reference requires updating its digest, then the guide pin
in the package, then the package pin in the independently reviewed policy. The
fixture refresh script updates example pins; it cannot authorize a real policy.
