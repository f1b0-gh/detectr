# Executable examples

Run from the Detectr repository with an owned CARGO_TARGET_DIR under /tmp/detectr/:

```sh
cargo test --locked --test authoring
cargo test --locked --test guidance_examples
cargo test --locked --test specification
```

The authoring test builds this editable package, admits its generated policy,
then runs real Sigma matching and the diagnostic guard for the approved case.
It also tests reference binding, duration conversion and refusal cases using
separate synthetic authoring inputs.

The indexed `cases` reference is shared with the original runtime fixture in
`examples/guidance/lsass`. Its ten cases, exact expected requests and source pins
are exercised by `guidance_examples` against that original fixture. Those tests
exercise the original runtime fixture. The adjacent `specs/` bundle supplies all
ten cases with this authored package's exact pins. `specification` compares the
shared guard with the native matching path. The lo-spec workflow described in
`docs/specifications.md` executes that guard as an async component and retains a
separate report; the integration script also exercises deliberate failures.

The expected dispositions are:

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
or a universal benignness test. The cases JSON supplies independent expectations
for native tests and the specification preparation script. Detectr does not
execute test mutations, scripts or prose from guides. The component qualifies
disposition and exact requests, not Sigma matching, complete citation output,
live providers or end-to-end delivery.

After editing this package, run `detectr build` with your explicit `--lo-spec`
checker again into a new directory; prepare updated specification fixtures,
review their baseline and verify them before retaining a new qualification. The
builder calculates the reference, guide, package and policy pins. It does not
authenticate review metadata or authorize a production policy.
