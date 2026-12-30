---
type: reference
title: Matching an Ursus snapshot
description: Run a stateless Sigma package over one pinned Parquet file with rsigma-ursus.
status: stable
---

# Match events from an Ursus snapshot

Use `match-ursus` for one immutable local Parquet file containing events from
one tenant and log source. The `rsigma-ursus-native` executable scans the file
and selects events from an optional start through the inclusive cutoff. Detectr checks the rows,
constructs a `detectr.batch/2` and runs the same native Sigma evaluation as
[`match`](execution-modes.md). The package must use `detectr.package/1` and
`mode: "streaming"`. This path has no checkpoint or historical aggregation.

## Run the fixture

The [default build](maintenance.md#build-inputs) includes the `ursus` feature.
The host provides a trusted executable by absolute path. Follow the build
instructions in `../rsigma-ursus/native/README.md` for Linux and the runner's
own dependencies. The example uses the `--scan-snapshot` protocol from
`rsigma-ursus` revision `6562ba30744f7c18c586e52b468dc2a63a018fbd`.
That runner accepts cutoff-only descriptors. To support time pages, apply
the [start-time patch](../scripts/rsigma-ursus-start.patch) once in a clean
checkout of that revision with its pinned siblings prepared. Run these
commands from the Detectr root.

```sh
git -C ../rsigma-ursus apply --check "$PWD/scripts/rsigma-ursus-start.patch"
git -C ../rsigma-ursus apply "$PWD/scripts/rsigma-ursus-start.patch"
cargo build --locked --release --manifest-path ../rsigma-ursus/native/Cargo.toml
```

From the Detectr root, run the [whoami rule](../examples/sigma-package.json)
with the [source descriptor](../examples/ursus-source.json) and its accepted
SHA-256 digest.

```sh
export RSIGMA_URSUS_NATIVE="$(realpath ../rsigma-ursus/native/target/release/rsigma-ursus-native)"
cargo run --locked -p detectr -- match-ursus \
  examples/sigma-package.json examples/ursus-source.json \
  ca3f7c556eed2f1e65630dff0d17dfef96b568827e992f9906dbb07f2ed2f165 \
  examples/ursus.parquet "$RSIGMA_URSUS_NATIVE"
```

The [fixture](../examples/ursus.parquet) contains three synthetic events.
The cutoff at Unix second 100 selects `event-1` and `event-2` and excludes
the later match at second 101. Expect `receipt.processed` to equal 2 and
one match for `event-1`. The real paging test requires the patched executable.

```sh
cargo test --locked -p detectr --test ursus -- --include-ignored
```

## Source and result contracts

`detectr match-ursus PACKAGE SOURCE SOURCE_SHA PARQUET RUNNER` calls
[`detectr::ursus::match_snapshot`](../src/ursus.rs). The `detectr.ursus-source/1`
descriptor binds the package and Parquet file by SHA-256, declares the tenant
and log source for every row, and supplies `evaluated_at` in Unix nanoseconds.
Optional [task limits](execution-modes.md#per-task-event-and-result-budgets)
apply to all selected events and matches.

### Page by event time

Set `start_at` and `evaluated_at` in the source descriptor to include both
endpoints, in Unix nanoseconds. Omit `start_at` to scan from the beginning.
Both times are covered by the accepted source digest. Compute and authenticate
a new descriptor digest for each page, keeping the file and package pins fixed.
For example, the following pages select each fixture event exactly once.

| `start_at` | `evaluated_at` | Selected ID |
| ---: | ---: | --- |
| 90000000000 | 90000000000 | event-1 |
| 90000000001 | 95000000000 | event-2 |
| 95000000001 | 101000000000 | event-3 |

Advance the lower bound to the previous cutoff plus one nanosecond only
after accepting the page. A reversed range fails before scanning. The
scanner reads the clock column in chunks of up to 65,536 rows. It retains
only the selected row offsets, up to the event budget, then reads the
corresponding payloads. File order can differ from timestamp order.
Detectr checks every returned timestamp. An older scanner refuses a request
with `start_at`. Each page scans and verifies the same file independently.
The host can reduce the time span and retry an oversized page. If a single
timestamp exceeds a budget, split the input file at the source.

### Parquet schema and limits

| Parquet column | Required content |
| --- | --- |
| `occurrence_id` | Unique string identifying the original event |
| `ts_ns` | Signed 64-bit Unix nanoseconds |
| `payload` | UTF-8 string encoding a JSON object of event fields |

Selected rows must arrive in increasing `(ts_ns, occurrence_id)` order. The
cutoff and selected times are nonnegative Unix nanoseconds through
`i64::MAX`. Events a nanosecond apart remain distinct, including one at the
exact cutoff. Detectr hashes the file in 32 KiB chunks before and after the scan. The host
must keep the file immutable throughout, authenticate the descriptor and
executable, and ensure the tenant and log source apply to the entire file.
Only a single regular file is admitted. Glob selection is disabled.

The physical file can be up to 256 MiB. The scanner response and combined
JSON result each have an independent 2 MiB limit.
The scanner refuses an oversized selection without returning a partial batch.
The scanner has a 30-second deadline and a 64 KiB stderr limit. A failed
scan, a changed digest or invalid output fails the task. The host owns
resource isolation of the executable, including memory for decompression.
A successful `detectr.ursus-result/1` includes the descriptor and file
digests, selected batch and match receipt, even when no rule matched.
Retain the batch with its receipt for subsequent assessment and publication.
