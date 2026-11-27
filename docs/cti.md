---
type: reference
title: CTI matching
description: Match incoming logs against versioned, time-bound indicators.
status: stable
---

# CTI matching

Detectr emits an IOC-match alert when an incoming log matches a valid indicator.
It does not wait for an enrichment service or an assessment decision. Pipelinr
accepts the result and handles delivery, retries and feed refresh.

Run the version-2 example from the Detectr directory with an owned temporary build
directory configured as described in the [README](../README.md):

```sh
cargo run --locked -p detectr -- match-iocs examples/ioc-v2-package.json examples/ioc-v2-snapshot.json examples/ioc-v2-batch.json
```

Two logs are evaluated. One alert contains two contributing assertions: the
destination belongs to `192.0.2.0/24`, and the same destination is contacted over
TCP port 443. A second, unrelated destination produces no alert. These are test
addresses and synthetic timestamps, not current threat intelligence.

## Choosing what to match

The package declares the fields and the maximum source age for each kind. A
version-2 endpoint binding looks like this:

```json
{
  "kind": "endpoint",
  "field": "destination.ip",
  "port_field": "destination.port",
  "protocol_field": "network.transport",
  "max_age": 20
}
```

All three fields must belong to the same observed endpoint. The binding names
must be distinct. `field` contains an IP string, `port_field` an integer from
1 through 65535, and `protocol_field` either `tcp` or `udp`, ignoring case.
The source indicator uses `tcp://192.0.2.5:443` or `udp://[2001:db8::1]:53`.
Changing any constituent prevents the endpoint match. Interface-scoped IPv6
addresses are refused because this contract has no interface scope field.

| Kind | Indicator value | Event field value |
| --- | --- | --- |
| `sha256` | 64 hexadecimal characters | Same hash; letter case is normalized |
| `ip` | One IPv4 or IPv6 address | Same address after canonicalization |
| `domain` | ASCII domain | Exact domain, case-insensitive, ignoring one final dot |
| `ip_prefix` | A CIDR such as `192.0.2.0/24` or `2001:db8::/32` | One address contained in the prefix |
| `endpoint` | IP plus TCP/UDP and port | The three explicitly bound fields together |

Prefix inputs must identify a network, with no nonzero host bits. For example,
`192.0.2.5/24` is refused rather than silently broadened. IPv4 and IPv6 remain
separate families; IPv4-mapped IPv6 is not automatically matched as IPv4.
Overlapping prefixes retain every matching contributor. Domain suffixes, DNS
resolution, URL matching and port ranges are not inferred.

Missing or null bound values count toward `missing_field_values`. For endpoints,
the counter records one missing binding even if multiple constituent fields are
absent. Present malformed values refuse the entire batch; there is no partial
successful receipt. A field absent from a log is not evidence of a negative match.
When a fresh feed produces no matches, evaluation still returns a successful
receipt with its processed-event count, coverage state and an empty alert list.

## Feed validity and retractions

Version-2 snapshots use `format: "detectr.ioc-snapshot/2"` and require
`coverage: "complete"` or `"partial"`. This is the admitted producer's assertion
about the selected feed scope, not a claim to know all threats. Version-1 exact
matching inputs remain accepted, but declare no coverage. Results use
`detectr.ioc-alerts/2`; `coverage` is null for version-1 snapshots.

`coverage_complete` is true only for a fresh, declared-complete feed with no
expired configured indicators and no missing bound values in the batch. A partial
feed may still produce alerts. A stale or not-yet-known feed returns `processed: 0`
and cannot claim complete coverage. Even a complete no-hit evaluation says
nothing about threats absent from the admitted feed.

IOC evaluation accepts `detectr.batch/1`; it rejects the nanosecond `detectr.batch/2`
format. All IOC times use nonnegative Unix seconds. Each indicator must apply to the event
in `[applies_from, applies_until)`. At evaluation time it must be younger than
the package's `max_age`, before its own expiry, and before feed expiry. Retrieval
time tells when the feed became known; rereading an old assertion never renews
its age. Hash identity can stay constant while its reputation changes.

A version-2 indicator may contain `revoked_at`: the time the source learned that
the assertion was withdrawn. It must be at or after `observed_at` and no later
than snapshot `retrieved_at`. That assertion cannot alert from this version and
appears in `revoked_indicators`. The prior snapshot remains immutable. Replay
with the original snapshot and cutoff reproduces the old decision; reassessment
with the new snapshot is distinct work. Refresh does not rewrite old alerts.

## Reusing an index across batches

The Rust API supports preparing a feed once:

```rust,ignore
let prepared = detectr::PreparedIocs::new(&package, &snapshot)?;
let first = prepared.evaluate(&first_batch)?;
let second = prepared.evaluate(&second_batch)?;
```

The prepared value borrows its package and snapshot immutably. Each evaluation
checks tenant, batch validity and the supplied evaluation cutoff again. A host
can prepare a replacement while readers retain the previous value, then select
the replacement for a new batch. Detectr supplies no mutable global feed cache,
daemon or refresh scheduler.

The index uses bounded exact keys and prefix widths. One snapshot holds at most
4,096 indicators and one package 16 bindings. Batches default to 256 events and
256 alerts; the host may select [per-task limits](execution-modes.md#per-task-event-and-result-budgets).
For IOC matching, `max_matches` bounds alerts, while the independent indicator
contribution bound still applies. Nondefault limits are retained in the receipt. Results allow
1,024 total indicator contributions, with a 2 MiB encoded limit. These bounds
are not a measured throughput or total allocator-memory guarantee. Full remote
databases belong behind Enrichr's scoped acquisition boundary.

Each alert retains the event identity/content digest, package and feed references,
indicator IDs, matched field, canonical indicator value, concrete observed value
and validity deadline. An alert ID remains stable across rebatching of the same
event with the same package and feed. Feed changes may produce a new identity;
Pipelinr decides how to present related alerts and deduplicate delivery retries.
The host must authenticate source authority and retain the pinned input artifacts.
