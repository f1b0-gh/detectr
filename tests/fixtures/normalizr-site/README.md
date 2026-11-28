# Normalizr site projection fixtures

These literal rows come from Normalizr's `site_scenar` example and its verified
Polars JSONL output. Paris and Lyon Windows use identical Scenar raw bytes; the
site is a synthetic trusted installation assignment. The Zeek row shares Paris
through a separate configured route. Reproduce with Normalizr's maintained
`docs/trusted-site.md` example. Select the first accepted Sysmon event 10 whose
target executable ends in `/lsass.exe`, and the first Zeek connection.

`sources.json` retains source contract/custody pins, original ordinal and accepted
slice offset for these fixture rows. The original full receipts, JSON/Parquet
verification and qualification output belong to ignored run evidence. Detectr's
test exercises projection and Sigma semantics on these retained accepted slices;
Normalizr owns verification of the original full artifacts.
