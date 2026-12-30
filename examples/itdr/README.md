# Cloud withdrawal rules

The [example adapter](projection.rs) converts a verified Normalizr `itdr.cloud/1` JSONL envelope into a native batch. Supply the independently retained input digest and the SHA-256 of the raw acquisition receipt. The host supplies the
tenant and endpoint. Use one receipt per ordered export.

```sh
cargo run --locked --example itdr -- "$TENANT" "$ENDPOINT" "$RECEIPT_SHA" "$INPUT_SHA" envelope.jsonl > batch.json
detectr match examples/itdr/package.json batch.json > matches.json
detectr finding-publications matches.json "$(sha256sum matches.json | cut -d' ' -f1)" batch.json > findings.json
```

The projection bounds the input to 64 rows and 2 MiB. It rejects duplicate event IDs,
unknown fields, caller-supplied detection state and invalid marker combinations.
A withdrawal takes effect after the identified write for the same provider, source
and actor. For inventory, the marker precedes the comparison in that row. The
projection preserves file order even for identical timestamps. Each occurrence ID
binds the tenant, endpoint, receipt and one-based line number as required by Alertr.

The Sigma package selects a successful object write or a credential still listed after
withdrawal. A rejected request and an absent key are controls. The matches establish
neither malicious intent nor a provider-side revocation. No state carries over to another batch.
