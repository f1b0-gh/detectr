# Finding identities

Two consumers can see the same detection on different runs. `detectr-finding-contract` gives them the same rules for identifying a candidate and the event published for it.

## Responsibilities

The producer constructs the native event using the versioned fields. A consumer can recompute the candidate and publication identifiers through the public functions. Storage, retries and deduplication decisions belong to the receiving application.

[Library interface](src/lib.rs) · [Features and dependencies](Cargo.toml)
