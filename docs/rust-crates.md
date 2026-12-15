# Rust crates in detectr

## detectr

Evaluates detection rules and produces findings. Use the native adapters to run detections and Pipelinr to schedule or retry them.

Library target `detectr`. Executable `detectr`. [Manifest](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/Cargo.toml) · [Library source](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/src/lib.rs) · [Command source](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/src/main.rs) · [User guide](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/README.md)

## detectr-finding-contract

Defines the version-one identifiers and ECS event for a native Detectr finding. Producers and consumers can compute the same candidate and publication IDs.

Library target `detectr_finding_contract`. [Manifest](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/finding-contract/Cargo.toml) · [Library source](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/finding-contract/src/lib.rs)

## detectr-spec-guest

Exposes the guard used by the Detectr qualification harness. The native Detectr host performs the Sigma evaluation.

Library target `detectr_spec_guest`. [Manifest](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/spec-guest/Cargo.toml) · [Library source](https://github.com/f1b0-gh/detectr/blob/0dbe208f8e7b7c309b880792650bc3535a61dfb5/spec-guest/guest.rs)
