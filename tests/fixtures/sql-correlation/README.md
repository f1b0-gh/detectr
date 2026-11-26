---
type: reference
title: SQL correlation continuation fixture
description: Retained contribution input for restoration and structural validation.
status: stable
---

# SQL correlation continuation fixture

`input.json` is a `SqlCorrelationAssessmentInput` emitted by the SQL evidence
adapter using a disposable Antalya source. Two synthetic events each match two
detections. All four contribution references remain; the projection contains two
distinct events with their original microsecond timestamps and process fields.

`tests/sql_correlation_input.rs` uses this input for restoration and structural
validation. The compiler digest is synthetic; table UUID and query metadata are
retained fixture values. The fixture supplies no production source, compiler or
provider authority. Live execution checks use `tests/sql_live.rs` and its
[disposable server command](../../../docs/sql.md#targeted-checks-after-a-detection).
