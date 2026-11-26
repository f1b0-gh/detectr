# Retained SQL correlation input

`input.json` was emitted by Detectr's SQL evidence adapter after a verified query
against the disposable pinned Antalya fixture. Two synthetic events each match
two detections. The four exact contribution references remain; the projection
contains two distinct events with original microseconds and process fields.

This is a restore/structural-validation regression fixture, not a live database
reference or proof of production source, compiler or provider authority. The
fixture deployment's compiler digest is explicitly synthetic. Its table UUID and
query metadata identify the completed disposable test. Full live qualification
and source pins are recorded under `local/evidence/sql-evidence/`.
