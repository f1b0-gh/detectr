# GUIDE demo: context selection and the difficulty of good labels

This standard-library sample prepares experimental Kumo classification payloads
from preprojected numeric features. It does not run inference or claim detection
accuracy. The supplied data is generated, GUIDE-shaped data: its 100 evaluation
rows are deliberately 90% TruePositive, 5% BenignPositive and 5% FalsePositive.
Those percentages describe this synthetic example, not Microsoft GUIDE.

## Run

From the Detectr repository root, choose a fresh output directory under an owned,
non-symlink `/tmp/detectr/<run>/` (or retain experiment evidence under `local/`):

```sh
mkdir -p local
python3 examples/guide/prepare.py \
  --config examples/guide/config.json \
  --dataset examples/guide/synthetic.json \
  --out local/guide-config-demo
```

The default sample prepares two requests of 64 and 36 queries, each with four
estimators. Its historical population has six rows, so the context budget of 50
selects those six. The parent output directory must exist; an existing run is
never overwritten. A final `manifest.json` records effective settings, input
hashes, query labels for evaluation, class counts/fractions and request artifact
hashes. Each request separates IDs and context distribution from its model
`payload`. Only that payload is intended for a separately qualified experimental
backend. Query labels never enter it.

## Configuration ownership

- `config.json` controls context strategy/row budget, query batch size and finite
  preparation budgets. `inference_config` resolves relative to this file.
- `../advice/config.json` is the shared `detectr.advice-config/2` file containing
  `enabled` and `num_estimators`. Copy it to make a separate experiment choice;
  update the reference accordingly. An omitted or invalid value fails rather
  than silently falling back. Disabled preparation does not read the dataset.
- The existing [deployment manifest](../../adapters/kumo/README.md) retains
  device, model size, weights, software inventory and threads. The model profile
  still owns feature recipe/classes and deployment bindings. This sample does
  not load or replace either artifact.

Context strategy `fixed` selects eligible historical IDs in lexical order.
`retrieved` selects from the supplied ordered `neighbors` list, then canonicalizes
selected IDs for payload order. Neighbor generation is an **upstream input**:
use label-blind retrieval and retain its provenance. This sample does not compute
or verify retrieval similarity. It does verify neighbor membership/uniqueness,
exclude query IDs, and require `context.at < query.at` and
`context.known_at <= query.at`. Insufficient eligible context uses fewer rows;
empty or single-class context is explicitly refused. No class balancing or
implicit production-prior correction is applied. Evaluation rows are unchanged.

Input format is `detectr.guide-features/1`, illustrated by `synthetic.json`:
historical rows carry `id`, `at`, `known_at`, `label`, `features`; query rows carry
`id`, `at`, `label`, `features`, `neighbors`. Times are integer Unix seconds.
Features must share 1–32 numeric/null columns, with finite magnitudes at most
1e12; source provenance must establish that these are available before the
prediction time and exclude leaked outcomes. IDs must identify occurrences
within this dataset, independently of their labels. The three allowed grades
remain distinct; BenignPositive is not counted as an attack.

The retained GUIDE experiment's projector and cohorts are not automatically
imported or relabelled. In particular, GUIDE features do **not** satisfy the
maintained worker's `process_summary_v1` recipe. Do not send these generic
payloads to `adapters/kumo/worker.py`: live GUIDE inference needs its own
qualified experimental adapter. Pipelinr still owns live dispatch and budgets.

## Why the labels matter more than the percentage

The demo separates three inputs: historical features and labels, query features
available at prediction time, and query labels used **only after prediction** for
evaluation. It filters historical eligibility, selects context, prepares a Kumo
payload, and later joins predictions to the untouched query labels by ID. Kumo
receives labeled historical examples and unlabeled queries; context selection
changes those examples, without retraining or correcting the source labels.

A high attack percentage is not enough to describe a dataset. Record the unit
and cohort first. Several evidence rows and alerts can belong to one incident;
counting each as an independent labeled example overweights large incidents.
Our retained GUIDE experiment uses one row per `(OrgId, IncidentId)`, with one
consistent grade per retained incident. That aggregate predicts a grade after
its retained evidence is available; it does not demonstrate early detection.
Do not split evidence from the same incident between context and evaluation.
Keep duplicate occurrences out, and audit repeated feature vectors separately.

The three grades remain separate: TruePositive, BenignPositive and FalsePositive.
BenignPositive is not an attack, and an unreviewed or missing grade is not evidence
of benign activity. A source label may be incomplete, wrong, revised later, or
reflect an analyst's workflow. Record who or what supplied the grade, its unit,
when it became available, and how conflicts/revisions were handled. Selecting
only reviewed alerts can omit much of the benign traffic encountered in service.
Adding class weights or repeating rare examples cannot recover those missing
cases or repair their labels.

For example, an incident observed Monday but confirmed malicious Wednesday must
not supply a labeled example to a Tuesday query. `at` is the historical feature
availability time; `known_at` is the label availability time. The preparer checks
these supplied timestamps, but cannot establish their truth. In the retained
GUIDE experiment, adjudication timestamps were unavailable: `known_at` was
**assumed to be 24 hours after the last retained evidence**, not observed. This
assumption permits an experiment; it does not prove absence of temporal leakage.

Tenant and time boundaries also matter. A chronological split with organizations
shared across cohorts measures a different task from predicting for new
organizations. Keep those populations distinct in reporting. Historical retrieval
must use features available at the prediction cutoff, fit any statistics only on
historical data, and exclude outcome/label fields. The supplied neighbor list is
not verified for those properties by this demo. Using a query's eventual grade
to choose its neighbors would leak the answer.

Keep evaluation prevalence unchanged. Choose the evaluation objective before
comparing methods, and use validation data for selection before examining test
results. A cohort already inspected during earlier experiments is not a fresh
holdout. For three-class grading, inspect macro-F1, balanced accuracy and every
class's precision/recall. For a limited review queue, separately measure how many
true positives are found within the review budget, including sensitivity to tied
scores. Good aggregate grading does not guarantee the best review ordering.

Model scores are not automatically calibrated production attack probabilities.
Production calibration and thresholds need additional representative labeled
traffic, with documented sampling and label availability and a separate holdout.

## Evaluate class skew

Supply predictions as a separate JSON document:

```json
{
  "format": "detectr.guide-predictions/1",
  "preparation_sha256": "SHA256_OF_EXACT_MANIFEST_BYTES",
  "rows": [{"id": "query-000", "prediction": "TruePositive"}]
}
```

Include exactly one prediction for every prepared query. The pin binds the
experiment settings/data; it is not model attestation. Retain real backend
responses and their provenance separately. Changing estimators or context
selection requires new inference; editing a pin does not qualify old scores.

```sh
python3 examples/guide/evaluate.py \
  --run local/guide-config-demo --predictions local/guide-predictions.json
```

The result includes observed class prevalence, per-class precision/recall/F1,
macro-F1, balanced accuracy and ordinary accuracy. For these synthetic labels,
always predicting TruePositive gives **90% accuracy but about 0.316 macro-F1**,
with zero recall for both minority classes. If a class has no true support,
its recall and the full three-class macro metrics are `null`; zero predicted
positives makes precision `null`. No calibration, threshold tuning, resampling,
or representative production attack prevalence is inferred from these metrics.

## Bounds and tests

Inputs are at most 2 MiB each, depth 16 and 100,000 JSON values. Limits are 4,096
historical rows, 1,024 queries, 512 selected context rows, 128 queries/request,
512 requests, 32 MiB total output and 3,600 seconds preparation time. The sample
chooses smaller output/time budgets. The time check is cooperative between
bounded preparation steps; it is not an inference timeout. Invalid documents
fail with no successful stdout. Requests are written before the final manifest;
I/O failure may leave an incomplete directory, which must not be treated as a
completed run.

```sh
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/detectr/your-owned-run/tmp \
  python3 -m unittest discover -s examples/guide -v
```

Tests use generated rows and no model dependencies. Neither these tests nor the
example establish real CPU/GPU inference or GUIDE classification performance.
