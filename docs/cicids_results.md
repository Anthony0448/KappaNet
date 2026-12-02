# CICIDS2017 Random Forest results — December 2, 2026

Actual local runs on the existing CSVs. VM work is postponed. No synthetic fixtures contributed to these measurements.

Monday–Wednesday training; Thursday validation; Friday final testing. Fixed defaults: 200 trees, balanced class weights, seed 42, two workers. No hyperparameter search.

## Results

| Task | Partition | Records | Accuracy | Macro-F1 | Weighted F1 |
|---|---|---:|---:|---:|---:|
| binary | validation | 334,061 | 99.3307% | 0.620872 | 0.991736 |
| binary | test | 477,727 | 89.4844% | 0.848238 | 0.886117 |
| multiclass | validation | 334,061 | 99.1672% | 0.083014 | 0.989673 |
| multiclass | test | 477,727 | 72.4163% | 0.084581 | 0.674722 |

Binary Friday false-positive rate: **0.0958%**.

| Original Friday label | Rows | Binary recall | Seen during training |
|---|---:|---:|---|
| BENIGN | 346,447 | 99.9042% | True |
| Bot | 1,416 | 0.0000% | False |
| DDoS | 128,013 | 63.3701% | False |
| PortScan | 1,851 | 13.7223% | False |

## Data audit

Training: **155,061** sampled cleaned rows, **76** numerical features. Validation/test are not sampled.
Within-partition label conflicts excluded: **4,883 rows**. Exact duplicates removed by partition: `{'train': 241852, 'test': 225476, 'validation': 124907}`.
Training caps are 100,000 benign and 25,000 per original attack class. Preprocessing is fitted only on training data. Raw destination ports and identifying fields are excluded.

## Interpretation and limits

All Friday attack classes (Bot, DDoS, PortScan) were absent from training. Binary detection is uneven and misses every Bot example. Multiclass cannot emit labels it never learned; its unsupported attack recalls are zero. High aggregate multiclass accuracy mainly reflects benign traffic and is not broad attack recognition.
Deduplication greatly reduces repeated PortScan vectors. These results apply to the cleaned benchmark and should not be quoted as accuracy on the original row distribution. Missing timestamps/session identifiers prevent certification of connection-level independence; correlated or near-duplicate flows can remain.
A pilot used global label-conflict exclusions. Its artifacts are retained but superseded because later labels could affect training membership. Strict conflict handling is partition-local and tested for held-out-label invariance. Hyperparameters stayed fixed; no optimization followed pilot or final scores. Because test results have now been examined, further improvement claims need a newly untouched external test dataset.

## Artifacts

- Prepared data/provenance: `data/cicids_strict/` (including manifest, conflicts audit and selected rows).
- Binary pipeline: `models/cicids_binary_strict/model.joblib`.
- Multiclass pipeline: `models/cicids_multiclass_strict/model.joblib`.
- Reports/charts: `results/cicids_binary_strict/` and `results/cicids_multiclass_strict/`.
- Saved-model prediction verified on all 191,033 raw Friday-morning rows, producing the same number of row-ordered predictions. This is a separate CLI check, not an additional independent test set.
- Models and data are Git-ignored local artifacts. Source files and the historical report were preserved.

## Verification

86 tests and 3 subtests passed in 4.47 seconds. Ruff lint, formatting and Git whitespace checks passed. Synthetic regression tests cover duplicate-column checks, label mapping, infinity handling, sampling, strict partitions, exact/conflicting duplicates, held-out-label invariance, train-only imputation, model persistence, unsupported labels and tamper detection. Actual model training, all four held-out evaluations and prediction CLI also completed.
