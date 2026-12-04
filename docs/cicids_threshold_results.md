# Validation-only threshold analysis — December 2, 2026

The saved binary forest and prepared datasets are unchanged. Only the decision cutoff was selected. The original classifier remains the default.

Selected threshold: **0.56**, with decisions `ATTACK score >= threshold`. Validation FPR budget: **0.1%** (331 false positives maximum among 331,882 benign flows). Selection used Thursday only and never loaded Friday.

| Partition | Policy | Attack precision | Attack recall | False positives | FPR | Macro-F1 |
|---|---|---:|---:|---:|---:|---:|
| Validation | original | 46.36% | 16.66% | 420 | 0.1266% | 0.6209 |
| Validation | selected | 24.66% | 4.96% | 330 | 0.0994% | 0.5395 |
| Friday retrospective | original | 99.59% | 61.99% | 332 | 0.0958% | 0.8482 |
| Friday retrospective | selected | 99.67% | 58.38% | 250 | 0.0722% | 0.8314 |

## Interpretation

Validation meets the budget with 330 false positives and 108 of 2,179 attacks detected. Original validation detection was 363 attacks with 420 false positives. The higher threshold reduced precision as well as recall on this shifted distribution.
On Friday the frozen threshold detected 76,638 of 131,280 attacks with 250 false positives. Attack recall and macro-F1 fell relative to the original classifier. The policy was not adjusted after Friday evaluation.
The selected policy is not promoted as a better default. Threshold adjustment alone did not produce useful Thursday detection at the requested FPR limit. More representative training data and independent evaluation remain necessary. No forest retraining, probability calibration, multiclass changes or VM execution occurred.
The FPR budget is an empirical validation-flow constraint, not a guarantee on a new network. Friday results had already been inspected, so its comparison is retrospective. Attack families differ between days. Correlated flows do not establish session-independent statistical error bounds.

## Artifacts

`results/cicids_binary_strict/threshold_validation/`: read-only policy JSON, candidate thresholds.csv, original/selected validation metrics, per-original-label recall, comparison CSVs, precision_recall.png and recall_fpr.png.
`results/cicids_binary_strict/test_threshold_001/`: frozen Friday metrics, confusion matrix and importance charts, per-original-label recall and policy hash.
`results/cicids_binary_strict/friday_morning_threshold_predictions.csv`: 191,033 row-ordered saved-model predictions. These are a CLI verification, not a further independent test set.
Policy provenance records the model, prepared manifest, validation artifact SHA256, ordered features, selection rule and exact budget counts. Model/data hashes were verified unchanged. Existing reports are preserved.

## Verification

**101 tests and 3 subtests passed** in 4.68 seconds. Ruff lint, formatting and Git whitespace checks passed. The full suite needed permission for its existing loopback HTTP test; no VMs or external systems were contacted.
Synthetic tests cover class-column ordering, malformed probabilities, tied scores, exact integer FP budgets, inclusive threshold comparison, zero-detection results, deterministic selection, policy/task/schema/model provenance, validation-only data loading, held-out-label invariance and threshold-aware evaluation. Real validation selection, retrospective Friday scoring and threshold-aware prediction also completed.
