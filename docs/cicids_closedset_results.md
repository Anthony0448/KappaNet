# Closed-set CICIDS2017 benchmark — December 2, 2026

**Within-dataset classification, not independent-session or unseen-attack validation.** All evaluated original classes occur in training. No VM, new download, parameter search or threshold adjustment was used. Prior experiments remain preserved.

## Fixed protocol

Normalize the original CSVs using the existing 76 numerical features. Exclude identifiers/destination port. Define exact groups by SHA256 of canonical numerical values before imputation. Establish the cohort before assigning any new partitions: exclude conflicting-label groups, collapse exact duplicates, exclude classes with fewer than 100 unique unambiguous vectors. This label-aware cohort curation simplifies the task and changes its class distribution; it is not an evaluation of every raw flow.
Per eligible class: sort fingerprints, shuffle with seed 42, allocate floor(70%) train, floor(15%) validation, remainder test. Fit median imputation exclusively on training rows. Training caps: 100,000 BENIGN and 25,000 per attack class. Validation/test are unsampled after cleaning. Both models use the same split, 200 trees, balanced class weights, seed 42 and two workers.

Supported classes: **12** (including BENIGN). Training records: **174,804**. Validation: **334,996**. Test: **335,014**.
Conflicting raw rows excluded: **82,393**. Exact duplicate rows collapsed afterward: **514,929**. Excluded unique-class counts: `{'Infiltration': 36, 'Web Attack - Sql Injection': 21, 'Heartbleed': 11}`. These classes are not supported or evaluated by either new model.

## Actual results

| Model | Partition | Accuracy | Macro-F1 | Weighted F1 |
|---|---|---:|---:|---:|
| binary | validation | 99.8170% | 0.996433 | 0.998173 |
| binary | test | 99.8311% | 0.996706 | 0.998313 |
| multiclass | validation | 99.5281% | 0.844213 | 0.995914 |
| multiclass | test | 99.5478% | 0.850989 | 0.996076 |

Binary attack precision **99.12%**, recall **99.76%**, FPR **0.1567%**. This baseline was not constrained to the previous 0.1% threshold-policy budget.

| Multiclass label | Test support | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| BENIGN | 284579 | 99.97% | 99.55% | 0.9976 |
| Bot | 213 | 25.78% | 97.18% | 0.4075 |
| DDoS | 19203 | 99.75% | 99.88% | 0.9981 |
| DoS GoldenEye | 1544 | 96.61% | 99.74% | 0.9815 |
| DoS Hulk | 25908 | 98.81% | 99.75% | 0.9928 |
| DoS Slowhttptest | 785 | 88.32% | 99.24% | 0.9346 |
| DoS slowloris | 808 | 96.75% | 99.63% | 0.9817 |
| FTP-Patator | 891 | 96.53% | 99.89% | 0.9818 |
| PortScan | 279 | 91.33% | 98.21% | 0.9465 |
| SSH-Patator | 484 | 91.83% | 99.79% | 0.9564 |
| Web Attack - Brute Force | 221 | 65.80% | 80.09% | 0.7224 |
| Web Attack - XSS | 99 | 26.62% | 37.37% | 0.3109 |

## Interpretation

The model can distinguish many known categories within this cleaned dataset. Aggregate accuracy hides low Bot precision and weak XSS detection; inspect per-class metrics before calling this a reliable multiclass detector.
Exact duplicates cannot cross partitions, but related connections, adjacent flows and near duplicates may. Capture-specific signatures can occur on both sides of the split. Timestamp/session metadata are unavailable. Class-covered sampling does not demonstrate capture-independent generalization or deployment readiness.
The preserved day-held-out model answers a different question, involving attack families absent from training. Its lower scores cannot be directly ranked against this closed-set experiment as an algorithmic improvement. Global conflict curation here defines a new cohort before partition assignment; the old strict-day protocol retains its partition-local conflict handling.
Raw source files also fed previous exploratory work; these test rows are newly reserved for this protocol, not an untouched external corpus. Do not repeatedly tune against the reported test set. Future validation should use independent captures or a compatible external dataset.

## Artifacts and verification

- `data/cicids_closedset/`: manifest/source hashes, complete split_assignments.csv, selected_rows.csv, conflicts.csv with representative source references, class audit and prepared datasets.
- `models/cicids_closedset_binary/model.joblib` and `models/cicids_closedset_multiclass/model.joblib`: saved pipelines and training metadata.
- `results/cicids_closedset_{binary,multiclass}/{validation,test}/`: JSON/CSV metrics, original-class recall, per-class FPR, confusion matrices and importance charts.
- `results/cicids_closedset_multiclass/friday_morning_predictions.csv`: 191,033 raw-source predictions verifying the saved-model CLI, not another independent evaluation.
- Every actual prepared row fingerprint and label was checked against selected-row audit assignments; no cross-partition exact overlap was found. Prepared artifact hashes and the preserved strict binary model hash were verified.
- **110 tests and 3 subtests passed** in 4.37 seconds; lint and formatting checks passed. Regression tests cover rare classes, conflicting/duplicate groups, class coverage, deterministic fingerprint assignments, training caps, shared datasets, protocol-specific CLI defaults, persistence/prediction paths and preservation of prior behavior.
