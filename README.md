# KappaNet: CICIDS2017 supervised Random Forest

For VM-adapted binary and multiclass models, use the [campaign collection and training workflow](docs/vm_adaptation.md). It collects a predeclared 6/3/3 campaign split, selects on validation, and compares candidates with the frozen models on untouched test campaigns.

For automated two-VM collection, use the [mixed-traffic launchers](docs/automated_mixed_lab.md): benign HTTP/SSH/FTP alongside nine categories of bounded attack attempts, including Hulk-style and GoldenEye-style HTTP workloads. Capture-only mode supports Ubuntu ARM64 and x86_64; Java extraction remains a later Linux x86_64 step.

The original model workflow trains offline on the existing CICIDS2017 CSVs. The
adaptation workflow above trains separate candidates from new VM campaigns.
New PCAP extraction uses the **original
Java [ahlashkari/CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter)**, pinned
to a source commit; the similarly named Python package has been removed.
See [Java extractor setup and pilot validation](docs/cicflowmeter.md) before
collecting a VM test dataset. Existing CICIDS2017 CSV training needs no extractor.

Evaluate the newly uploaded nine-category capture with the [Colab workflow](docs/colab_mixed_evaluation.md). It packages the original ZIP and both frozen models for native Linux extraction and reproducible scoring.

For poor scores, use the [local diagnostic audit](docs/colab_mixed_evaluation.md#diagnose-a-completed-result-locally) to reproduce predictions, recheck flow labels and compare all 76 features with the training partition before changing models.

The [Phase 4 native replay pilot](docs/phase4_native_pilot.md) documents the verified
VM PCAP comparison and the command to reproduce it with both frozen models. See the
[completed experiment report](KappaNet_Experiment_Report.md) for the full study. The
[generated traffic archive index](artifacts/generated-traffic/README.md) lists the original lab captures.

The next [BENIGN/PortScan VM evaluation](docs/vm_attack_evaluation.md) includes a fixed collection schedule, full-flow dataset builder, and evaluation of both frozen models. Actual attack collection and Linux extraction remain required.

Two separate protocols are available for binary (`BENIGN` / `ATTACK`) and multiclass models. The **closed-set experiment below** gives each evaluated category training examples and measures within-dataset classification. The preserved **day-held-out baseline** trains Monday–Wednesday, validates Thursday and tests Friday, so its held-out attack families are unseen. These tasks must not be ranked as directly comparable results. See [day-held-out methodology](docs/cicids.md) and [closed-set results](docs/cicids_closedset_results.md).

Actual executed results and limitations: [CICIDS results](docs/cicids_results.md).

## Closed-set experiment

The current additional experiment learns each evaluated attack category from the existing CSVs. It uses one 70/15/15 split of exact feature groups, not a day/session split. Classes need at least 100 distinct unambiguous vectors. Every included original class appears in all partitions. Exact duplicates are collapsed, conflicting groups excluded, and rare classes reported separately. Near-duplicate/connection leakage remains possible without session metadata.

```bash
python ml/cicids.py prepare --protocol closed-set --min-class-size 100 \
  --input data/raw --output data/cicids_closedset
python ml/cicids.py train --data data/cicids_closedset --task binary \
  --output models/cicids_closedset_binary
python ml/cicids.py train --data data/cicids_closedset --task multiclass \
  --output models/cicids_closedset_multiclass
python ml/cicids.py evaluate --data data/cicids_closedset \
  --model models/cicids_closedset_binary/model.joblib --split validation \
  --output results/cicids_closedset_binary/validation
python ml/cicids.py evaluate --data data/cicids_closedset \
  --model models/cicids_closedset_multiclass/model.joblib --split validation \
  --output results/cicids_closedset_multiclass/validation
```

After fixing model settings, evaluate each model with `--split test` and fresh `.../test` output paths. This run uses the same fixed defaults throughout: 200 trees, balanced weights, seed 42, two workers; no tuning or threshold adjustment.

```bash
python ml/cicids.py evaluate --data data/cicids_closedset \
  --model models/cicids_closedset_binary/model.joblib --split test \
  --output results/cicids_closedset_binary/test
python ml/cicids.py evaluate --data data/cicids_closedset \
  --model models/cicids_closedset_multiclass/model.joblib --split test \
  --output results/cicids_closedset_multiclass/test
python ml/cicids.py predict --model models/cicids_closedset_multiclass/model.joblib \
  --input data/raw/Friday-WorkingHours-Morning.pcap_ISCX.csv \
  --output results/cicids_closedset_multiclass/friday_morning_predictions.csv
```

Existing output paths refuse overwrite. Prediction in that example verifies the CLI on a raw source file already used by this cohort; it is not independent evaluation. For unseen records pass a new matching-schema CSV, with or without Label.

`split_assignments.csv` records the complete supported cohort assignment, fingerprints, representative source/zero-based record index, duplicate multiplicity and whether each row survived the training cap. `selected_rows.csv` records the actual model records. Source-file membership can overlap; fingerprint membership cannot. Binary/multiclass models share the same prepared rows and split.

See [closed-set results](docs/cicids_closedset_results.md) for measured outcomes and the limits of comparing them to the day-held-out experiment.

## Reproduce the preserved day-held-out baseline

Use the existing virtual environment, or install the locked dependencies:

```bash
uv sync --frozen --python 3.13
source .venv/bin/activate
python ml/cicids.py prepare --input data/raw --output data/cicids_strict
python ml/cicids.py train --task binary --output models/cicids_binary_strict
python ml/cicids.py train --task multiclass --output models/cicids_multiclass_strict
```

Defaults: 200 trees, balanced weights, model/sampling seed 42, two workers. Training caps are 100,000 benign and 25,000 per original attack label; only training data are sampled. Adjust `--benign-cap` / `--attack-cap` when preparing, or `--trees` / `--jobs` when training. New configurations require fresh output directories.

Evaluate validation data before choosing any parameter changes:

```bash
python ml/cicids.py evaluate --model models/cicids_binary_strict/model.joblib \
  --split validation --output results/cicids_binary_strict/validation
python ml/cicids.py evaluate --model models/cicids_multiclass_strict/model.joblib \
  --split validation --output results/cicids_multiclass_strict/validation
```

After freezing configuration, evaluate final test data:

```bash
python ml/cicids.py evaluate --model models/cicids_binary_strict/model.joblib \
  --split test --output results/cicids_binary_strict/test
python ml/cicids.py evaluate --model models/cicids_multiclass_strict/model.joblib \
  --split test --output results/cicids_multiclass_strict/test
```

Predict another CIC-format CSV, with or without its Label column:

```bash
python ml/cicids.py predict --model models/cicids_binary_strict/model.joblib \
  --input data/raw/Friday-WorkingHours-Morning.pcap_ISCX.csv \
  --output results/cicids_binary_strict/friday_morning_predictions.csv
```

Predictions preserve input row order. Only load locally trusted joblib files. Models, reports and prepared data already generated in this session must not be overwritten; use different output paths to reproduce. Output creation fails explicitly if a directory/file already exists.

## Data and artifacts

- `lab/cicids.py` and `ml/cicids.py`: CIC-specific preparation, training, evaluation and prediction.
- `data/cicids_strict/manifest.json`: source hashes, schema, fixed partitions, cleaning counts, distributions and sampling policy.
- Prepared train/validation/test joblib files, a selected-row audit and conflicting-row audit. Staging chunks retain the source features for reproducibility; chunk indices map back to source files through import order.
- `models/cicids_{binary,multiclass}_strict/`: fitted pipelines and training metadata.
- `results/cicids_{binary,multiclass}_strict/`: JSON/CSV metrics, per-original-label recall, false-positive rates, confusion matrices and importance PNGs.

The eight local source CSVs contain 2,830,743 rows. Original files are never rewritten. Cleaning substantially changes the empirical distribution; report exact exclusions rather than treating the cleaned benchmark as the original dataset. Session/day correlation and missing connection identifiers limit independence claims.

Tests: `uv run --frozen pytest -q`; static checks: `uv run --frozen ruff check .`.

## Preserved work

The [historical experiment report](KappaNet_Experiment_Report_1.md), [baseline registry](baselines/README.md), VM scripts and previous dataset utilities remain preserved. The [manual VM workflow](docs/vm_workflow.md) describes the separate lab window experiment; [Java extraction](docs/cicflowmeter.md) produces flow records for testing the saved CICIDS models. Do not feed VM datasets into the CIC-specific model without verifying feature definitions, units and ordered schema. No equivalence between lab scenarios and CIC attack categories is assumed.

Pilot artifacts under `data/cicids`, `models/cicids_binary`, `models/cicids_multiclass` and corresponding results are superseded: their global label-conflict audit could let later labels affect training exclusions. Only the `strict` paths above are the final pipeline. No hyperparameters were selected using pilot scores; final defaults remain fixed at 200 trees.

## Binary decision-threshold analysis

The forest can remain frozen while a separate decision policy is selected from **Thursday validation only**:

```bash
python ml/cicids.py tune-threshold --model models/cicids_binary_strict/model.joblib \
  --max-fpr 0.001 --output results/cicids_binary_strict/threshold_validation
python ml/cicids.py evaluate --model models/cicids_binary_strict/model.joblib \
  --split test --decision-policy results/cicids_binary_strict/threshold_validation/decision_policy.json \
  --output results/cicids_binary_strict/test_threshold_001
python ml/cicids.py predict --model models/cicids_binary_strict/model.joblib \
  --decision-policy results/cicids_binary_strict/threshold_validation/decision_policy.json \
  --input data/raw/Friday-WorkingHours-Morning.pcap_ISCX.csv \
  --output results/cicids_binary_strict/friday_morning_threshold_predictions.csv
```

Those output paths already contain this run; use fresh paths to reproduce. Policies are separate read-only JSON files and commands refuse overwrite. Model, feature-order, manifest and evaluation validation-artifact hashes are checked. Without `--decision-policy`, evaluation/prediction retains the original classifier behavior. Only trusted local joblib models should be loaded.

Selection maximizes attack TP under `floor(max_fpr × benign validation count)`, then minimizes FP, then chooses the highest threshold. Decisions use `ATTACK score >= threshold`; score ties cannot be split. An above-maximum threshold permits zero alerts; such a zero-detection result is explicitly flagged as unusable. No forest retraining or probability calibration is performed. Thresholds are not guaranteed to meet the same FPR on other data.

The selected 0.56 threshold met the 0.1% validation FPR budget but substantially reduced recall. It is an analyzed tradeoff, **not a recommended replacement default**. Friday comparisons are retrospective because those labels/results were already inspected. See [threshold results](docs/cicids_threshold_results.md) for actual metrics and charts.

## Optional stronger connection/time grouping

The closed-set experiment works with the original CSVs. A stronger connection/time grouping study would need richer **GeneratedLabelledFlows.zip** metadata, which are not currently accessible. The [intake checker](docs/cicids_metadata_next.md) remains available if that archive becomes accessible. It does not substitute feature fingerprints for session identity or certify independence from missing metadata.

## Sharing the models with teammates

Commit source code, manual VM preparation scripts, nonsecret configuration examples, documentation, `pyproject.toml`, `uv.lock`, and `requirements.txt`. The ignore rules also allow exactly these current model artifacts:

```text
models/cicids_closedset_binary/model.joblib
models/cicids_closedset_binary/training.json
models/cicids_closedset_multiclass/model.joblib
models/cicids_closedset_multiclass/training.json
```

The weights total about 22 MB. Every other model artifact stays ignored until explicitly selected. Keep raw/prepared data, captures, generated result directories/predictions, runtime files, environments, caches, credentials, and the entire root `tests/` directory out of commits. Curated research summaries in `docs/` remain shareable. Do not force-add ignored files.

After cloning, install the locked environment from the repository root:

```bash
uv sync --frozen --python 3.13
```

The saved bundles include both imputation and Random Forest classification. No retraining, VM, or dataset download is needed merely to load them. Use the saved training environment; cross-version scikit-learn pickle compatibility is not guaranteed. Only load model files from a trusted source.

```python
from pathlib import Path
import joblib
import pandas as pd

bundle = joblib.load(Path("models/cicids_closedset_binary/model.joblib"))
# For multiclass, use models/cicids_closedset_multiclass/model.joblib.
features = bundle["features"]  # Ordered numerical schema; identifiers are excluded.
print(bundle["pipeline"].classes_)  # Actual model output labels.
print(bundle["training_labels"])   # Original CIC categories covered by training.

# Your own numerical feature records, with the normalized schema in training.json:
records = pd.read_csv("my_feature_records.csv")
x = records.loc[:, features].apply(pd.to_numeric, errors="raise")
x = x.replace([float("inf"), float("-inf")], float("nan"))
predictions = bundle["pipeline"].predict(x)
```

`training.json` documents the 76 ordered input features, original training labels, task, protocol, package versions, model parameters and prepared-manifest hash. The multiclass model covers 12 categories including BENIGN; Heartbleed, Infiltration and SQL injection are excluded. The binary model maps the supported attack categories to ATTACK; it is not independently validated for the excluded categories.

Teammates can create their own local `tests/` folder and run:

```bash
uv run --frozen pytest tests/ -q
```

Tests are deliberately not distributed in Git, so a fresh clone contains no shared test suite. An empty local test directory produces pytest's normal "no tests collected" result. Write local tests for bundle loading, feature order, missing/infinite input handling, persistence and prediction output. Synthetic records can check behavior and shape, but meaningful accuracy/recall assertions require suitable labeled evaluation data; the large datasets and prepared split artifacts are not included in Git. Do not silently use a different split and compare it with the documented scores.

For raw CIC-format CSVs (including original header names), use `ml/cicids.py predict` as documented above; that CLI performs the source-column normalization. The Python example expects already normalized numerical feature names.

Review changes before committing. Tracking removal of previously committed tests will appear as staged deletions, while local test files remain available and ignored. No commit or push is performed by the ignore-rule update.
