# Reproduce the offline results

Run these commands from the repository root on macOS or Linux with Python 3.13, `uv`, and `unzip`. Each replay uses a fresh temporary directory. The [evidence index](../artifacts/evaluations/README.md) lists the archived inputs and outputs by experiment. Use the frozen model files from this repository.

## Phase 3 and Phase 4 timing challenges

The window models use scikit-learn 1.8.0. The challenge commands apply the original development bundles and thresholds.

```bash
work=$(mktemp -d)
captures=artifacts/generated-traffic/local-windows
evidence=artifacts/evaluations/local-windows
window_deps=experiments/local_windows/phase4/requirements.txt

uv run --no-project --python 3.13 --with-requirements "$window_deps" \
  python KappaNet_Phase3/analyze.py \
  "$captures/phase-03/challenge/captures_phase3.zip" "$work/phase3" \
  --bundle "$evidence/phase-03/frozen-bundle.joblib"

unzip -p "$evidence/phase-04/development.zip" bundle.joblib > "$work/phase4.joblib"
uv run --no-project --python 3.13 --with-requirements "$window_deps" \
  python experiments/local_windows/phase4/analyze.py \
  "$captures/phase-04/challenge/captures_phase4.zip" "$work/phase4" \
  --bundle "$work/phase4.joblib"
```

Both challenges contain 120 windows, including 20 positives. Compare `metrics.csv` and `predictions.csv` with the [Phase 3 exports](../Phase%203%20challenge/KappaNet_phase3_challenge_results/) and the [Phase 4 challenge archive](../artifacts/evaluations/local-windows/phase-04/challenge.zip). Floating-point scores can differ in their final digits across machines. For the earlier experiments, see the [Phase 1](../KappaNet_PCAP/README.md), [Phase 2](../KappaNet_Phase2/GUIDE.md), [Phase 3](../KappaNet_Phase3/GUIDE.md), and [Phase 4](../experiments/local_windows/phase4/GUIDE.md) guides. To replay the Colab notebooks, [build their upload packages](notebook-packages.md).

## Frozen CICIDS2017 models on archived flows

The two CIC models use the repository lockfile with scikit-learn 1.9.1. Use a fresh temporary directory if you run this section on its own.

```bash
work=$(mktemp -d)
evidence=artifacts/evaluations
uv sync --frozen --python 3.13

mkdir "$work/smoke"
unzip -p "$evidence/cic-smoke/results.zip" traffic.pcap_Flow.csv > "$work/smoke-raw.csv"
uv run --frozen python experiments/cic_smoke/score.py \
  "$work/smoke-raw.csv" "$work/smoke" --models models

unzip -p "$evidence/cic-phase4/native-comparison.zip" native_normalized.csv > "$work/phase4-flows.csv"
for task in binary multiclass; do
  uv run --frozen python ml/cicids.py predict \
    --model "models/cicids_closedset_${task}/model.joblib" \
    --input "$work/phase4-flows.csv" --output "$work/phase4-${task}.csv"
done

uv run --frozen python experiments/cic_integration/score_frozen_binary.py \
  "$evidence/mixed/results.zip" models/cicids_closedset_binary "$work/mixed"
```

The smoke models both accept all 24 rows. The Phase 4 native scoring yields two binary alerts and one multiclass alert across 2,893 flow rows. The [Mac reference predictions](../artifacts/evaluations/cic-phase4/mac/phase4_predictions.csv) map those rows to 1,450 TCP connections. The mixed replay checks all 4,708 saved binary decisions before writing metrics and per-flow scores.

For a fresh extraction from the Phase 4 PCAPs, follow the [x86-64 Linux Java replay](phase4_native_pilot.md). The [full CIC workflow](cic-workflow.md) documents training and benchmark reproduction with the original CICIDS2017 CSVs.
