# Phase 4 native CICFlowMeter replay

The frozen closed-set binary and multiclass Random Forests were evaluated on five existing Phase 4 HTTP challenge sessions. All evaluated connections were benign, including the repeated-cluster windows in the separate Phase 4 timing experiment. The replay filters to bidirectional TCP port 8000 traffic between the two lab VMs and excludes UDP timing markers.

## Verified result

| Model | False alarms per flow row | False alarms per TCP connection |
|---|---:|---:|
| Binary | 2/2,893 | 2/1,450 |
| Multiclass | 1/2,893 | 1/1,450 |

Both affected connections were in the same 10-SYN repeated-cluster window in `challenge_0`. The one multiclass alert was labeled `DoS Hulk`. A connection counts as alerted if any of its exported flow rows alerted.

Native Java CICFlowMeter accounted for 14,502 filtered TCP packets with zero discarded. All 2,893 exported rows paired with the Mac replay. All 219,868 values across the 76-feature input agreed within relative and absolute tolerances of `1e-12`. Both frozen models made identical decisions on every paired row. The verified inputs were:

- Partner base commit `b433245805bca8112a880878bde1fdb13ce84a9b`.
- Java CICFlowMeter commit `98a5ebad0df579cc8b43eedd3421b3ae87699901`.
- Phase 4 challenge archive SHA-256 `c267199449eaf5c53051bb94cb33b469414ccb9fac42608a04f2ac7a3650faa2`.

This pilot measures benign false alarms on one lab workload. It leaves attack recall and feature-value parity with the original CICIDS2017 training export open.

[Replay summary](results/cic_native/summary.csv) · [Feature comparison](results/cic_native/feature_comparison.csv) · [Provenance](results/cic_native/comparison_metadata.json) · [Completed report](../KappaNet_Experiment_Report.md)

## Reproduce on x86-64 Linux

Follow [the Java setup guide](cicflowmeter.md), then use the [original Phase 4 challenge ZIP](../artifacts/generated-traffic/local-windows/phase-04/challenge/captures_phase4.zip) and the bundled [Mac replay reference](../artifacts/evaluations/cic-phase4/mac/). That directory contains `metadata.json`, `normalized_flows.csv`, and `phase4_predictions.csv`. Run from this repository with the locked Python environment active:

```bash
python processing/compare_phase4_native.py \
  --capture artifacts/generated-traffic/local-windows/phase-04/challenge/captures_phase4.zip \
  --mac artifacts/evaluations/cic-phase4/mac \
  --output results/phase4_native_replay
```

The command verifies the capture and model hashes, retains native raw CSVs and logs, and writes the re-scored predictions. Review `summary.csv` for row pairing and model agreement. `feature_comparison.csv`, `paired_differences.csv`, and the unmatched-row exports identify any discrepancies.

The [archived native comparison](../artifacts/evaluations/cic-phase4/native-comparison.zip) also supports [re-scoring on macOS or Linux](reproduce.md#frozen-cicids2017-models-on-archived-flows).
