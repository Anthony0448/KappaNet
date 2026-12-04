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

## File availability

The repository includes the generic VM generator and capture source
(`vm1-generator/`, `vm2-victim/`, `lab/traffic.py`, and `lab/capture.py`), the native
replay comparison script, and three evidence files under `docs/results/cic_native/`:
`summary.csv`, `feature_comparison.csv`, and `comparison_metadata.json`.

The following reproduction inputs are external and are not supplied by a clone:

- `captures_phase4.zip`, containing `manifest.json` and the five challenge PCAPs.
  Use the archive with the SHA-256 recorded above; a new capture is a new experiment.
- The `mac/` directory from `CIC_Native_Replay.zip`, containing `metadata.json`,
  `normalized_flows.csv`, and `phase4_predictions.csv`.
- The Phase 4 collection/analysis sources referenced in the report, including
  `sender.py`, `collect.sh`, and `analyze.py`. These are needed to inspect or repeat
  the original collection procedure; the replay command only needs the two inputs above.

Obtain these files from the original experiment owner. The generic generator in
this repo is a separate workflow and does not recreate the Phase 4 workload.
Generated PCAPs, journals, capture logs, and processed datasets are intentionally
excluded by the repository's data/runtime ignore rules. The committed summaries
allow consistency checks but cannot replace packet-level replay inputs. This
pilot supplies benign false-alarm evidence, not labeled attack-recall results.

## Reproduce on x86-64 Linux

Follow [the Java setup guide](cicflowmeter.md), then use the original Phase 4 challenge ZIP and the `mac/` directory from the companion `CIC_Native_Replay.zip`. That directory contains `metadata.json`, `normalized_flows.csv`, and `phase4_predictions.csv`. Run from this repository with the locked Python environment active:

```bash
python processing/compare_phase4_native.py \
  --capture /path/to/captures_phase4.zip \
  --mac /path/to/CIC_Native_Replay/mac \
  --output results/phase4_native_replay
```

The command verifies the capture and model hashes, retains native raw CSVs and logs, and writes the re-scored predictions. Review `summary.csv` for row pairing and model agreement. `feature_comparison.csv`, `paired_differences.csv`, and the unmatched-row exports identify any discrepancies.
