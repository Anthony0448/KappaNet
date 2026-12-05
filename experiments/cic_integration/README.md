# Phase 4 benign-flow integration pilot

The partner's `CIC` branch was fetched at commit `b433245805bca8112a880878bde1fdb13ce84a9b`. It switched to the original Java CICFlowMeter at `98a5ebad0df579cc8b43eedd3421b3ae87699901`. Both closed-set model artifacts and their `training.json` files matched the previous CIC snapshot byte-for-byte. The replay calls the partner's CSV adapter and its regular prediction CLI. [Partner commit](https://github.com/Anthony0448/KappaNet/commit/b433245805bca8112a880878bde1fdb13ce84a9b) · [Pinned Java source](https://github.com/ahlashkari/CICFlowMeter/tree/98a5ebad0df579cc8b43eedd3421b3ae87699901)

## Mapping and validation

The Java output maps to 76 unique numeric columns in the order required by both manifests. The adapter preserves the Java numeric values and units, excludes identifiers from prediction, and discards the extractor's placeholder label. See [the verified mapping](../../artifacts/evaluations/cic-phase4/feature-mapping.csv).

The native CICFlowMeter frontend requires x86-64 Linux. This Mac replay uses a bounded Ethernet/IPv4/TCP decoder and the pinned Java flow engine with its original flow timeout, activity timeout, and CSV serializer. I checked the replacement decoder against the original x86-64 Java output on the known-benign smoke PCAP. All 24 rows and their 76 values matched within numerical tolerance, including the endpoints and timestamps. The check covers that HTTP capture. Feature-value parity against the original CICIDS2017 training CSVs remains open.

## Exploratory Phase 4 results

The available Phase 4 raw archive contains the five challenge sessions. All traffic on TCP port 8000 was benign for this evaluation, including the repeated-cluster windows. The replay excluded the UDP schedule markers. The exporter accounted for all 14,502 TCP packets and produced 2,893 flow rows from 1,450 connections. Counts by connection mark a connection as alerted if any of its rows triggered an alert. The original development PCAP ZIP was previously replayed for the window report and was unavailable for this check.

| Frozen model | False alarms by flow row | False alarms by connection |
|---|---:|---:|
| Binary | 2/2,893 (0.069%) | 2/1,450 (0.138%) |
| Multiclass | 1/2,893 (0.035%) | 1/1,450 (0.069%) |

All alerts came from two benign connections in `challenge_0`, window 9, a 10-SYN repeated-cluster window. The multiclass model labeled one of those connections' rows `DoS Hulk`. The remaining four sessions and the other active profiles had zero alerts. Idle windows had no flows to classify. This is an exploratory false-alarm check on one lab workload. Attack recall requires compatible positive examples.

[Results by session, profile and volume](../../artifacts/evaluations/cic-phase4/false-alarms.csv) · [Per-flow predictions](../../artifacts/evaluations/cic-phase4/mac/phase4_predictions.csv) · [Capture and model provenance](../../artifacts/evaluations/cic-phase4/mac/metadata.json)

## Compare the native Linux extractor in Colab

Open [CIC_Native_Replay.ipynb](CIC_Native_Replay.ipynb) in an x86-64 CPU runtime. Build [CIC_Native_Replay.zip from a clone](../../docs/notebook-packages.md) and upload it first and the original [Phase 4 challenge capture ZIP](../../artifacts/generated-traffic/local-windows/phase-04/challenge/captures_phase4.zip) at the second prompt. The bundle includes the partner's reviewed extraction and prediction code, both frozen models, and the saved Mac reference. Colab downloads the pinned public Java source and runs the partner's native jNetPcap workflow.

The replay takes a TCP-only view of each of the original five PCAPs and checks its packet count against the Mac run. The comparison pairs rows by session, direction, ports, protocol, and timestamp. If a key has several rows, it uses the 76 numeric feature values to align them, prioritizing full matches. The tolerance is `rtol=1e-12` and `atol=1e-12`. It also reports exact numeric matches and unmatched rows.

The notebook downloads `CIC_Native_Comparison.zip`. Check `summary.csv` for all 2,893 rows paired, the same count of full 76-feature matches, and zero prediction disagreements for both models. Those are the parity criteria. `feature_comparison.csv`, `paired_differences.csv`, and the two unmatched-row CSVs give the breakdown if there are differences. Raw Java exports, filtered PCAPs, and extraction logs are also retained.

### Verified native result

The returned Colab comparison met all three criteria. All **2,893** rows paired across the five sessions with zero unmatched rows. All **219,868** numerical comparisons passed the recorded tolerance, including **214,242** exact numeric matches. The small differences touched 14 features and had a maximum absolute difference of about `7.45e-9` in a forward inter-arrival standard deviation. Both frozen models gave identical decisions on every row. The binary model flagged two rows and the multiclass model flagged one, matching the Mac pilot. Native logs accounted for all **14,502** filtered TCP packets and reported zero discarded packets. Local verification reproduced the comparison and both models' outputs and checked the input, model and extraction hashes. [Native comparison archive](../../artifacts/evaluations/cic-phase4/native-comparison.zip)

Use the partner's pinned Linux extraction workflow as the shared reference. The native-to-Mac agreement covers these Phase 4 HTTP captures. Feature-value parity against the original CICIDS2017 training CSVs remains open. Use matched reference PCAP/CSV flows to investigate that question, and use fresh benign sessions for the next frozen evaluation. Compare any retrained candidate only once suitable labeled data and a capture-separated test are available.

The [offline multiclass evaluation guide](MULTICLASS_TEST.md) covers prerecorded labeled PCAPs, seeded segment schedules, and per-class metrics from the frozen multiclass model.

## Repeat from the KappaNet workspace root

Use Python 3.13, `uv`, and JDK 17 or newer. Run from this repository and point `upstream` at a clean checkout of the pinned public Java source.

```bash
partner=$PWD
upstream=/absolute/path/to/pinned-CICFlowMeter-checkout
build_dir=$(mktemp -d /tmp/kappanet-cic-build.XXXXXXXX)
classpath=$(bash experiments/cic_integration/build_replay.sh "$upstream" "$build_dir/java")

uv run --no-project --python 3.13 \
  --with-requirements experiments/cic_smoke/requirements.txt --with pyyaml==6.0.4 \
  python experiments/cic_integration/phase4_benign.py \
  --partner "$partner" --java-classpath "$classpath" \
  --capture artifacts/generated-traffic/local-windows/phase-04/challenge/captures_phase4.zip \
  --smoke-capture artifacts/generated-traffic/cic-flow/benign-http-smoke/capture.zip \
  --smoke-results artifacts/evaluations/cic-smoke/results.zip \
  --output "$build_dir/results"
```
