# Build the Colab uploads from a clone

Use these commands from the repository root. They package the tracked source and only the data or frozen bundles each notebook needs. Use a CPU runtime and upload one file at a time when prompted. For local scoring from the same inputs, see [offline replay](reproduce.md).

## Timing notebooks

```bash
packages=$(mktemp -d)
git archive --format=zip --output="$packages/KappaNet_PCAP.zip" HEAD KappaNet_PCAP
git archive --format=zip --output="$packages/KappaNet_Phase2.zip" HEAD KappaNet_Phase2
git archive --format=zip --output="$packages/KappaNet_Phase3.zip" HEAD KappaNet_Phase3

mkdir "$packages/KappaNet_Phase4_v2"
git archive HEAD:experiments/local_windows/phase4 | tar -xf - -C "$packages/KappaNet_Phase4_v2"
cp artifacts/evaluations/local-windows/phase-03/frozen-bundle.joblib \
  "$packages/KappaNet_Phase4_v2/phase3_reference.joblib"
(cd "$packages" && zip -qr KappaNet_Phase4_v2.zip KappaNet_Phase4_v2)
printf 'Notebook uploads: %s\n' "$packages"
```

For a challenge upload, give the notebook the appropriate [frozen development bundle](../artifacts/evaluations/README.md). Name the uploaded file `bundle.joblib`. The [capture index](../artifacts/generated-traffic/README.md) lists the original capture ZIPs by phase and stage.

## CIC notebooks

The benign smoke notebook and native Java comparison require x86-64 Linux. Use the root lockfile for local re-scoring if you already have the archived flow CSVs.

```bash
packages=$(mktemp -d)
smoke="$packages/KappaNet_CIC_Smoke"
native="$packages/CIC_Native_Replay"

mkdir -p "$smoke" "$native/partner"
git archive HEAD:experiments/cic_smoke | tar -xf - -C "$smoke"
git archive HEAD models/cicids_closedset_binary models/cicids_closedset_multiclass \
  | tar -xf - -C "$smoke"

cp experiments/cic_integration/{native_compare.py,replay_native.sh} "$native/"
cp experiments/cic_smoke/requirements.txt "$native/"
cp -R artifacts/evaluations/cic-phase4/mac "$native/"
git archive HEAD \
  lab/{__init__,cicids,cicids_closedset,common,dataset,extraction,learning,pcap,schema,thresholds}.py \
  ml/cicids.py processing/compare_phase4_native.py \
  scripts/{CicFlowMeterProbe.java,cicflowmeter-pom.xml,setup_cicflowmeter.py} \
  models/cicids_closedset_binary models/cicids_closedset_multiclass \
  | tar -xf - -C "$native/partner"

(cd "$packages" && zip -qr KappaNet_CIC_Smoke.zip KappaNet_CIC_Smoke \
                && zip -qr CIC_Native_Replay.zip CIC_Native_Replay)
printf 'Notebook uploads: %s\n' "$packages"
```

Open the [benign HTTP smoke notebook](../experiments/cic_smoke/CIC_Smoke.ipynb) or the [native comparison notebook](../experiments/cic_integration/CIC_Native_Replay.ipynb). Upload its project ZIP first. Then upload the [smoke capture](../artifacts/generated-traffic/cic-flow/benign-http-smoke/capture.zip) or [Phase 4 challenge capture](../artifacts/generated-traffic/local-windows/phase-04/challenge/captures_phase4.zip) when prompted.
