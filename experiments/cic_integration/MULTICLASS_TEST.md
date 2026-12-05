# Offline CIC multiclass evaluation

The evaluator reads prerecorded classic PCAP files. It uses each supplied file as one complete segment, shuffles the segments with a fixed seed, and inserts seeded gaps of 1–15 seconds on a virtual timeline. Each PCAP is extracted independently by the pinned Java CICFlowMeter. Original packet timestamps, direction, and within-capture timing are preserved. Virtual offsets appear in the predictions and schedule. Changing the seed changes those offsets and segment order. Flow predictions and aggregate metrics are invariant to that reorder.

## Prepare inputs

Use a JSON manifest with a seed and an entry for each segment. Paths are relative to the manifest. For labeled captures, supply the original parent capture identifier, label source, and evidence for whether the capture was held out from model training and development. Keep segments from the same parent capture in the same partition. Use `exploratory` for captures with shared or uncertain training provenance, including the original CICIDS2017 source captures for the current bundle. The evaluator uses the supplied provenance to group results.

```json
{
  "seed": 42,
  "segments": [
    {
      "id": "capture_01",
      "pcap": "captures/capture_01.pcap",
      "source_capture": "dataset and original capture ID",
      "partition": "exploratory",
      "split_evidence": "Capture may share traffic with the training corpus",
      "label_source": "Publisher, reference filename and timestamp conversion used",
      "labels_csv": "labels/capture_01.csv"
    }
  ]
}
```

For a mixed capture, the reference CSV uses this schema.

```text
src_ip,src_port,dst_ip,dst_port,protocol,start_utc,label
```

Supply the publisher's independent labels in the model's class names. Normalize the reference start timestamps to UTC in `YYYY-MM-DDTHH:MM:SSZ` format at second precision, using the documented source timezone. Protocol is the integer IP protocol number. Matching uses the directed five-tuple and the original UTC start second, within the supplied segment. Repeated keys on either side are ambiguous and excluded. Unmatched and unsupported labels are kept in the prediction audit. The schedule records reference rows with no matching flow. Confirm the join rate and resulting class coverage before interpreting metrics. A unique metadata match supplies a label for evaluation and leaves numerical feature parity to a separate comparison.

A verified single-class segment can use `"uniform_label": "BENIGN"` in place of `labels_csv`. Use per-flow labels for mixed captures. Original CICIDS2017 provides both PCAPs and flow labels for the exploratory extractor comparison. Choose manageable segments with complete bidirectional flows and retain their parent capture ID. [University of New Brunswick CICIDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html)

## Run on x86-64 Linux

From this checkout, follow the [CICFlowMeter setup guide](../../docs/cicflowmeter.md) to install the native extractor and activate the frozen Python environment. Use a fresh output directory.

```bash
python experiments/cic_integration/evaluate_multiclass.py \
  --partner "$PWD" \
  --manifest /path/to/evaluation/manifest.json \
  --output /path/to/evaluation/results
```

The output includes the seeded schedule, input and model hashes, raw Java exports and extraction logs, and one prediction row per exported flow. Each partition has a confusion matrix, per-class counts and scores, and summary metrics. Per-class recall is the fraction of that class correctly identified. Macro-F1 averages over supported classes represented in the test. Classes with zero scored examples are listed as untested. All denominators count flow rows.

## Reproduce the benign verification on Mac

From the local KappaNet checkout, unpack the existing native comparison archive into a fresh directory. Cached mode validates the packet file, raw CSV and normalized CSV hashes against each native extraction sidecar. It reruns the frozen model with the partner's CLI.

```bash
run_dir=$(mktemp -d)
unzip -q artifacts/evaluations/cic-phase4/native-comparison.zip -d "$run_dir"
cp experiments/cic_integration/phase4_multiclass_manifest.json "$run_dir/manifest.json"

uv run --no-project --python 3.13 \
  --with-requirements experiments/cic_smoke/requirements.txt --with pyyaml==6.0.4 \
  python experiments/cic_integration/evaluate_multiclass.py \
  --partner "$PWD" \
  --manifest "$run_dir/manifest.json" \
  --cached-native "$run_dir/native" \
  --output "$run_dir/results"

cat "$run_dir/results/exploratory/summary.json"
```

Seed 42 produced five segments and 2,893 scored BENIGN flow rows. The frozen multiclass model classified 2,892 correctly and raised one false alarm (0.035%). All 11 supported attack classes had zero ground-truth examples in this run.
