# Original Java CICFlowMeter

KappaNet uses **[ahlashkari/CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter)**,
pinned to commit `98a5ebad0df579cc8b43eedd3421b3ae87699901` (upstream V4.0).
The similarly named Python/PyPI implementation is removed. Do not install it.
Scapy remains a separate dependency for packet generation and offline PCAP handling.

This is the original implementation family, **not a claim that this exact revision
produced the published CICIDS2017 CSVs**. A pilot comparison against original
CICIDS2017 PCAP/CSV pairs is still required to establish numerical equivalence.
The two saved classifiers and their historical training metadata are unchanged.
Their `training.json` may list the former Python package as installed at training
time; training read the published CICIDS2017 CSVs directly, so that package did
not generate the training features. Preserve this historical environment record.

## Install on the offline extraction machine

The bundled jNetPcap native binaries require **Linux x86_64** and libpcap.
Capture VMs may use other architectures, but transfer their PCAPs to Linux x86_64
for extraction. Native execution on macOS/Apple Silicon is not supported by this
integration. Use a maintained JDK 17 with Maven; no GUI or root execution is needed
for offline extraction. Install while temporary internet is available:

```bash
sudo apt-get update
sudo apt-get install -y openjdk-17-jdk-headless maven git libpcap-dev
uv sync --frozen --python 3.13
source .venv/bin/activate
python scripts/setup_cicflowmeter.py
```

The setup script clones the pinned source under `runtime/`, compiles it without
modifying upstream Java code, and verifies native library loading. The Maven
build descriptor follows upstream dependencies, with JFreeChart 1.5.0 as specified
by upstream's Gradle build. It records the source revision and artifact hashes in
`runtime/cicflowmeter/installation.json`. Build outputs are ignored by Git.
A failed install is left for inspection; choose a fresh `--output` for a retry.

For an existing clean checkout use `--source /absolute/path/to/CICFlowMeter`.
For a different install location use `--output /absolute/path/to/install` and set
`CICFLOWMETER_HOME` to that directory for extraction. `CICFLOWMETER_JAVA` may name
a specific Java executable. Build-time Maven uses `JAVA_HOME` in the usual way.
`--build-only` permits compilation on another OS but skips native verification;
it does not make Linux native binaries portable.

## Extract and inspect a pilot

```bash
python scripts/environment_check.py > environment.json
python processing/extract_features.py --input data/pcaps/pilot.pcap --output data/features_java_pilot
```

Each capture produces:

- `pilot.csv`: normalized identifiers plus exactly the models' 76 ordered numerical
  features, with original numerical units/values.
- `raw/pilot.pcap_Flow.csv`: the unmodified Java output.
- `pilot.extraction.json`: revision, installation hashes, PCAP/output hashes, CLI
  logs, flow count, units and timeout settings.

Java's CLI uses a 120-second flow timeout and 5-second activity timeout. Flow
Duration and IAT measurements are in **microseconds**. The JVM runs in UTC with an
English locale; timestamps use `dd/MM/yyyy hh:mm:ss AM/PM`, with second precision.
The flow labeler converts duration to seconds only for matching journal times;
model inputs retain microseconds. IPs and ports are paired normally.

The adapter maps explicit Java V4 header names to the CICIDS2017 model names in
`lab/schema.py`, including spelling variants such as `CWR Flag Count`. It requires
all 76 measurements, rejects unknown or duplicate fields, and drops Java's
`NeedManualLabel` placeholder rather than treating it as ground truth. Supply
labels from generator/service logs. No missing feature is fabricated.

Before collecting the full dataset, check known packet timing/counts and compare
matching original CICIDS2017 flows where available. Header mapping does not fix
implementation differences in flow segmentation or feature calculations.

## Models and historical VM experiments

For a schema/loading smoke test of a newly extracted CSV:

```bash
python ml/cicids.py predict --model models/cicids_closedset_binary/model.joblib \
  --input data/features_java_pilot/pilot.csv --output results/java_pilot_binary.csv
python ml/cicids.py predict --model models/cicids_closedset_multiclass/model.joblib \
  --input data/features_java_pilot/pilot.csv --output results/java_pilot_multiclass.csv
```

Predictions are not ground truth, and this smoke test does not validate accuracy
or establish extraction equivalence. Both prediction commands exclude identifiers.
Use the identical labeled flow rows for evaluating both models.

The preserved `processing/build_dataset.py` path still creates **ten-second window
aggregates** for separate lab-trained models. Those aggregates cannot be fed into
the saved CICIDS2017 classifiers. Its extraction now also uses the original Java
implementation; use fresh feature caches and retrain any lab window models.
Old Python extraction sidecars are rejected by the flow dataset builder. Retain
old artifacts as historical evidence; do not relabel or mix them with Java outputs.

To run optional native extraction tests on Linux after installation:

```bash
CICFLOWMETER_HOME="$PWD/runtime/cicflowmeter" .venv/bin/pytest -q \
  tests/test_labeling.py tests/test_windows.py
```

Local tests are intentionally ignored by Git. Tests needing native extraction
skip unless `CICFLOWMETER_HOME` is explicitly set; adapter/schema tests use synthetic
CSVs and a simulated subprocess, not fabricated research captures.
