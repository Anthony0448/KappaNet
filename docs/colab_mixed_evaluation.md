# Evaluate the uploaded mixed campaign in Colab

Use [the notebook](../notebooks/mixed_evaluation.ipynb) and one self-contained input
ZIP. This is **offline analysis of recorded traffic**. Do not run VM launchers,
attack generators, listeners or scanning tools in Colab.

## Run it

1. From this repository on your computer, create the upload package:

   ```bash
   python3 processing/package_mixed_evaluation.py --output results/colab_mixed_compatibility_input.zip
   ```

   Output: `results/colab_mixed_compatibility_input.zip` (about 24 MB, including both
   frozen models). Select a fresh path using `--output` if it already exists.
   Older input bundles lack the controlled tests and are rejected by the updated
   notebook; regenerate them with the updated packager. This new ZIP is ignored
   by Git. Packaging uses the Python standard
   library; no local Java, Linux VM, or model inference is required.

2. Open Google Colab, choose **File → Upload notebook**, and select
   `notebooks/mixed_evaluation.ipynb`. Use a CPU runtime with no accelerator.
3. Choose **Runtime → Run all**. When prompted, upload `colab_mixed_compatibility_input.zip`.
   Upload only a package you generated from your trusted checkout: bundled Python
   source is executed and trusted joblib models are loaded.
4. Allow online environment installation and native extraction to finish. The
   notebook displays coverage, false-positive rate, attack precision/recall/F1,
   and both confusion matrices, then downloads the complete result ZIP.

No GitHub credentials, Google Drive mount, GPU, or VM network changes are needed.
The notebook checks for Linux x86_64 before proceeding, creates a fresh workspace,
and installs Python 3.13.5 with frozen dependencies in a separate environment.
Java 17, Maven, libpcap and tcpdump are installed in the Colab VM. The original
Java CICFlowMeter source revision and native library load are verified before use.

## Controlled extractor checks

After Java setup, the notebook automatically runs eight deterministic offline
packet fixtures before scoring the original campaign. Cases cover bidirectional
traffic, a reversed initiator, an initial data packet, gaps of 999,999 / 1,000,000 /
1,000,001 microseconds, multiple long gaps, and TCP FIN closure. No packets are
transmitted and no external datasets are downloaded. Environment installation
still downloads the pinned Java source and dependencies as before.

The fixtures check 62 of the 76 model measurements. Counts, direction, payload
lengths, microsecond durations, rates and IATs are calculated from the packet
specifications. A separate expected-behavior record describes the pinned Java
revision's subflow, initial-packet and integer-division conventions. The other
14 measurements (bulk and active/idle features) remain explicitly unchecked.
The suite does not guess which conventions generated the training CSVs.

For subflows, the pinned implementation counts gaps **strictly greater than** one
second and returns zero before its first qualifying gap. Therefore an exact
one-second gap must remain zero in these checks. This tests the implementation's
behavior; it does not justify substituting different feature values.

The result ZIP's `compatibility/` directory includes the synthetic PCAPs,
`fixtures/packet_specs.json`, raw and normalized Java exports, per-process logs,
`comparisons.csv`, `compatibility.json`, `report.txt`, and checksums. These files
are isolated from `dataset/` and never contribute evaluation rows. Statuses mean:

- `passed`: all checked values match, with no distinct legacy observations.
- `documented_differences`: values match the pinned conventions, including
  documented differences from counting each physical packet once.
- `unexpected_differences`: review the mismatched measurements; frozen-model
  baseline scoring still proceeds and prominently reports this status.
- `error`: execution or extraction failed; evaluation stops and partial evidence
  is retained, with the full Python traceback and available Java stdout/stderr.

A failed run downloads a partial ZIP before the notebook raises its error. Check
`run_status.json`, `traceback.txt`, `logs/`, and `compatibility/`. Partial exports
are not successful evaluation reports. Java's raw CSV is also retained if schema
normalization fails. Output directories and ZIPs refuse overwrite.

Plotting runs with the noninteractive `Agg` backend selected before importing
Matplotlib, including in the isolated child interpreter. Colab's notebook backend
is not inherited. Optional plotting failures are recorded in `logs/plots.log` and
`summary.json` (`plot_status: unavailable`); completed numerical metrics and the
result ZIP are still exported. Missing plots do not stop notebook downloads.

On a configured Linux x86_64 extraction machine, the same suite can run directly:

```bash
.venv/bin/python processing/check_cicflowmeter_compatibility.py --output results/controlled_checks
```

No real native result is claimed from local synthetic/mocked tests on macOS.
Original CICIDS2017 CSV equivalence remains unverified without reference pairs;
this workflow deliberately does not download such datasets.

## Input evidence

The selected campaign is `4c2b15e3c0824d39acb887f55e60d32d` with capture ZIP SHA-256
`642695e858c408ee797523aa1bddbe802d07cac1f09fdade1288b7a4044713c0`.
Local checks verified archive hashes, 22 segments, 42,124 complete PCAP records,
and zero-drop logs. Journals contain 2,359 benign and 292 attack operations,
covering all nine intended attack categories. Operation counts are not flow counts.

Use the original ZIP, not the separately committed extracted folder: `.log` ignore
rules omitted all tcpdump logs from that folder. The logs are present in the ZIP.
The workflow never modifies the original archive and rejects checksum mismatches,
unsafe paths, duplicate members and output overwrites.

The upload bundle includes only required analysis/build source, frozen dependency
files, selected model weights/training metadata and the capture archive. It does
not include credentials, the Git directory, environments, unrelated datasets or
traffic-generation launchers. The checksum inventory records exact file bytes and
the source revision/dirty state used to package them.

## Results and limitations

The result ZIP contains `summary.json`, labeled features, raw Java flow exports,
extraction sidecars/logs, quarantine reasons, row-aligned predictions, metrics,
per-category/per-segment CSV tables, confusion-matrix PNGs, package/Java provenance,
and a SHA-256 inventory. Keep the original upload separately; input PCAPs are not
duplicated in the result download.

Missing intended categories after labeling are explicitly flagged. Unexpected model
predictions remain in the confusion matrices. Bot and DDoS are untested. Undefined
metrics are null. No training, threshold selection, or imputation fitting occurs.
Models use their saved preprocessing pipelines.

This is one correlated lab campaign: 22 segments do not establish 22 independent
sessions. Low-intensity bounded attack attempts are not exact reproductions of
original CICIDS2017 tools or evidence of successful compromise/denial of service.
Feature-header compatibility does not establish original-export numerical parity.

The notebook and packaging can be checked locally, but actual native extraction
and model scores are verified **only after a successful Colab execution**. If a
cell fails, inspect its printed build/extraction log; do not infer scores from the
local preparation checks. Re-running all cells creates a fresh workspace. Download
the results before ending the Colab session, since runtime files are temporary.

## Diagnose a completed result locally

Save the downloaded archive as `artifacts/evaluations/mixed/results.zip`. With
the repository environment and the original prepared training data available, run:

```bash
.venv/bin/python processing/audit_vm_evaluation.py \
  --results artifacts/evaluations/mixed/results.zip \
  --reference data/cicids_closedset \
  --output results/vm_diagnostics
```

Choose a fresh output directory for another run. This audit runs on macOS or Linux
without Java, new extraction, Internet access or VM networking changes. It needs
the locally trusted `train.joblib` and its original `manifest.json`; these large
training artifacts are not included in the Colab input or result ZIP. It never
loads joblib objects from the result archive or uses validation/test partitions
for distribution comparisons.

The audit checks the complete result inventory, extraction hashes, raw-to-normalized
measurements, journal-derived labels, quarantines, accepted-row membership and
prediction alignment. It reloads the two frozen models, checks their training
provenance, and reproduces predictions and overall/per-segment/per-scenario scores.
Inconsistencies stop the command before publishing a diagnostic report.

Outputs are `report.txt`, `diagnostics.json` and `feature_shift.csv`. They include
the always-BENIGN accuracy baseline; all 76 features' finite ranges, quantiles,
missing/infinite counts, constants and model importance; per-category comparisons;
probability/error summaries; recorded operation timing, outcomes and overlap; and
input hashes and the reproduction command. Empty categories or finite samples
have undefined statistics, rather than invented zero measurements. Probabilities
are raw forest votes, not calibrated risk estimates.

Distribution shifts identify measurements to inspect; they do not prove an
extractor defect. In particular, matching original CICIDS2017 PCAP/CSV pairs are
still needed to establish numerical equivalence. The audit does not fit models,
choose thresholds, rewrite labels or automatically rescale features to resemble
training data. A passing audit verifies consistency, not good detection accuracy.
