# Evaluate the uploaded mixed campaign in Colab

Use [the notebook](../notebooks/mixed_evaluation.ipynb) and one self-contained input
ZIP. This is **offline analysis of recorded traffic**. Do not run VM launchers,
attack generators, listeners or scanning tools in Colab.

## Run it

1. From this repository on your computer, create the upload package:

   ```bash
   python3 processing/package_mixed_evaluation.py
   ```

   Output: `results/colab_mixed_input.zip` (about 24 MB, including both frozen models).
   If this file already exists, reuse it or select a fresh path using `--output`.
   The ZIP is intentionally ignored by Git. Packaging uses the Python standard
   library; no local Java, Linux VM, or model inference is required.

2. Open Google Colab, choose **File → Upload notebook**, and select
   `notebooks/mixed_evaluation.ipynb`. Use a CPU runtime with no accelerator.
3. Choose **Runtime → Run all**. When prompted, upload `colab_mixed_input.zip`.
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
