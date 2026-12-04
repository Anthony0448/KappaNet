# KappaNet: supervised offline network traffic classification

Random Forest classification of **BENIGN**, **PortScan**, and lab-defined **SYN_BURST** between two disposable Ubuntu 26.04.1 VMs. You manually configure and run both VMs. No VM provisioning, required SSH automation, Docker, eBPF, malware, or live inference.

The original [experiment report](../KappaNet_Experiment_Report_1.md) remains unchanged. Its completed-HTTP burst experiment and Isolation Forest results are historical context, not results of this SYN-only classifier. See [baselines](../baselines/README.md).

## Files to copy

Copy this checkout to `~/KappaNet` on each VM, excluding `.git`, `.venv`, runtime, datasets and model artifacts. Keep the directory structure: the VM folders import the shared `lab` package. VM1 needs `vm1-generator/`, `lab/`, `scripts/`, root config and requirements. VM2 needs `vm2-victim/`, `lab/`, `scripts/`, root config and requirements. Copying the full source checkout is simplest. `vm1-generator/config.yaml` links to the root config; preserve symlinks or replace it with the same file.

```text
vm1-generator/  setup, generator, modular scenario entry points, role guide
vm2-victim/     setup, bounded HTTP service, start/stop, tcpdump capture, role guide
lab/           shared traffic, validation, capture, dataset and learning code
processing/    raw flow extraction, aligned windows/temporal datasets, validation
ml/            Random Forest training, evaluation, prediction, representation comparison
scripts/       install inputs, environment checks, preflight, legacy smoke controller
baselines/     historical report registry; no Isolation Forest optimization
src/KappaNet/  preserved original dataset and window inspection utilities
config.yaml    addresses, interface isolation confirmation, HTTP port, traffic limits
requirements.txt / uv.lock   pinned runtime / complete dependency lock
```

## Install and isolate (manual)

Follow [VM setup](vm_setup.md) for hypervisor and static-IP configuration. Use only a host-only network during experiments: VM1 `192.168.56.10`, VM2 `192.168.56.20`, HTTP `8000`. Addresses are configurable. Verify the host also does not route this network outward. Setup scripts never configure adapters or routing.

During temporary installation internet, on VM1:

```bash
cd ~/KappaNet
./vm1-generator/setup.sh --install
```

On VM2:

```bash
cd ~/KappaNet
./vm2-victim/setup.sh --install
```

Disconnect temporary NAT adapters, disable forwarding manually, and set `isolation_confirmed: true` in the identical root config on both VMs. Then VM1: `./vm1-generator/setup.sh --configure`; VM2: `./vm2-victim/setup.sh --configure`. No SSH account/key setup is needed. Manual capture prompts for sudo; do not install passwordless Python privileges. The root-owned capture helper is installed by setup. Historical `ssh` config fields are unused in the manual workflow.

On each VM:

```bash
source .venv/bin/activate
python scripts/environment_check.py > environment.json
```

The installer uses Ubuntu's Python 3 and pinned pip requirements. Supported Python is 3.12–3.14. Local development verified Python 3.13.5 on macOS; installation and wheels on your actual Ubuntu build remain unverified until you run setup and the environment check. Report dependency failures rather than silently substituting package versions.

## Collect one independent experiment

VM2:

```bash
cd ~/KappaNet/vm2-victim
./start_services.sh
./capture.sh start benign run_001
```

VM1 (separate console):

```bash
cd ~/KappaNet/vm1-generator
source ../.venv/bin/activate
python3 traffic_generator.py benign --experiment-id run_001 --seed 101 --profile mixed
```

VM2 after VM1 finishes:

```bash
./capture.sh stop
```

For scanning use `port_scan` on both capture and generator commands with a new ID. For SYN-only probes use `syn_burst` on both and run VM1 with explicit sending privileges:

```bash
sudo ../.venv/bin/python traffic_generator.py syn_burst --experiment-id syn_001 \
  --seed 301 --duration 30 --max-requests 100 --max-connections 2 --rate 10
```

Do not run the entire experiment as root: only that raw SYN command and the installed capture helper need privileges. SYN source addresses are never spoofed; up to four concurrent probes wait at most 0.5 seconds for a response, without retries. Capture files retain OS-generated resets. Hard SYN limits are 200 emitted probes, 20 starts/second and 30 seconds. Other traffic permits at most 500 operations and 120 seconds. The configured rate is a ceiling; distinct seeds select effective pacing at 60–100% of it, recorded in journals.

Benign profiles: `mixed`, `paced`, `bursty`, `periodic`. All include varied response sizes and bounded file downloads. Use profiles, rates, concurrency, counts, and globally unique seeds across runs. The default 30-second run supports complete ten-second observations. Very short or sparse runs can yield no usable windows.

With base interval `1 / effective_rate` (the seeded rate recorded in the journal):

- `periodic`: one base interval between request submissions.
- `bursty`: groups of four requests, with one base interval within each group
  and four base intervals between groups.
- `paced`: each interval is randomly stretched to 1–3 base intervals.
- `mixed`: alternates six-request blocks of base and stretched intervals, with
  occasional additional pauses of 0.5–1.5 seconds.

Concurrency or slow responses can increase spacing. Sleeps are clipped at the
traffic deadline, so the final group may be incomplete. All profiles retain the
configured rate ceiling and operation, duration, and concurrency limits. Before
this pacing fix, `bursty` behaved identically to `periodic`; existing recordings
and the separate Phase 4 results have not been changed.

Collect **at least six independent captures per original class**, preferably more, with distinct seeds and varied conditions. Reusing one capture under multiple IDs is rejected. Use the same harmless HTTP destination port for benign and SYN traffic to reduce port shortcuts.

## Transfer artifacts manually

The generation/capture scripts are tracked in Git; generated PCAPs, journals,
and capture logs are not. A fresh clone contains only placeholders in the data
directories. Share recordings separately while retaining their hashes and logs.

From VM1 copy `data/manifests/<id>.traffic.json` to the offline machine's `data/manifests/`. Root-created SYN journals may require sudo to copy/chown before transfer.

From VM2 copy `/var/lib/kappanet/captures/<scenario>_<id>.pcap` to `data/pcaps/`, and matching `.capture.json` and `.tcpdump.log` to `data/manifests/`. Preserve filenames. These paths contain the actual tcpdump recordings and statistics. Also retain both environment reports. Use a shared folder or removable media; no SSH is required.

## Offline features, datasets and Random Forest

First install the [original Java CICFlowMeter](cicflowmeter.md) on a Linux x86_64
extraction machine. The Python/PyPI namesake is removed. This section trains
separate **window-based lab models**; to test the saved CICIDS2017 flow models,
follow the flow extraction and prediction instructions in that Java guide instead.

Run on VM2 or an offline host with the dependencies and tcpdump/libpcap installed:

```bash
source .venv/bin/activate
# Optional whole-capture raw flow archive:
python processing/extract_features.py --input data/pcaps --output data/features
# Pair manual artifacts, build shared windows, extract per-window CICFlowMeter features:
python processing/build_dataset.py
python processing/validate_dataset.py
python ml/train.py --model random_forest --task binary
python ml/evaluate.py --model random_forest --task binary --partition validation
# Freeze configuration before evaluating the final test runs:
python ml/evaluate.py --model random_forest --task binary
python ml/train.py --task multiclass
python ml/evaluate.py --task multiclass
python ml/compare_representations.py --task multiclass
python ml/predict.py --model-file models/random_forest_multiclass.joblib \
  --input data/processed/combined.csv --output results/predictions.csv
```

For genuinely unseen predictions collect new runs and build into another output/cache directory, then pass its `combined.csv` to prediction. It must have the same ordered feature schema. No labels are used as predictive inputs.

`build_dataset.py` writes `cic.csv`, `temporal.csv`, `combined.csv`, schemas, statistics and quarantine reasons. Its per-window PCAPs/raw features are retained in `data/window_features/`. Use fresh `--output` and `--feature-cache` directories for reprocessing. CICFlowMeter-only window features are aggregates of window-bounded flows, not full-session flow features. `processing/temporal_features.py` invokes the same aligned builder to avoid divergent observation sets.

Training reserves whole runs: three train / one validation / two final test per class at six runs (extra runs join training). A global unique-seed requirement prevents seed reuse. All representations use the same split and observations. Validation IDs are reserved for model selection, not automatically used to tune parameters. Use `--trees`, `--max-depth`, `--min-samples-leaf`, `--class-weight`, `--jobs` for explicit configurations. Final test results must not guide further tuning. Models refuse overwrite; use `--output` and evaluation's `--model-file` for versions.

The preserved flow-level builder (`processing/build_flow_dataset.py`) and original controller remain available for old controller manifests. Their flow-level task and older split policy are separate historical baselines, not part of the aligned window comparison.

## Quality and remaining validation

Read [methodology](methodology.md). Extraction now uses the pinned original Java implementation and preserves raw CSVs. Its header mapping does not certify numerical equivalence to the published CICIDS2017 features. Old Python-derived datasets and window models must be regenerated into fresh paths.

Local tests use clearly identified synthetic fixtures and a real loopback HTTP service; no VM was accessed and no live SYN probe was sent. Run `uv sync --frozen --python 3.13` then `uv run --frozen pytest -q` for developer tests. Record actual Ubuntu environment checks, packet drops, excluded windows and run counts before interpreting results.

Additional scenarios, secondary models, and CICIDS2017 comparison remain deferred until your manual three-class pipeline succeeds. No fabricated research captures, fitted research models or performance scores are included.
