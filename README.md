# KappaNet

KappaNet studies whether lightweight machine learning can distinguish controlled repeated clusters of TCP connection attempts from ordinary traffic, including benign clustered activity. The current milestone is a reproducible **offline PCAP experiment** for a CS171 machine-learning project.

All local experiment traffic consists of benign HTTP requests. A positive label denotes the scheduled timing pattern, not a confirmed intrusion. Live eBPF parity, deployment performance, and firewall enforcement have not been validated.

## Current results and next milestone

| Local experiment | Main finding |
|---|---|
| Phase 1 | A simple peak rule detected 24/24 scripted bursts with 0/60 ordinary false alarms; Isolation Forest detected none. |
| Phase 2 | Logistic regression detected 8/9 repeated-cluster windows with 1/36 ordinary false alarms. |
| Phase 3 challenge | Expanded logistic regression detected 7/20 positives with 0/100 ordinary false alarms, but missed every six- and ten-SYN positive. |
| Phase 4 | Planned: volume-balanced traffic, explicit cluster features, and a fresh frozen-model challenge. Not implemented or evaluated. |

Phases 1–3 were reproduced from their saved local captures on December 3, 2026. These small, controlled experiments do not establish production or malicious-traffic detection quality.

- [Cumulative experiment report](KappaNet_Experiment_Report.md)
- [Artifact audit, reproducibility checks, and consolidation proposal](docs/phase3-phase4-audit.md)
- [Phase 4 implementation and evaluation plan](docs/phase4-plan.md)
- [Artifact storage and provenance](docs/artifacts.md)

## Repository map

| Location | Purpose |
|---|---|
| `KappaNet_PCAP/` | Phase 1 collection, extraction, training, reporting, and optional historical live prototype. |
| `KappaNet_Phase2/` | Phase 2 generator, automated collection, analyzer, notebook, and guide. |
| `KappaNet_Phase3/` | Phase 3 development/challenge pipeline, confirmation source, notebook, and guide. |
| `Phase 3 challenge/` | Small exported challenge windows, predictions, metrics, and metadata. |
| `src/KappaNet/` | Earlier CIC CSV download/inspection utilities and outbound connect-event window extraction. |
| `docs/` | Audit, provenance inventory, storage policy, and next-phase plan. |
| `KappaNet_Experiment_Report_Phase2.md` | Preserved older report snapshot; despite its name, it predates completed Phase 2 results. |

Existing phase directories retain their historical paths so their scripts and notebooks remain usable. A proposed longer-term layout is documented in the audit. Each earlier phase must continue to work independently of later phases.

The shared repository's `CIC` branch contains a separate partner pipeline and 76-feature CIC models. Its environment, feature definitions, lab addresses, and evaluation protocols differ. That branch has not been merged here; its metrics must not be combined with the local window results or the older Core7/RichFlow32 benchmark.

## Install the offline analysis environment

On the **Mac or a separate analysis machine**, install Python 3.13 and [uv](https://docs.astral.sh/uv/), then run from this repository:

```bash
uv sync --frozen --python 3.13
```

`uv.lock` records the environment. NumPy 2.4.6, pandas 2.2.3, scikit-learn 1.8.0, and joblib 1.6.0 match the reproduced local experiment environment. A GPU is unnecessary. The partner's scikit-learn 1.9.1 model environment must remain separate.

For existing trusted Phase 3 captures and the original development bundle, choose a fresh output directory:

```bash
review_out=$(mktemp -d /private/tmp/kappanet-replay.XXXXXXXX)
uv run --frozen python -B KappaNet_Phase3/analyze.py KappaNet_Phase3/captures_phase3.zip "$review_out/development"
uv run --frozen python -B KappaNet_Phase3/analyze.py 'Phase 3 challenge/captures_phase3.zip' "$review_out/challenge" --bundle KappaNet_Phase3/KappaNet_phase3_development_results/bundle.joblib
```

Raw captures and model weights are **not included in a fresh clone**. The example uses their existing local paths. See [artifact provenance](docs/artifacts.md) for required files and hashes. Challenge scoring requires the saved development bundle and performs no fitting or recalibration. Load only trusted local joblib files.

## Collect new lab traffic

| Host | Address | User | Role |
|---|---|---|---|
| Kali | `192.168.64.6` | `anthony` | HTTP traffic generator. |
| Ubuntu | `192.168.64.8` | `anthony` | HTTP receiver and tcpdump capture. |

Keep traffic scoped to these controlled systems. Discover the private interface from the route; do not overwrite lab network configuration. Collection needs SSH access from Ubuntu to Kali, Python on both, and tcpdump, curl, iproute2, and sudo on Ubuntu. Analysis dependencies are not required on Kali.

Follow the phase-specific guides for setup, cleanup, smoke checks, and exact run outputs:

- [Phase 1 guide](KappaNet_PCAP/README.md)
- [Phase 2 guide](KappaNet_Phase2/GUIDE.md)
- [Phase 3 guide](KappaNet_Phase3/GUIDE.md)

For example, on **Ubuntu**, start `python3 service.py` from `KappaNet_PCAP/` in one terminal. From `KappaNet_Phase3/` in another, run `bash collect.sh anthony smoke` before any longer collection. This checks the historical Phase 3 workflow; it does not implement Phase 4.

For Colab, the local Phase 2/3 notebooks use sequential single-file upload prompts. Create a source ZIP from the current committed files on the **Mac**, rather than reusing an older locally preserved ZIP:

```bash
git archive --format=zip --output=/private/tmp/KappaNet_Phase3.zip HEAD KappaNet_Phase3
```

Upload that ZIP and then one capture ZIP. Challenge mode additionally requests the trusted development `bundle.joblib`. Notebook outputs are intentionally cleared in Git; the CSV/JSON exports and report retain the recorded findings. Use the locked local environment for the documented dependency versions.

## Development practices

Preserve captures, schedules, seeds, logs, metrics, model schemas, preprocessing, thresholds, and run provenance. Use new output directories and split by collection session. Fit only on training sessions and calibrate only on designated calibration sessions. Freeze the model and protocol before evaluating a fresh challenge.

Keep simple rules and original features as baselines. Report confusion counts, recall, precision, false-positive rate, AP, per-session variation, and failures by volume/profile. Synthetic fixtures verify mechanics; only actual captures support experimental results. No shared automated test suite is distributed in this branch; the audit records the checks actually performed.

Raw captures, packaged ZIP copies, model weights, runtime logs, environments, and local project memory are ignored. Small historical CSV/JSON result exports remain versioned evidence. Append new scientific results to the cumulative report without rewriting earlier experiments.
