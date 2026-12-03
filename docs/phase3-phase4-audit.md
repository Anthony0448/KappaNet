# KappaNet repository and experiment audit

Reviewed December 3, 2026. This is an evidence review and implementation proposal; no Phase 4 experiment has been implemented or run. All replay outputs were written outside the repository to `/private/tmp/kappanet-review-0o29vp5t/`.

Subsequent repository preparation added the root README and locked environment, cleared notebook outputs while preserving cell sources, and excluded local binary/raw artifacts from Git. The working-tree and staging observations below describe the original audit snapshot. See [artifact storage](artifacts.md) for the prepared repository's policy and preserved-original locations.

[artifact-inventory.json](artifact-inventory.json) records repository-relative paths, sizes, and SHA256 hashes for 120 pre-existing source, capture, result, model, notebook, and report files (4,790,300 bytes). It contains provenance only, not copies of the datasets or model weights.

## Repository structure and implementation status

The checked-out branch is `traffic`, at `2c018872f45c42abfbc1376e9e07f261f8c80db7`. The remote is `git@github.com:Anthony0448/KappaNet.git`. A read-only `git ls-remote --heads origin` confirmed these branch tips during this review:

| Branch | Commit | Contents and status |
|---|---|---|
| `main` | `2c018872f45c42abfbc1376e9e07f261f8c80db7` | Dataset download/inspection utilities and an early connection-window extractor. |
| `test/ebpf` | `e4cb273e487c157c603fd824eefe367c2ee9c620` | Earlier state of the same lineage; no validated incoming-SYN parity result. |
| `CIC` | `2e074208b7d8d88b127dcf4f405fba1fc23376e1` | Substantial additional offline CIC and lab pipelines, documentation, and two saved CIC models. |

`CIC` descends from the current main lineage. Its files were inspected through Git objects, without checking out or merging the branch. Remote references matched the locally available objects.

| Current working-tree location | What is present |
|---|---|
| `src/KappaNet/` | `load_data.py`: Kaggle CSV acquisition; `dataset.py`: chunked dataset audit; `features.py`: outbound connect-event windows. |
| `tests/collector.bt` | Traces TCP transition CLOSED → SYN_SENT, with boot-clock heartbeats. This is outbound connection initiation, not the receiver's incoming packet-SYN measurement. |
| `KappaNet_PCAP/` | Phase 1 source, collection automation, HTTP service, optional BCC collector/scorer, notebook, real capture/schedule/log files, result exports, and fitted model. |
| `KappaNet_Phase2/` | Full source and source ZIP, full capture ZIP and unpacked captures/logs, result ZIP, notebook, and separate smoke CSV. |
| `KappaNet_Phase3/` | Development/confirmation source, guide, notebook, source ZIP, development captures/logs and result exports, frozen development bundle. |
| `Phase 3 challenge/` | Independent challenge capture ZIP and result ZIP/unpacked exports. |
| `KappaNet_Experiment_Report.md` | Latest cumulative report in this workspace, version 1.2, including Sections 13 and 14 for Phases 2 and 3. |
| `KappaNet_Experiment_Report_Phase2.md` | Older report snapshot: despite its filename, it ends at the pre-Phase-2 template and contains no completed Section 13. |

At the start of review, the imported phase artifacts were untracked and root `README.md` was deleted in the working tree. Git staging and `.gitignore` changed during the review through activity outside this audit. This review has not staged, unstaged, restored, committed, switched branches, merged, or moved existing files. The existing README deletion is preserved.

There is no Phase 4 implementation in the reviewed working tree. Phase 1 includes optional live-collection code, but neither its presence nor the separate bpftrace prototype establishes live parity or deployment performance.

## Previous experimental methodology and results

Phase 1 uses scheduled, epoch-aligned ten-second windows. Receiver timestamps returned by an HTTP service map requests into the scheduled intervals. It counts matching IPv4 TCP SYN packets, including retransmissions; its port feature is constant because extraction selects destination port 8000.

Phases 2 and 3 use captured UDP markers to anchor `[marker_time, marker_time + 10 seconds)` windows on Ubuntu's clock. TCP observations must match Kali `192.168.64.6` → Ubuntu `192.168.64.8`, destination TCP port 8000, SYN set and ACK clear. Markers on UDP port 18001 provide profile, sequence index, and expected SYN count. Labels derive from the generator profile, never from a detector's score. Capture logs must report zero kernel drops. The analyzers reject missing session/profile data or a mismatch between expected count and observed SYNs; retransmissions are counted, not deduplicated.

The five base features, in order, are:

1. `total`: SYN observations in the window.
2. `peak`: largest of ten marker-relative one-second bin counts.
3. `peak_share`: peak / total, zero for empty windows.
4. `active_seconds`: count of nonempty bins.
5. `std_per_second`: population standard deviation of all ten bin counts.

Phase 3 appends `mean_gap`, `std_gap`, `longest_gap`, `rolling_peak`, `rolling_share`, for ten features total. Gaps are between sorted consecutive SYN timestamps, in seconds; population standard deviation is used. Gaps exclude the idle margins before the first and after the last observation. Gap features are zero with fewer than two observations. Rolling peak is the maximum count in `[t, t + 1)` over observed arrival times `t`; rolling share divides by total, with zero for empty windows.

Logistic regression uses a StandardScaler fitted on training rows, followed by LogisticRegression (`max_iter=1000` in Phase 3). Isolation Forest uses only ordinary training rows and `random_state=42`. The Phase 2 Random Forest uses 150 trees, `min_samples_leaf=2`, and seed 42. Each method's operating threshold is `numpy.quantile(ordinary_calibration_scores, .95, method="higher")`. Alerts require **strictly greater** scores. Calibration positives are not used to set these thresholds.

All local experiments separate collection sessions between training, calibration, and test. Small calibration samples, score ties, shared generator families, and repeated feature vectors limit inference. A nominal 5% calibration target is not a guaranteed population false-positive rate.

| Experiment | Replay outcome |
|---|---|
| Phase 1: 204 windows | Count rule 0/24 positives, 0/60 false alarms; peak rule 24/24, 0/60; Isolation Forest 0/24, 0/60. |
| Phase 2: 120 windows | Peak 3/9, 1/36; Isolation Forest 7/9, 1/36; logistic 8/9, 1/36; Random Forest 8/9, 3/36. |
| Phase 3 development: 144 windows, 54 test | Peak 0/9, 0/45; logistic base 3/9, 0/45; logistic expanded 3/9, 1/45; both Isolation Forest variants 0/9, 0/45. |
| Phase 3 challenge: 120 windows | Peak 3/20, 3/100; logistic base 7/20, 2/100; logistic expanded 7/20, 0/100; Isolation Forest base 3/20, 3/100; expanded 4/20, 3/100. |

The two logistic models detect the same challenge positives: 0/7 at six SYNs, 0/3 at ten, 3/6 at eighteen, and 4/4 at twenty-four. Expanded logistic challenge AP is 0.6320643940311876; development test AP is 0.8046597976422538. Improved ranking and fixed-threshold recall remain distinct outcomes.

Volume dependence is a supported design concern, but the historical comparison does not isolate its causal effect: timing and volume both change. Phase 3 randomly draws volume rather than balancing it. Five of the nine training positives have 20 SYNs; only one has eight. Four requested volumes are shared in principle across profiles, but realized counts are uneven. A controlled Phase 4 should correct the design rather than claim this proves volume is the sole cause.

## Reusable implementation components

| Component | Recommended reuse |
|---|---|
| Phase 3 `collect.sh` | Preserve SSH streaming of the sender, route-based interface discovery, tcpdump readiness/drop checks, per-attempt directories, session layout, and cleanup. Add configuration and richer run manifests in the new phase. |
| Phase 3 `sender.py` | Preserve harmless fresh HTTP GETs, monotonic pacing, shuffled profiles, captured receiver markers, and deterministic seeds. Replace random volume draws with an explicit balanced schedule. |
| Phase 3 `extract.py` | Preserve the exact timestamp/marker/SYN contract and old features. Expose ordered timestamps for a new pure cluster-feature function. Harden parsing in the new implementation without changing archived results. |
| Phase 3 `analyze.py` | Reuse train/calibration separation, scaler pipeline, scoring functions, grouped metrics, and frozen-bundle challenge mode. Add volume groups, duplicate audits, schema/version checks, and explicit threshold-operator metadata. |
| Phase 1 `core.py` | Useful stricter classic-PCAP/Ethernet/IPv4 validation; avoid substituting its epoch-aligned aggregator for Phase 3's marker-relative windows. |
| Phase 1 `service.py` | Tiny reusable HTTP endpoint. Package an independent equivalent with Phase 4 so collection does not require a sibling phase directory. |
| Existing notebooks | Local Phase 2/3 notebooks already implement sequential single-file uploads. Generate new distributable notebooks from those current workflows, retaining the original archives. |
| `src/KappaNet/dataset.py` | Reusable CIC CSV inspection; keep distinct from window-feature extraction. |
| Partner `CIC` infrastructure | Borrow manifest hashing, version reporting, configuration validation, persisted split/schema provenance, and read-only evaluation conventions selectively. |

Phase 3 currently depends on Phase 1's HTTP service in its guide. Earlier phases are independent of future phases, but Phase 4 should also be self-contained for collection and analysis. Keep its implementation separate initially; a broad shared-library refactor would add migration risk without improving the experiment.

## Experiment reproducibility checks

The replay ran locally on the Mac using Python 3.13.18, NumPy 2.4.6, pandas 2.2.3, scikit-learn 1.8.0, and joblib 1.6.0. Dependencies were installed in an isolated temporary uv cache, bypassing root `pyproject.toml`. No VM was contacted and no new network traffic was generated between the lab hosts.

Completed checks:

- Read all local Python/shell sources, guides, notebook cell sources, reports, capture schedules/seeds/logs, CSV/JSON exports, and local model bundle contracts. Reviewed relevant partner-branch architecture, source interfaces, configuration, result summaries, and training metadata.
- Checked all eleven local ZIP archives for CRC errors; none failed. Unpacked raw captures and result exports match their corresponding ZIP members.
- Re-extracted all 204 Phase 1 windows and refitted its model. All window CSVs match; metrics JSON equals the saved JSON.
- Re-extracted and refitted Phase 2. Windows, predictions, and metrics match the archived exports within `rtol=atol=1e-12`.
- Re-extracted and refitted Phase 3 development. Windows, predictions, and metrics match the saved exports within the same tolerance.
- Re-extracted the challenge and scored it with the **original saved development bundle**, with no fitting or recalibration. Windows, predictions, and metrics match within the same tolerance, including grouped metrics and AP.
- Replayed saved session seeds through the Phase 2 and Phase 3 generators: the scheduled profile order and requested volume match the captured window exports for every session.
- Checked Phase 1/2/3 development logs and the challenge analyzer's log validation: all report zero kernel drops. Count/marker verification passed. This does not independently measure hypervisor/NIC loss; it establishes the recorded checks and matching expected SYN totals.
- Parsed every local Python source with `ast.parse`; all passed. Every local shell script passed `bash -n`.

Documentation links and all 120 inventory hashes were verified. `git diff --check` passed for unstaged tracked changes. The separately checked existing staged import reports Markdown trailing-space hard breaks and a blank line at the end of Phase 3 `extract.py`; these historical formatting details were preserved. New documentation contains no trailing whitespace. No scientific code was edited.

Key Phase 3 provenance:

| Artifact | SHA256 |
|---|---|
| Development capture ZIP | `55417487f8c8747566b010c4d71ae01603b2c4530b10298c40d3588b9b32b693` |
| Challenge capture ZIP | `d17b1401a8fa977ced8340bd19b5d337c09da05ae4464da60f13ed195cdcf0b2` |
| Original development bundle | `bd75a828f11cbcd422f6126d448322a12db172c4b4e912ff4795ef5e70532d18` |

Current `analyze.py`, `extract.py`, and `sender.py` hashes match both saved metadata files. The bundle contains `entries` and development `metadata`; each entry records kind, ordered features, threshold, and fitted model where applicable. It does not contain a full explicit packet/window/cluster contract. Development refitting reproduced numerical results; byte-identical joblib serialization was not required or claimed.

### Replay commands

On the **Mac**, from the repository root, using `uv`. Choose a fresh output directory on each replay. These commands do not install root-project dependencies:

```bash
review_out=$(mktemp -d /private/tmp/kappanet-replay.XXXXXXXX)
uv run --no-project --with numpy==2.4.6 --with pandas==2.2.3 --with scikit-learn==1.8.0 --with joblib==1.6.0 python -B KappaNet_Phase3/analyze.py KappaNet_Phase3/captures_phase3.zip "$review_out/development"
uv run --no-project --with numpy==2.4.6 --with pandas==2.2.3 --with scikit-learn==1.8.0 --with joblib==1.6.0 python -B KappaNet_Phase3/analyze.py 'Phase 3 challenge/captures_phase3.zip' "$review_out/challenge" --bundle KappaNet_Phase3/KappaNet_phase3_development_results/bundle.joblib
```

These reproduce existing historical evidence; they do not create another independent challenge. Network access is needed only if the dependencies are not already cached.

## Discrepancies and missing information

1. **Phase 2 diversity correction:** 29 unique vectors applies to the 45 training rows. There are 56 across all 120 rows. Twenty-six of 45 test vectors occur in training. Do not silently deduplicate the historical experiment; record the overlap.
2. **Older report filename:** `KappaNet_Experiment_Report_Phase2.md` is a Phase 1-era snapshot. The unsuffixed v1.2 report is the cumulative source of the completed local Phase 2/3 narrative.
3. **Raw evidence recovered:** the cumulative report's statements that raw capture/logs were unavailable describe its earlier preparation boundary. They are present now, and this audit supplies the additional verification without rewriting that historical claim.
4. **Notebook archives lag local notebooks:** the Phase 2 and Phase 3 source ZIPs contain older simultaneous-upload notebooks. Current local notebooks use sequential prompts. Other source members match the corresponding local files after line-ending normalization; raw script bytes match the recorded run metadata in the working tree. Preserve old ZIPs and version any newly generated package.
5. **Phase 3 confirmation remains missing:** confirmation source is present and matches Phase 2 collection/generation, with grouped reporting added. No separate confirmation capture/results were found. Replaying Phase 2 is not an independent confirmation.
6. **Root environment is a different track:** its project dependencies include Keras and scikit-learn >=1.9.1, while the local frozen bundles require 1.8.0. It lacks the complete explicit Phase 1–3 dependency contract. A shared import environment must not silently replace the old one.
7. **No verified VM deployment environment:** the current guest kernels, interfaces, OS/package versions, and VM allocations were not queried. Recorded tcpdump logs indicate `enp0s1`, but rediscover the route/interface during collection. Both VM logins are `anthony`.
8. **Historical Core7/RichFlow32 lineage remains unresolved:** no original CIC experiment packages or `Choose Dataset Files.txt` were found in this working tree. The partner's 76-feature CIC experiments have different protocols and results; they do not recover or supersede the historical figures automatically.
9. **Small, correlated sample:** development has nine positive test windows, challenge twenty. Empty rows contribute exact repeats. Phase 3 expanded features have 46 unique training vectors/54 and 121 unique vectors/144 overall; 9/54 development test vectors occur in training. Session separation remains necessary even when exact overlaps are absent.

## Shared-repository consolidation and directory structure

Use one repository with explicitly separate experimental tracks. Preserve `CIC` as the partner's completed work and use an integration branch for a reviewed merge; do not replace its root README/configuration wholesale with a local phase package. The existing staged working tree should be accounted for before any branch operation; no merge was attempted in this audit.

Concrete compatibility issues to resolve during integration:

- Partner config uses `192.168.56.10/.20`, SSH user `lab`, and `/home/lab/KappaNet`. This lab uses Kali `.64.6`, Ubuntu `.64.8`, and user `anthony` on both.
- Partner setup requires Ubuntu 26.04 for both roles, whereas the sender here runs Kali. Its network check rejects extra routed adapters. Reuse endpoint/route verification selectively; do not run its setup against this lab unchanged or overwrite network connectivity.
- Partner windows use journal-matched bidirectional packets, clock-offset mapping, exclusions of empty/ambiguous windows, CICFlowMeter and additional temporal measurements. Local Phase 3 uses inbound SYNs, captured marker anchors, and retained idle windows. These are different datasets and contracts.
- Partner threshold policies use `>=` and labeled-validation TP maximization under an FP budget. Local thresholds use ordinary-only higher quantiles and `>`. Preserve each policy explicitly.
- Partner saved models use 76 ordered features and scikit-learn 1.9.1; local bundles use 3/5/10 features and 1.8.0. Keep environments and schemas separate.
- Partner branch intentionally excludes shared tests despite documenting earlier local test runs. Those test counts cannot be rerun from a fresh checkout alone. Agree on sharing a small non-data test suite for new Phase 4 work.
- Large CIC source/prepared data and most raw result artifacts are absent from Git. The partner's saved training metadata and curated results are inspectable; its scientific metrics were **not independently reproduced** in this audit.

Recommended eventual layout:

```text
AGENTS.md
README.md                         # shared project map and scoped objectives
docs/
  phase3-phase4-audit.md
  phase4-plan.md
  reports/                        # cumulative report plus named historical snapshots
  cicids/                         # partner benchmark documentation, when migrated
experiments/
  local_windows/
    phase1/                       # preserve internal package layout/content
    phase2/
    phase3/
    phase4/                       # self-contained new implementation
src/KappaNet/                     # retained dataset utilities
lab/, ml/, processing/            # retain partner interfaces initially
data/local_windows/<phase>/<run>/ # immutable PCAPs, schedules, capture logs
results/local_windows/<phase>/<run>/
models/local_windows/<phase>/<run>/
artifacts/manifests/              # hashes, source versions, external storage references
tests/                           # shared lightweight fixtures; no real captures needed
```

Move source packages, reports, data, and models in separate changes after recording hashes and updating path references. Keep original distributable ZIPs in an archive location; do not repack them in place. Avoid copying both ZIPs and their unpacked large contents into normal Git history by default. Current assets are small, but an explicit artifact policy is preferable before larger runs or model imports.

For this audit, the only added repository area is `docs/`; no historical paths were moved. This makes the proposal reviewable without breaking scripts/notebook archives or disturbing the migration staging. The next implementation steps and acceptance criteria are in [phase4-plan.md](phase4-plan.md).
