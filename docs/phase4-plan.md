# Phase 4: volume-balanced repeated-cluster experiment

Proposed December 3, 2026. Phase 4 VM development and the independent frozen challenge are complete. See the [report](../KappaNet_Experiment_Report.md#15-phase-4-experiment--volume-balance-and-cluster-features) for results and the [run guide](../experiments/local_windows/phase4/GUIDE.md) for the implemented protocol.

## Objective and boundaries

Test whether explicit cluster-shape measurements improve detection of low-volume repeated compact clusters while controlling false alarms on ordinary multiple clusters, under matched volume distributions. The positive class remains a scheduled temporal pattern in benign HTTP traffic. This experiment does not validate malicious intent or attack detection.

The practical deliverable is a self-contained offline experiment: one automated capture controller, a deterministic workload plan, validated PCAP extraction, lightweight model/rule comparisons, a frozen bundle, and a fresh challenge. eBPF deployment, firewall enforcement, online learning, deep learning, and new CICFlowMeter dependencies are outside this milestone. A credible offline result is sufficient even if the cluster rule outperforms ML.

## Implementation and experimental sequence

1. Preserve existing source/capture/result packages and record hashes. Consolidate documentation and environment boundaries with the partner's repository before moving historical paths. Repository preparation has supplied a root README and locked the local analysis environment; the partner-branch merge remains separate work.
2. Add a standalone `experiments/local_windows/phase4/` package. Initially copy only the necessary, attributed Phase 3 components; do not alter Phase 1–3 imports or force them onto new shared code.
3. Write and validate the experimental configuration, balanced schedule, feature formulas, split manifest, and analysis environment. Package a local HTTP service so Phase 4 does not require Phase 1 to be installed.
4. Exercise synthetic timestamp/PCAP fixtures and a roughly one-minute real-VM smoke session. Synthetic checks validate mechanics only. Investigate drops, retransmissions, marker loss, or timing overruns before scientific collection.
5. Collect new training, calibration, and development-test sessions. Choose the cluster gap and any limited model/rule configuration using training sessions only, with grouped cross-validation. Fit preprocessing on the permitted training rows and calibrate thresholds on the separate ordinary calibration rows.
6. Evaluate the development test once, document failures, and freeze the complete chosen protocol and bundle. Any design iteration after seeing these results uses new development-test data; never silently recycle it as untouched evidence.
7. Only after freezing, collect and score a new challenge. Refitting/recalibration is prohibited in challenge mode. The Phase 3 challenge remains historical diagnostic evidence.
8. Append actual results and artifact links to the cumulative experiment report. Preserve previous sections and distinguish smoke checks from scientific measurements.

## Balanced traffic design

Keep the six familiar profiles: `idle`, `steady`, `irregular`, `short_cluster`, `benign_multiple`, and `repeated_cluster`. Use harmless fresh HTTP GETs from Kali `192.168.64.6` to Ubuntu `192.168.64.8:8000`. Both users are `anthony`. UDP receiver-timed markers remain on port 18001.

Use an explicit schedule rather than independent random volume draws. A practical pilot session contains one window for each non-idle profile at each of **6, 10, 18, and 24** SYN observations, plus four idle windows: 24 windows total. Every session and split has the same non-idle profile-by-volume counts. Thus the aggregate positive and non-idle benign volume distributions match. Idle windows remain a separately reported stratum; they must not make false-alarm performance look stronger without a non-idle breakdown.

Record the planned profile, requested volume, intended offsets, seed, and timing parameters before sending. Randomize order with a deterministic session seed. Vary compact-cluster width, cluster count, spacing, start position, and benign-cluster irregularity. Use paired parameter templates at different volumes to support a controlled volume sensitivity analysis; retain the whole collection session as the grouping unit.

For development, use three training, two calibration, and three test sessions: **192 windows**, including 12 positive training, 8 positive calibration, and 12 positive test windows. At the existing 10.5-second cadence this is roughly **34 minutes**, plus setup. Training remains small; grouped validation must use a deliberately tiny configuration search and report its uncertainty.

A five-session fresh challenge has **120 windows: 20 positives and 100 benign**, roughly **21 minutes**. It supplies five positives per volume, which is still a pilot. If resources allow, choose ten challenge sessions in advance for 40 positives and 200 benign, roughly 42 minutes. Fix the collection size before viewing results; do not continue until a favorable score appears.

Unlike Phase 3, low volumes are represented during training. Therefore this primary challenge tests new sessions and reserved timing combinations **at supported volumes**. It must not be described as validation on unseen volumes. A later, separately declared secondary experiment can reserve new volumes, but is unnecessary for this milestone.

Predeclare challenge timing ranges/combinations and seeds independently. Both labels must include overlapping cluster counts, overall active spans, and rates where feasible, so a detector cannot win solely from one generator parameter. Keep profile labels tied to the intended workload, and report genuinely ambiguous timing realizations rather than relabeling them using extracted clusters.

## Cluster feature contract

Keep the exact Phase 3 observation filter, half-open ten-second windows, SYN/retransmission semantics, and original base/expanded feature functions as baselines. Derive new features only from sorted SYN timestamps within the same window.

For a chosen gap cutoff `g` seconds, start a new cluster when the consecutive timestamp gap is **strictly greater than `g`**. A gap equal to `g` remains in the same cluster. A cluster's duration is its last timestamp minus its first; spacing uses consecutive cluster start times. Clusters never cross window boundaries. Simultaneous timestamps remain separate observations.

Start with a compact, predeclared candidate representation:

- Cluster count and number of clusters containing at least two observations.
- Fraction of observations belonging to those non-singleton clusters.
- Largest cluster's fraction of all observations.
- Coefficient of variation of cluster sizes.
- Mean and maximum cluster duration.
- Mean cluster-start spacing and coefficient of variation of that spacing.
- An indicator that spacing variability is defined.

For empty windows, return zero values and an undefined-spacing indicator. Singletons have zero duration. Size CV is zero for a single cluster; spacing CV requires at least three clusters (two spacing observations) and positive mean spacing. Return zero plus the explicit indicator when undefined. Two clusters supply one observed spacing and cannot establish regularity. Document all formulas, units, dtypes, and zero behavior in the saved schema.

Retain raw/mean observations per cluster as diagnostics and as an optional volume-inclusive representation, but exclude them and raw `total` from the primary cluster-shape ablation. Absolute count features can reintroduce the shortcut being investigated. Removing total alone does not guarantee volume independence; measure sensitivity using the balanced, paired cases.

Choose one cutoff from a small fixed candidate grid using grouped training-session validation. The grid and selection rule must be written before the run. Use training-fold ordinary rows to form provisional operating thresholds during selection; keep the designated calibration sessions untouched until the choice is fixed. Do not choose the gap on Phase 3 challenge data, new development-test data, or new challenge data. If three training sessions are inadequate for stable selection, prefer a documented simple choice informed by training timestamps over a large search.

## Rules, models, and operating points

Use the same observation IDs, splits, and calibration policy for all new Phase 4 fits:

| Comparison | Purpose |
|---|---|
| Total-count rule | Directly checks the volume shortcut. |
| Fixed-bin peak rule | Preserves the original timing baseline. |
| Cluster rule | Tests whether explicit compact repeated groups solve the task without ML. |
| Logistic base and logistic expanded | Preserve Phase 3 representations, refitted on the balanced Phase 4 training data. |
| Logistic cluster-shape | Primary test of the new representation without raw volume features. |
| Logistic expanded + cluster | Tests the added features within one model family. |
| Isolation Forest expanded, if practical | Informative unsupervised reference, fitted only on ordinary training data. |
| Original frozen Phase 3 expanded logistic | Historical transfer reference; use original scaler/model/threshold with no refit. |

Keep logistic settings fixed and use StandardScaler fitted on the allowed training rows. A cluster rule should use observable compactness, separation, and evidence for repeated groups, with a documented score and undefined-case behavior. Pick its structural settings using training only; do not hand-fit it to a held-out failure.

For new Phase 4 operating points, retain the ordinary-calibration higher 95th percentile with alerts on `score > threshold`. Record calibration counts and realized FPR for every method. If the discrete rule cannot meet a useful operating point because of ties, report that limitation rather than changing its threshold on test data. Do not borrow the partner CIC policy's `>=` comparator or labeled-validation optimization without declaring a separate experiment.

## Modular implementation and outputs

Suggested new-package responsibilities:

```text
phase4/
  GUIDE.md
  requirements.txt                # pinned analysis environment
  config.json                     # lab endpoints and frozen experiment design
  service.py                      # standalone bounded HTTP endpoint
  plan.py                         # balanced deterministic schedules
  sender.py                       # execute schedule on Kali
  collect.sh                      # automate sessions from Ubuntu
  extract.py                      # validate capture/markers and expose timestamps
  features.py                     # pure base/timing/cluster calculations
  analyze.py                      # fit/calibrate or challenge-score
  Phase4.ipynb                    # sequential single-file uploads
```

Avoid a generic workflow framework. JSON configuration and a few pure functions are sufficient. Keep network generation outside feature/model functions. Do not import future eBPF modules.

Each fresh run should retain:

- Immutable capture PCAPs, tcpdump logs, planned schedules, actual sender outcome/timing logs, and collection seeds.
- Run manifest with source/config/PCAP hashes, stage, session split, host IPs/users, discovered interface, kernel/OS/tcpdump versions, and loss/count checks.
- `windows.csv`, `predictions.csv`, overall/per-session/per-profile/per-volume metrics, non-idle benign metrics, and duplicate-vector audits.
- Development bundle with ordered schemas, extractor/cluster version, cutoff, window/filter/retransmission contract, preprocessing, model parameters/seeds, thresholds/operator, environment versions, and training/calibration provenance.
- Challenge metadata referencing the frozen bundle hash. Reject incompatible schema/version/contract or attempts to fit in challenge mode.

Choose unique output directories and reject overwrites. Keep large generated artifacts outside routine source commits with a tracked provenance manifest or explicit release/storage location. Preserve raw artifacts even when a run fails.

## Acceptance and reporting

Mechanics must pass before scientific interpretation: boundary timestamps, rolling one-second ties, gap-cutoff equality, empty/singleton/two-cluster cases, duplicate timestamps, retransmissions, malformed/truncated captures, incomplete/mixed windows, count/drop failures, and bundle mismatch checks. Tests should assert the feature contract and prevent held-out fitting; they should not assert a desired accuracy on synthetic traffic.

Primary scientific comparison: low-volume recall at 6 and 10 SYNs, overall recall, and false alarms on `benign_multiple`, evaluated at the predeclared operating policy. Report TP/FN/FP/TN, precision, FPR, AP, per-session counts, and all volume strata. Include the denominator whenever a rate is shown. Undefined precision/AP/CV cases must be explicit.

Use paired volume variants to examine score/decision changes at comparable timing structure. Report exact vector overlap and avoid treating adjacent windows as independent experimental replications. If confidence intervals are added, explain their assumptions and session dependence; five challenge positives per volume cannot support precise generalization claims.

Success means a reproducible answer to whether cluster features or a cluster rule reduce low-volume misses at an acceptable, predeclared false-alarm tradeoff. It does not require a favorable ML result. If benign and positive timing distributions overlap at six observations, report that identifiability limit and keep the final course-project claim narrow. Live deployment remains a later optional milestone.
