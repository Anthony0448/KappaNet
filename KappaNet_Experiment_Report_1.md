# KappaNet: TCP Burst Detection Experiment and Iteration Log

**Project:** Real Time eBPF Machine Learning Project  
**Baseline experiment date:** December 1, 2026  
**Report version:** 1.0  
**Status:** Offline baseline completed; further modeling and live monitoring remain future work.

## 1\. Purpose and research question

This project investigates whether network traffic timing can distinguish controlled TCP bursts from ordinary traffic, and whether a machine learning model provides an advantage over simple detection rules.

The initial experiment asks:

> Can an Isolation Forest trained on ordinary traffic identify closely clustered TCP connection attempts when ordinary traffic and burst traffic have the same overall connection volumes?

The broader project aims to extend offline analysis into live monitoring using eBPF, with possible firewall integration later. This report documents the completed offline experiment and its limitations. It is intended to be extended after each iteration, preserving the original results rather than replacing them.

## 2\. Development of the approach

Earlier project planning considered collecting eBPF telemetry directly and using machine learning to identify anomalous network activity. Isolation Forest and LogBERT were discussed as possible approaches. Incremental learning and later firewall decisions were also considered.

To make the first milestone achievable and reproducible, the implemented baseline used packet captures followed by offline feature extraction. Kali generated a controlled workload, Ubuntu recorded it, and Google Colab performed model training and evaluation. This separated traffic collection, feature extraction, and modeling so that each part could be checked independently.

| Approach | Status in this iteration | Role or reason |
| :---- | :---- | :---- |
| Packet capture followed by offline processing | Implemented | Retains packets for repeatable extraction and later analysis. |
| Isolation Forest | Implemented and evaluated | Learns a baseline from ordinary feature vectors. |
| Total SYN-count rule | Implemented and evaluated | Tests whether traffic volume alone identifies bursts. |
| Peak-per-second rule | Implemented and evaluated | Tests whether a simple timing measure identifies bursts. |
| Live eBPF collection and scoring | Planned extension | Intended to reproduce the offline measurements during operation. |
| LogBERT | Discussed, not evaluated | No LogBERT result is available from this test. |
| Incremental learning or periodic retraining | Not evaluated | This baseline uses offline training and a frozen model. |
| Automatic firewall enforcement | Not implemented in this test | Detection must be evaluated before enforcement is introduced. |

Switching the first milestone to offline processing was a scope decision. It does not establish that eBPF is unsuitable for the later live phase.

## 3\. Experimental environment

Two virtual machines communicated over a private local network:

| Component | Configuration and purpose |
| :---- | :---- |
| Kali Linux VM | Sender, IP address `192.168.64.6`; generates HTTP requests using `traffic.py`. |
| Ubuntu VM | Receiver, IP address `192.168.64.8`; hosts the HTTP service and records traffic. |
| HTTP service | `service.py`, TCP port `8000`; returns Ubuntu-side timestamps used by the workload. |
| Packet capture | `tcpdump`, started through the project capture workflow. |
| Automation | `run_part2.py` coordinates collection over SSH. |
| Offline processing | Project Python scripts and the supplied Google Colab notebook. |
| Model software | Results record scikit-learn version `1.8.0`. |
| Measurement interval | Scheduled 10-second windows. |

The experiment used fresh HTTP connections rather than a public intrusion dataset. The label `attack` in exported files means a deliberately generated burst in this laboratory workload; it does not establish that the traffic was a real attack.

Exact VM operating system builds, current kernel versions, CPU allocations, memory allocations, and installed tcpdump versions were not included in the supplied results archive. Future iterations should record these explicitly.

## 4\. Collection and processing workflow

The project guide provided a smoke-test checkpoint, an automated collection route, and a manual collection alternative. The run archives shown during troubleshooting establish that the automated route produced both a smoke-test archive and a full experiment archive.

The automated workflow was designed to:

1. Start the Ubuntu HTTP service if needed.  
2. Begin packet capture for one session.  
3. Run the corresponding timed workload on Kali over SSH.  
4. Wait 15 seconds after the workload finishes before stopping capture.  
5. Check the capture log for packet drops.  
6. Retrieve the sender schedule and verify scheduled windows against the capture.  
7. Repeat for the experiment sessions and package the run as `captures.zip`.

Each attempt uses a separate run directory to preserve earlier recordings.

### Run artifacts identified

| Run directory | Archive contents identified | Use |
| :---- | :---- | :---- |
| `run_20261201_183647_wtg8n4r` | `raw/smoke/` capture, schedule, and logs | Initial smoke-test collection. |
| `run_20261201_183748_b6wcj6_m` | All four experiment sessions, each with capture, schedule, and logs | Full experiment used for the offline phase. |

The selected full archive was:

```
~/KappaNet_PCAP/run_20261201_183748_b6wcj6_m/captures.zip
```

It contained `traffic.pcap`, `schedule.json`, `sender.log`, and `tcpdump.log` beneath each session directory. The user then completed the notebook workflow and supplied `KappaNet_results.zip` for review.

**Verification boundary:** The raw capture and controller logs were listed in the collection archive, but their contents were not supplied in the results archive reviewed for this report. Consequently, this report confirms the exported window counts and analysis outputs, but does not independently certify zero packet drops or reproduce the PCAP-to-window extraction.

## 5\. Dataset and feature design

Four separate sessions provided the training, calibration, and evaluation data:

| Session | Purpose | Label | Windows | Scheduled observation time |
| :---- | :---- | :---- | ----: | ----: |
| `ordinary_train` | Fit the model | Benign | 60 | 10 minutes |
| `ordinary_val` | Calibrate thresholds | Benign | 60 | 10 minutes |
| `ordinary_test` | Measure ordinary false alarms | Benign | 60 | 10 minutes |
| `burst_test` | Measure burst detection | Attack / controlled burst | 24 | 4 minutes of windows |
| **Total** |  |  | **204** | **34 minutes of windows** |

The burst session included gaps between blocks and was scheduled to take about five minutes overall. Capture startup, clock probes, gaps, and post-workload waiting increase elapsed collection time beyond the observation time shown above.

Each group of four scheduled windows used 8, 12, 16, and 20 requests in shuffled order. Ordinary traffic spread requests across the interval; burst traffic clustered them. Matching total volumes was intentional: a detector should need timing information to distinguish these workloads.

The extractor counted IPv4 TCP SYN packets with ACK unset, from Kali to Ubuntu on destination port 8000, including retransmissions. Features came from scheduled windows; clock probes and unscheduled gaps were excluded by the documented processing workflow. Sender schedules supplied the labels and window timing.

| Feature | Definition | Observed role |
| :---- | :---- | :---- |
| `syn_packets` | SYN packet count in a 10-second window | Same volume range for both test classes. |
| `unique_dst_ports` | Number of distinct destination ports among selected packets | Always 1 in this workload; provides no class separation. |
| `peak_syn_per_second` | Largest SYN count in an aligned one-second bin within the window | Separates ordinary and burst test windows. |

Because extraction already selects destination port 8000, `unique_dst_ports` cannot describe a multiport scan in this experiment. A future multiport experiment would require changes to capture/extraction scope as well as traffic generation.

### Observed test feature combinations

| Session | SYNs per 10 seconds | Peak SYNs in one second | Number of windows |
| :---- | ----: | ----: | ----: |
| Ordinary test | 8 | 1 | 15 |
| Ordinary test | 12 | 2 | 15 |
| Ordinary test | 16 | 2 | 15 |
| Ordinary test | 20 | 3 | 15 |
| Burst test | 8 | 8 | 6 |
| Burst test | 12 | 12 | 6 |
| Burst test | 16 | 12 | 6 |
| Burst test | 20 | 12 | 6 |

The training and calibration files each contained only four distinct feature vectors across their 60 rows. This repetition limits the diversity of the learned ordinary baseline.

## 6\. Detection approaches

### 6.1 Total SYN-count rule

This baseline alerts when a window's SYN count exceeds the calibrated count threshold. The recorded threshold was **20 SYNs per 10 seconds**. It tests whether simple volume is sufficient.

### 6.2 Peak-per-second rule

This baseline alerts when the busiest second exceeds the calibrated peak threshold. The recorded threshold was **3 SYNs per second**. It directly measures short-term clustering.

### 6.3 Isolation Forest

Isolation Forest was fitted on ordinary training windows using the three listed features. The saved schema records `numpy.log1p` preprocessing. Ordinary calibration windows established an anomaly-score alert threshold of **0.5595463717445083**.

The model was then evaluated on the separate ordinary and burst test sessions. Test labels were used to evaluate performance rather than fit the ordinary baseline. The results demonstrate that no test anomaly score exceeded the saved threshold.

The supplied schema does not record all model hyperparameters or the random seed. These should be recorded from the training implementation in a future reproducibility update; they should not be inferred from the result files alone.

### Calibration policy

All three approaches used the same nominal **5% ordinary calibration false-alarm target**, with thresholds frozen before testing. Each actually produced **0 false alarms out of 60 calibration windows**. A target rate is not a guarantee of an exact observed rate, particularly with small samples and tied feature values or scores.

## 7\. Results

### Held-out detection performance

| Method | True positives | False negatives | False positives | True negatives | Burst recall | Ordinary false-positive rate |
| :---- | ----: | ----: | ----: | ----: | ----: | ----: |
| Total SYN-count rule | 0 | 24 | 0 | 60 | 0% | 0% |
| Peak-per-second rule | 24 | 0 | 0 | 60 | 100% | 0% |
| Isolation Forest | 0 | 24 | 0 | 60 | 0% | 0% |

The peak rule also achieved 100% precision on this test. Precision is undefined for the other two methods because neither emitted any alerts; the exported metrics correctly store it as `null`.

The exported average precision values, which assess score ranking rather than the selected operating threshold, were:

| Method | Average precision across all 84 test windows |
| :---- | ----: |
| Total SYN-count rule | 0.2857 |
| Peak-per-second rule | 1.0000 |
| Isolation Forest | 0.3477 |

Average precision is not accuracy. The burst fraction in this test was 24/84, or approximately 0.2857, providing context for these ranking results.

### Isolation Forest score evidence

| Item | Anomaly score |
| :---- | ----: |
| Alert threshold | 0.5595463717445083 |
| Ordinary test minimum | 0.5010375726278373 |
| Ordinary test maximum | 0.5595463717445083 |
| Burst test minimum | 0.5299844816927403 |
| Burst test maximum | 0.5485634145694869 |

All burst scores fell below the threshold, and the ordinary maximum equaled the threshold without producing an alert. This explains the observed absence of Isolation Forest alerts. The model did not rank every burst above every ordinary example either, so this is more than a reporting issue caused by one threshold value.

### Representative comparison

An ordinary test window contained **16 SYNs with a peak of 2 per second**. A burst test window also contained **16 SYNs**, but its peak was **12 per second**. Both fell within the same total-volume range. The peak rule detected the burst; the count rule and Isolation Forest did not.

## 8\. What did not work and what was resolved

### 8.1 Manual schedule-copy commands after automated collection

After automated collection, the manual instructions were also attempted:

```sh
python3 -m zipfile -e schedules.zip .
for s in ordinary_train ordinary_val ordinary_test burst_test; do
  cp "schedules/$s/schedule.json" "raw/$s/"
done
python3 -m zipfile -c captures.zip raw
```

Ubuntu reported `cp: cannot stat ... No such file or directory` for all four expected schedule paths. This establishes that those paths were unavailable; the exact contents of the separate `schedules.zip` were not subsequently established.

The resolution was to locate the controller-created archives using `find run_* -type f -name captures.zip` and list each archive. The full automated run already contained every required capture and schedule. Manual transfer was therefore unnecessary for that run. The archive inside the full run directory was selected instead of relying on the root-level archive created after the copy errors.

**Lesson:** Treat the automated and manual collection routes as alternatives. After successful automation, use the archive printed by the controller.

### 8.2 Total-volume detection missed every burst

The count rule detected **0 of 24** bursts. Both ordinary and burst test traffic stayed between 8 and 20 SYNs per 10-second interval, so the count threshold could not separate them.

This outcome is consistent with the experimental design: volume was matched deliberately. It supports the need to examine timing for this particular anomaly.

### 8.3 Isolation Forest missed every burst

Isolation Forest also detected **0 of 24** bursts. It produced no ordinary false alarms, but this does not constitute a useful detector at the selected threshold because it also emitted no burst alerts.

The precise root cause has not been isolated. Relevant observations are the four distinct ordinary training vectors, a constant destination-port feature, overlapping test score ranges, and a threshold at the highest observed ordinary test score.

Possible explanations to investigate include inadequate feature representation, sparse ordinary behavior, and how this fitted model scores values beyond the ordinary peak range. These are hypotheses, not confirmed diagnoses. A new iteration should test them explicitly.

### 8.4 Methods discussed but not tested

No results in this archive establish whether LogBERT, online learning, alternative anomaly detectors, live eBPF scoring, or firewall enforcement would work. These approaches should remain marked as untested rather than described as failures.

## 9\. Interpretation and limitations

The supported conclusion is that **short-term timing separated the scripted workloads, and the simple peak rule outperformed the tested Isolation Forest configuration**.

The test does not demonstrate broad malicious-traffic detection. Both classes used one sender, one receiver, one destination port, a narrow set of request volumes, and scripted behavior. Legitimate bursts were not evaluated as a separate benign challenge, so the perfect peak-rule result may not hold on realistic services.

The sample contains only 60 ordinary test windows and 24 burst windows. One additional ordinary false alarm would change the measured false-positive rate by approximately 1.7 percentage points. Zero observed false alarms does not establish a zero underlying false-alarm probability.

Other limitations include repeated feature vectors, possible sensitivity to aligned one-second boundaries, and the need to inspect raw logs before certifying capture quality. Runtime latency, resource overhead, long-running stability, and live/offline feature agreement were not measured in this iteration.

The current model should not be represented as a successful burst detector or used as the basis for automatic blocking on the strength of these results.

## 10\. Next iteration plan

1. **Preserve the baseline.** Retain the original PCAPs, schedules, capture logs, results ZIP, model, notebook, and source scripts. Record code versions and complete run configuration.  
2. **Check collection quality.** Review each session's `tcpdump.log` and verification output. Record packet-drop counts, extraction checks, and any retries.  
3. **Investigate model behavior.** Plot features and anomaly scores together, check which feature changes affect scores, and reproduce the threshold calculation. Preserve the original test results while doing this analysis.  
4. **Specify one follow-up modeling change.** For example, test burst concentration, `peak_syn_per_second / syn_packets`, with an explicit policy for empty windows. This feature is proposed, not yet evaluated. Remove the constant port feature if the workload remains single-port.  
5. **Broaden ordinary behavior.** Include varied request timing, longer idle periods, and legitimate clustered requests so that a burst alone does not always mean an anomaly.  
6. **Collect fresh train/calibration/test sessions.** The existing test set has now informed development decisions; it can remain a diagnostic regression set, but final improvement claims need new held-out data.  
7. **Compare against the same simple baselines.** Use the same calibration policy and report raw confusion counts alongside rates. A model should demonstrate a measurable benefit rather than merely match a rule.  
8. **Add live eBPF comparison.** First verify that eBPF and PCAP produce matching scheduled-window features, then measure scoring delay and overhead. Keep firewall actions as a separate later milestone.

These are proposed experiments. No result for them is included in this report.

## 11\. Artifact inventory and evidence

The reviewed analysis source was `KappaNet_results.zip`, containing:

| Artifact | Purpose |
| :---- | :---- |
| `windows/manifest.csv` | Associates each session with its label and split. |
| `windows/ordinary_train.csv` | 60 extracted training windows. |
| `windows/ordinary_val.csv` | 60 extracted calibration windows. |
| `windows/ordinary_test.csv` | 60 extracted ordinary test windows. |
| `windows/burst_test.csv` | 24 extracted burst test windows. |
| `results/test_predictions.csv` | Features, labels, anomaly scores, and each method's alerts for 84 test windows. |
| `results/metrics.json` | Thresholds, confusion counts, rates, and ranking metrics. |
| `results/feature_schema.json` | Feature order, preprocessing, interval, thresholds, and scikit-learn version. |
| `results/results.md` | Generated summary of held-out results. |
| `results/timeline.png` | Generated alert timeline for presentation or review. |
| `results/model.joblib` | Saved fitted model artifact. |

Numerical findings in this report were checked against the exported CSV and JSON files. The model artifact was not executed or retrained during report preparation. The collection workflow description comes from the current project guide; the transfer error and run selection come from the terminal outputs shared during this test.

## 12\. Continuing experiment log

Keep Iteration 1 unchanged as the baseline. Append future results below and update the status table.

| Iteration | Date | Main change | Evaluation data | Outcome |
| :---- | :---- | :---- | :---- | :---- |
| 1 | December 1, 2026 | Offline PCAP baseline; three features; two rules and Isolation Forest | 60 ordinary and 24 burst test windows | Peak rule: 24/24 bursts, 0/60 false alarms. Isolation Forest and count rule: 0/24 bursts, 0/60 false alarms. |
| 2 | Pending | To be specified before final evaluation | Fresh held-out sessions planned | Not run. |

### Template for each future iteration

**Iteration number and date:**  
**Research question or hypothesis:**  
**Change from the previous iteration:**  
**Reason for the change:**  
**Code version, environment, model settings, and random seed:**  
**Capture/run identifiers and artifact locations:**  
**Traffic scenarios and split sizes:**  
**Capture drops, extraction checks, and excluded data:**  
**Features and preprocessing:**  
**Calibration policy and final frozen thresholds:**

| Method | TP | FN | FP | TN | Recall | False-positive rate | Other relevant measurements |
| :---- | ----: | ----: | ----: | ----: | ----: | ----: | :---- |
| Count baseline |  |  |  |  |  |  |  |
| Peak baseline |  |  |  |  |  |  |  |
| Model under test |  |  |  |  |  |  |  |

**What worked:**  
**What failed or remained unresolved:**  
**Evidence and representative examples:**  
**Limitations and possible confounders:**  
**Decision and next experiment:**